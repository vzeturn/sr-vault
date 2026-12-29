//! Sign-in against Active Directory (SPEC section 7): TLS always, search with a service account, then
//! a bind as the person on a connection of its own.
//!
//! Every wrong name costs the same round trips as a wrong password, so the time says nothing about
//! which accounts exist.
mod entry;

use crate::clock::Clock;
use crate::crypto::{Secret, hex, random_token};
use crate::error::{AuthError, Refusal};
use crate::principal::Principal;
use entry::{Account, Entry};
use ldap3::adapters::{Adapter, EntriesOnly, PagedResults};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, LdapError, Scope, SearchOptions, ldap_escape};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use sv_types::LdapSettings;

pub use entry::group_key;

/// Limit for one step (connect, bind, search) on one server.
const STEP: Duration = Duration::from_secs(5);
const MAX_GROUPS: usize = 5_000;
const MAX_NAME_BYTES: usize = 256;
const MAX_PASSWORD_BYTES: usize = 1024;
const RC_INVALID_CREDENTIALS: u32 = 49;

/// Asked once the account behind a name is known and before its password is tried. The same account can
/// be named in many ways (short name, principal name, mail), so guesses are counted here.
pub trait AccountGate: Send + Sync {
    /// False: too many guesses at this account, do not try the password. May be asked twice for one
    /// sign-in if a server fails; the second answer is the same as the first.
    fn admit(&self, identity: &str) -> bool;
}

/// First factor of a directory. A trait, so the sign-in flow can be tested without a server.
pub trait PasswordDirectory: Send + Sync {
    /// The name in every identity of this directory: `ldap:NAME|OBJECTGUID`.
    fn directory_id(&self) -> &str;

    fn check<'a>(
        &'a self,
        username: &'a str,
        password: &'a Secret,
        gate: &'a dyn AccountGate,
    ) -> Pin<Box<dyn Future<Output = Result<Principal, AuthError>> + Send + 'a>>;

    /// The account behind an identity of this directory as it is now, for people who signed in somewhere
    /// else. Only the service account asks; nothing counts against the person. Refused like a sign-in if
    /// the account is gone, disabled, expired or locked, or if the user filter does not let it in.
    fn look_up<'a>(
        &'a self,
        identity: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Principal, AuthError>> + Send + 'a>>;
}

/// One question to the directory. Every server can answer it.
enum Question<'a> {
    Password {
        username: &'a str,
        password: &'a Secret,
        gate: &'a dyn AccountGate,
    },
    /// Search filter for one account.
    Account(String),
}

struct Server {
    url: String,
    start_tls: bool,
}

pub struct LdapDirectory {
    servers: Vec<Server>,
    tls: Arc<ClientConfig>,
    bind_dn: String,
    bind_password: Secret,
    base_dn: String,
    directory_id: String,
    user_filter: String,
    group_base_dn: String,
    clock: Arc<dyn Clock>,
    /// Server that answered last; asked first the next time.
    preferred: AtomicUsize,
}

/// What went wrong on one server.
enum Trouble {
    /// No decision was made: ask the next server.
    Next(&'static str),
    /// A decision, or a fault that every server would repeat.
    Final(AuthError),
}

impl<E: Into<AuthError>> From<E> for Trouble {
    fn from(e: E) -> Self {
        Self::Final(e.into())
    }
}

fn config_error(text: &str) -> AuthError {
    AuthError::Config(format!("LDAP: {text}"))
}

/// Reason code of a connection error. The text of the library can hold server input and is dropped.
fn code_of(e: &LdapError) -> &'static str {
    match e {
        LdapError::Timeout { .. } => "ldap_timeout",
        LdapError::Io { source } if source.get_ref().is_some_and(|s| s.is::<rustls::Error>()) => {
            "ldap_tls"
        }
        LdapError::Rustls { .. } | LdapError::DNSName { .. } => "ldap_tls",
        LdapError::LdapResult { .. } => "ldap_start_tls",
        _ => "ldap_connection",
    }
}

fn next(e: LdapError) -> Trouble {
    Trouble::Next(code_of(&e))
}

/// The name (or address) and the port of one server of the settings, for whoever has to let the connection through.
#[must_use]
pub fn host_and_port(text: &str) -> Option<(String, u16)> {
    let url = url::Url::parse(text.trim()).ok()?;
    let usual = match url.scheme() {
        "ldaps" => 636,
        "ldap" => 389,
        _ => return None,
    };
    let host = url.host_str()?.trim_matches(['[', ']']);
    (!host.is_empty()).then(|| (host.to_owned(), url.port().unwrap_or(usual)))
}

fn server(text: &str, start_tls: bool) -> Result<Server, AuthError> {
    let url =
        url::Url::parse(text.trim()).map_err(|_| config_error("a server address is wrong"))?;
    let plain = url.host_str().is_some_and(|h| !h.is_empty())
        && url.username().is_empty()
        && url.password().is_none()
        && matches!(url.path(), "" | "/")
        && url.query().is_none()
        && url.fragment().is_none();
    if !plain {
        return Err(config_error("a server address may hold only name and port"));
    }
    match url.scheme() {
        "ldaps" => Ok(Server {
            url: url.to_string(),
            start_tls: false,
        }),
        "ldap" if start_tls => Ok(Server {
            url: url.to_string(),
            start_tls: true,
        }),
        _ => Err(config_error(
            "only ldaps, or ldap with StartTLS, is allowed",
        )),
    }
}

/// Trusts the imported CAs and nothing else. Chain and host name are checked by rustls.
fn tls_config(ca_pem: &str) -> Result<ClientConfig, AuthError> {
    let bad = || config_error("the CA certificate is not valid");
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(cert.map_err(|_| bad())?).map_err(|_| bad())?;
    }
    if roots.is_empty() {
        return Err(config_error("a CA certificate is required"));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| AuthError::Internal("tls"))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

impl LdapDirectory {
    pub fn new(settings: &LdapSettings, clock: Arc<dyn Clock>) -> Result<Self, AuthError> {
        let servers: Vec<_> = settings
            .urls
            .iter()
            .map(|u| server(u, settings.start_tls))
            .collect::<Result<_, _>>()?;
        if servers.is_empty() {
            return Err(config_error("no server"));
        }
        let password = settings.bind_password.as_deref().unwrap_or_default();
        // A bind with a name and no password is anonymous, and servers call that a success.
        if password.is_empty() || settings.bind_dn.trim().is_empty() {
            return Err(config_error(
                "the service account needs a name and a password",
            ));
        }
        if settings.base_dn.trim().is_empty() {
            return Err(config_error("the base DN is empty"));
        }
        let directory_id = entry::directory_id(&settings.base_dn)
            .ok_or_else(|| config_error("the base DN holds a sign that is not allowed"))?;
        let filter = settings.user_filter.trim();
        if !filter.contains("{user}")
            || ldap3::parse_filter(filter.replace("{user}", "x").as_bytes()).is_err()
        {
            return Err(config_error(
                "the user filter must be valid and hold {user}",
            ));
        }
        let group_base = match settings.group_base_dn.trim() {
            "" => settings.base_dn.trim(),
            g => g,
        };
        Ok(Self {
            servers,
            tls: Arc::new(tls_config(&settings.ca_pem)?),
            bind_dn: settings.bind_dn.trim().to_owned(),
            bind_password: Secret::from(password),
            base_dn: settings.base_dn.trim().to_owned(),
            directory_id,
            user_filter: filter.to_owned(),
            group_base_dn: group_base.to_owned(),
            clock,
            preferred: AtomicUsize::new(0),
        })
    }

    async fn connect(&self, server: &Server) -> Result<Ldap, Trouble> {
        let settings = LdapConnSettings::new()
            .set_conn_timeout(STEP)
            .set_config(self.tls.clone())
            .set_starttls(server.start_tls);
        let open = LdapConnAsync::with_settings(settings, &server.url);
        // The limit of the library may not cover every step of the handshake.
        let (conn, ldap) = tokio::time::timeout(STEP, open)
            .await
            .map_err(|_| Trouble::Next("ldap_timeout"))?
            .map_err(next)?;
        tokio::spawn(async move {
            if conn.drive().await.is_err() {
                tracing::debug!("directory connection ended with an error");
            }
        });
        Ok(ldap)
    }

    async fn connect_service(&self, server: &Server) -> Result<Ldap, Trouble> {
        let mut ldap = self.connect(server).await?;
        let answer = ldap
            .with_timeout(STEP)
            .simple_bind(&self.bind_dn, self.bind_password.expose())
            .await
            .map_err(next)?;
        match answer.rc {
            0 => Ok(ldap),
            // Every server would say the same, and more tries could lock the service account.
            RC_INVALID_CREDENTIALS => {
                Err(Trouble::Final(AuthError::Unavailable("ldap_service_bind")))
            }
            _ => Err(Trouble::Next("ldap_service_bind")),
        }
    }

    async fn find(&self, ldap: &mut Ldap, filter: &str) -> Result<Option<Account>, Trouble> {
        let answer = ldap
            .with_timeout(STEP)
            .with_search_options(SearchOptions::new().sizelimit(2).timelimit(5))
            .search(
                &self.base_dn,
                Scope::Subtree,
                filter,
                entry::ACCOUNT_ATTRIBUTES,
            )
            .await
            .map_err(next)?;
        // 4: size limit reached, so there are more than two.
        if answer.1.rc != 0 && answer.1.rc != 4 {
            return Err(Trouble::Next("ldap_search"));
        }
        let mut entries = answer.0.into_iter();
        match (entries.next(), entries.next(), answer.1.rc) {
            (None, _, 0) => Ok(None),
            (Some(one), None, 0) => {
                let entry = Entry::read(one).ok_or(Trouble::Next("ldap_answer"))?;
                Ok(Some(Account::read(&entry, &self.directory_id)?))
            }
            _ => Err(Refusal::AmbiguousAccount.into()),
        }
    }

    /// Groups of the person, direct and nested. The primary group (normally "Domain Users") is not a
    /// member link in AD and is left out.
    async fn groups(&self, ldap: &mut Ldap, dn: &str) -> Result<Vec<String>, Trouble> {
        let filter = format!(
            "(&(objectClass=group)(member:1.2.840.113556.1.4.1941:={}))",
            ldap_escape(dn)
        );
        let paging: Vec<Box<dyn Adapter<'_, &str, [&str; 1]>>> = vec![
            Box::new(EntriesOnly::new()),
            Box::new(PagedResults::new(500)),
        ];
        let mut stream = ldap
            .with_timeout(STEP)
            .streaming_search_with(paging, &self.group_base_dn, Scope::Subtree, &filter, ["cn"])
            .await
            .map_err(next)?;
        let mut groups = Vec::new();
        while let Some(found) = stream.next().await.map_err(next)? {
            let entry = Entry::read(found).ok_or(Trouble::Next("ldap_answer"))?;
            groups.push(group_key(&entry.dn));
            if groups.len() > MAX_GROUPS {
                return Err(Trouble::Final(AuthError::Unavailable(
                    "ldap_too_many_groups",
                )));
            }
        }
        // A part of the groups must not pass for all of them.
        if stream.finish().await.rc != 0 {
            return Err(Trouble::Next("ldap_group_search"));
        }
        groups.sort();
        groups.dedup();
        Ok(groups)
    }

    async fn check_on(
        &self,
        server: &Server,
        username: &str,
        password: &Secret,
        gate: &dyn AccountGate,
    ) -> Result<Principal, Trouble> {
        let mut service = self.connect_service(server).await?;
        let filter = self.user_filter.replace("{user}", &ldap_escape(username));
        let account = match self.find(&mut service, &filter).await {
            Err(Trouble::Final(AuthError::Refused(r))) => Err(r),
            Err(e) => return Err(e),
            Ok(None) => Err(Refusal::UnknownAccount),
            Ok(Some(a)) if !gate.admit(&a.identity) => Err(Refusal::AccountThrottled),
            Ok(Some(a)) => Ok(a),
        };
        // Without an account the same work is done with a name and password that fit nothing.
        let decoy = random_token()?;
        let (dn, secret) = match &account {
            Ok(a) => (a.dn.clone(), password),
            Err(_) => (
                format!("CN={},{}", uuid::Uuid::new_v4(), self.base_dn),
                &decoy,
            ),
        };
        let mut person = self.connect(server).await?;
        let answer = person.with_timeout(STEP).simple_bind(&dn, secret.expose());
        // Once the password is sent, another server is not asked: that would count as a second try
        // against the lockout of the person.
        let answer = answer
            .await
            .map_err(|e| Trouble::Final(AuthError::Unavailable(code_of(&e))))?;
        if person.unbind().await.is_err() {
            tracing::debug!("directory connection was already closed");
        }
        let account = account?;
        match answer.rc {
            0 => {}
            RC_INVALID_CREDENTIALS => return Err(entry::refusal_in(&answer.text).into()),
            _ => return Err(Trouble::Final(AuthError::Unavailable("ldap_bind"))),
        }
        self.admitted(service, account).await
    }

    /// State and groups of an account that was found.
    async fn admitted(&self, mut service: Ldap, account: Account) -> Result<Principal, Trouble> {
        account.check_state(self.clock.now_ms())?;
        let groups = self.groups(&mut service, &account.dn).await?;
        if service.unbind().await.is_err() {
            tracing::debug!("directory connection was already closed");
        }
        Ok(account.principal(groups))
    }

    async fn look_up_on(&self, server: &Server, filter: &str) -> Result<Principal, Trouble> {
        let mut service = self.connect_service(server).await?;
        let found = self.find(&mut service, filter).await?;
        let account = found.ok_or(Refusal::UnknownAccount)?;
        self.admitted(service, account).await
    }

    /// The account with this GUID, if the user filter would let some name of it in: "{user}" becomes
    /// "any value".
    fn filter_for(&self, identity: &str) -> Result<String, AuthError> {
        let guid = identity
            .strip_prefix("ldap:")
            .and_then(|i| i.split_once('|'))
            .filter(|(directory, _)| *directory == self.directory_id)
            .and_then(|(_, guid)| uuid::Uuid::try_parse(guid).ok())
            .ok_or(Refusal::UnknownAccount)?;
        // AD stores the first three parts of a GUID in little-endian order.
        let mut value = String::with_capacity(48);
        for byte in guid.to_bytes_le() {
            value.push('\\');
            value.push_str(&hex(&[byte]));
        }
        let people = self.user_filter.replace("{user}", "*");
        let filter = if people.starts_with('(') {
            format!("(&(objectGUID={value}){people})")
        } else {
            format!("(&(objectGUID={value})({people}))")
        };
        if ldap3::parse_filter(filter.as_bytes()).is_err() {
            return Err(config_error(
                "the user filter must stay valid with * in place of {user}",
            ));
        }
        Ok(filter)
    }

    async fn check_password(
        &self,
        username: &str,
        password: &Secret,
        gate: &dyn AccountGate,
    ) -> Result<Principal, AuthError> {
        if password.is_empty() {
            return Err(Refusal::EmptyPassword.into());
        }
        let username = username.trim();
        if username.is_empty()
            || username.len() > MAX_NAME_BYTES
            || password.expose().len() > MAX_PASSWORD_BYTES
            // A directory may treat accented letters as plain ones, so only ASCII names are taken.
            || !username.bytes().all(|b| (0x20..0x7f).contains(&b))
        {
            return Err(Refusal::InvalidInput.into());
        }
        let question = Question::Password {
            username,
            password,
            gate,
        };
        self.ask(&question).await
    }

    /// Asks one server after the other until one of them decides.
    async fn ask(&self, question: &Question<'_>) -> Result<Principal, AuthError> {
        let first = self.preferred.load(Ordering::Relaxed);
        let mut last = "ldap_connection";
        for i in 0..self.servers.len() {
            let n = (first + i) % self.servers.len();
            let server = &self.servers[n];
            let answer = match question {
                Question::Password {
                    username,
                    password,
                    gate,
                } => self.check_on(server, username, password, *gate).await,
                Question::Account(filter) => self.look_up_on(server, filter).await,
            };
            match answer {
                Err(Trouble::Next(code)) => {
                    tracing::warn!(server = n, code, "directory server skipped");
                    last = code;
                }
                Err(Trouble::Final(e)) => {
                    self.preferred.store(n, Ordering::Relaxed);
                    return Err(e);
                }
                Ok(p) => {
                    self.preferred.store(n, Ordering::Relaxed);
                    return Ok(p);
                }
            }
        }
        Err(AuthError::Unavailable(last))
    }

    /// For the test button in the settings and for the monitoring: one result per server, in the order
    /// of the settings. Checks connection, TLS and the service account.
    pub async fn probe(&self) -> Vec<Result<(), AuthError>> {
        let mut out = Vec::with_capacity(self.servers.len());
        for server in &self.servers {
            out.push(match self.connect_service(server).await {
                Ok(mut ldap) => {
                    if ldap.unbind().await.is_err() {
                        tracing::debug!("directory connection was already closed");
                    }
                    Ok(())
                }
                Err(Trouble::Next(code)) => Err(AuthError::Unavailable(code)),
                Err(Trouble::Final(e)) => Err(e),
            });
        }
        out
    }
}

impl PasswordDirectory for LdapDirectory {
    fn directory_id(&self) -> &str {
        &self.directory_id
    }

    fn check<'a>(
        &'a self,
        username: &'a str,
        password: &'a Secret,
        gate: &'a dyn AccountGate,
    ) -> Pin<Box<dyn Future<Output = Result<Principal, AuthError>> + Send + 'a>> {
        Box::pin(self.check_password(username, password, gate))
    }

    fn look_up<'a>(
        &'a self,
        identity: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Principal, AuthError>> + Send + 'a>> {
        Box::pin(async move {
            let question = Question::Account(self.filter_for(identity)?);
            self.ask(&question).await
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::clock::ManualClock;
    use sv_types::LdapMode;

    struct Open;
    impl AccountGate for Open {
        fn admit(&self, _: &str) -> bool {
            true
        }
    }

    #[test]
    fn name_and_port_of_a_server() {
        for (text, host, port) in [
            ("ldaps://dc1.example.test", "dc1.example.test", 636),
            (" ldaps://dc1.example.test:3269/ ", "dc1.example.test", 3269),
            ("ldap://10.0.0.5", "10.0.0.5", 389),
            ("ldaps://[2001:db8::5]", "2001:db8::5", 636),
            ("ldaps://[2001:db8::5]:1636", "2001:db8::5", 1636),
        ] {
            assert_eq!(host_and_port(text), Some((host.to_owned(), port)), "{text}");
        }
        for text in [
            "",
            "dc1",
            "https://dc1",
            "ldapi://dc1",
            "ldaps:///",
            "ldaps://dc1:70000",
        ] {
            assert_eq!(host_and_port(text), None, "{text}");
        }
    }

    fn settings() -> LdapSettings {
        let key = rcgen::generate_simple_self_signed(vec!["dc1.example.test".into()]).unwrap();
        LdapSettings {
            mode: LdapMode::Always,
            urls: vec!["ldaps://dc1.example.test".into()],
            start_tls: false,
            ca_pem: key.cert.pem(),
            bind_dn: "CN=svc,DC=example,DC=test".into(),
            bind_password: Some(random_token().unwrap().expose().to_owned()),
            base_dn: "DC=example,DC=test".into(),
            user_filter: "(sAMAccountName={user})".into(),
            group_base_dn: String::new(),
        }
    }

    fn build(change: impl FnOnce(&mut LdapSettings)) -> Result<LdapDirectory, AuthError> {
        let mut s = settings();
        change(&mut s);
        LdapDirectory::new(&s, Arc::new(ManualClock::new(0)))
    }

    #[test]
    fn unsafe_settings_are_refused() {
        assert!(build(|_| {}).is_ok());
        assert!(build(|s| s.start_tls = true).is_ok());
        assert!(build(|s| (s.urls, s.start_tls) = (vec!["ldap://dc1".into()], true)).is_ok());
        let bad: Vec<fn(&mut LdapSettings)> = vec![
            |s| s.urls.clear(),
            |s| s.urls.push("ldap://dc2.example.test".into()),
            |s| s.urls = vec!["ldaps:///".into()],
            |s| s.urls = vec!["ldaps://name@dc1".into()],
            |s| s.urls = vec!["ldapi://dc1".into()],
            |s| s.urls = vec!["not an address".into()],
            |s| s.ca_pem.clear(),
            |s| s.ca_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----".into(),
            |s| s.bind_password = None,
            |s| s.bind_password = Some(String::new()),
            |s| s.bind_dn.clear(),
            |s| s.base_dn.clear(),
            |s| s.user_filter = "(sAMAccountName=fixed)".into(),
            |s| s.user_filter = "(sAMAccountName={user}".into(),
        ];
        for (i, change) in bad.into_iter().enumerate() {
            assert!(
                matches!(build(change), Err(AuthError::Config(_))),
                "case {i}"
            );
        }
    }

    #[tokio::test]
    async fn bad_input_is_refused_before_the_network() {
        let d = build(|_| {}).unwrap();
        let good = random_token().unwrap();
        let try_it = async |name: &str, password: &Secret| {
            d.check(name, password, &Open).await.unwrap_err().refusal()
        };
        assert_eq!(
            try_it("a", &Secret::from("")).await,
            Some(Refusal::EmptyPassword)
        );
        for name in [
            "",
            "  ",
            "a\0b",
            "a\nb",
            "al\u{ed}ce",
            "\u{212a}im",
            &"a".repeat(257),
        ] {
            assert_eq!(try_it(name, &good).await, Some(Refusal::InvalidInput));
        }
        let long = Secret::new("x".repeat(1025));
        assert_eq!(try_it("a", &long).await, Some(Refusal::InvalidInput));
    }
}
