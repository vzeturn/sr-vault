//! The connection of the Active Directory driver: LDAP over TLS from the first byte (LDAPS) with the
//! trust of `tls.rs`. No StartTLS, no plain LDAP, and no referral is followed. The certificate is
//! checked before the connection carries anything of LDAP.
use super::ad_rules::{self as rules, Account, Groups};
use crate::driver::{DriverError, Target, TestOutcome, Timeouts};
use crate::secret::Login;
use crate::tls::{self, TlsTrust};
use ldap3::adapters::{Adapter, EntriesOnly, PagedResults};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, LdapError, Scope, SearchEntry};
use std::collections::HashMap;
use std::time::Duration;
use sv_types::TimeMs;

const ACCOUNT: [&str; 11] = [
    "sAMAccountName",
    "userPrincipalName",
    "objectClass",
    "userAccountControl",
    "msDS-User-Account-Control-Computed",
    "adminCount",
    "objectSid",
    "primaryGroupID",
    "accountExpires",
    "msDS-ResultantPSO",
    "pwdLastSet",
];
/// LDAP_MATCHING_RULE_IN_CHAIN: members of members count.
const IN_CHAIN: &str = "1.2.840.113556.1.4.1941";
const WHO_AM_I: &str = "1.3.6.1.4.1.4203.1.11.3";
const MOST_DISCOVERED: usize = 5_000;

/// One entry with the names of its attributes in small letters.
pub(super) struct Entry {
    pub dn: String,
    values: HashMap<String, Vec<Vec<u8>>>,
}

impl Entry {
    fn new(found: SearchEntry) -> Self {
        let mut values: HashMap<String, Vec<Vec<u8>>> = HashMap::new();
        // A binary value that happens to be text is among the texts.
        for (name, texts) in found.attrs {
            let list = values.entry(name.to_ascii_lowercase()).or_default();
            list.extend(texts.into_iter().map(String::into_bytes));
        }
        for (name, raw) in found.bin_attrs {
            values
                .entry(name.to_ascii_lowercase())
                .or_default()
                .extend(raw);
        }
        Self {
            dn: found.dn,
            values,
        }
    }

    pub fn all(&self, name: &str) -> &[Vec<u8>] {
        self.values
            .get(&name.to_ascii_lowercase())
            .map_or(&[], Vec::as_slice)
    }

    pub fn text(&self, name: &str) -> Option<String> {
        let first = self.all(name).first()?;
        String::from_utf8(first.clone()).ok()
    }

    /// A number of 32 bit, written with or without sign.
    fn number(&self, name: &str) -> Option<u32> {
        let value: i64 = self.text(name)?.parse().ok()?;
        u32::try_from(value)
            .ok()
            .or_else(|| i32::try_from(value).ok().map(i32::cast_unsigned))
    }

    pub fn account(&self) -> Account {
        let texts = |name: &str| {
            let all = self.all(name).iter();
            all.map(|v| String::from_utf8_lossy(v).into_owned())
                .collect()
        };
        // An attribute that is there but cannot be read must not count as absent.
        let told = |name: &str| {
            let first = self.all(name).first()?;
            Some(String::from_utf8_lossy(first).into_owned())
        };
        Account {
            dn: self.dn.clone(),
            sam: self.text("sAMAccountName"),
            upn: told("userPrincipalName"),
            classes: texts("objectClass"),
            control: self.number("userAccountControl"),
            computed: self.number("msDS-User-Account-Control-Computed"),
            admin_count: told("adminCount"),
            sid: self.all("objectSid").first().cloned(),
            primary_group: self.text("primaryGroupID"),
            expires: told("accountExpires"),
        }
    }
}

/// A connection that is encrypted and has read the rootDSE. Nobody has signed in yet.
pub(super) struct Session {
    ldap: Ldap,
    command: Duration,
    /// defaultNamingContext
    pub base: String,
    /// The DNS name of the domain.
    pub domain: String,
    pub level: Option<String>,
    pub vendor: Option<String>,
    pub now: Option<TimeMs>,
}

/// Why a call failed, without anything the other side wrote.
fn why(e: &LdapError) -> &'static str {
    match e {
        LdapError::Timeout { .. } => "time-out",
        LdapError::Io { .. } | LdapError::EndOfStream => "the connection was lost",
        LdapError::ResultRecv { .. } | LdapError::OpSend { .. } => "the connection was closed",
        _ => "the answer cannot be read",
    }
}

pub(super) fn trust(target: &Target) -> Result<TlsTrust, DriverError> {
    TlsTrust::new(target, tls::VERSIONS)
}

/// One handshake for the pre-check, to say which protocol protects the session.
pub(super) async fn handshake(target: &Target, limit: Duration) -> Result<String, DriverError> {
    let trust = trust(target)?;
    let tcp = tls::dial(target, limit).await?;
    match tokio::time::timeout(limit, trust.connect(tcp)).await {
        Ok(stream) => Ok(tls::session_text(&stream?)),
        Err(_) => Err(DriverError::unreachable("TLS: time-out")),
    }
}

impl Session {
    pub async fn open(target: &Target, times: Timeouts) -> Result<Self, DriverError> {
        let (config, name) = trust(target)?.client();
        let name = name.to_str();
        // The URL only names the certificate: the connection is the one dialled here.
        let name = if !name.contains(':') {
            name.into_owned()
        } else if target.option(tls::OPT_FINGERPRINT).is_some() {
            "pinned.invalid".to_owned()
        } else {
            return Err(DriverError::config(
                "an IPv6 address needs the certificate fingerprint or tls_server_name",
            ));
        };
        let url = format!("ldaps://{name}:{}", target.port);
        let connect = async {
            let tcp = tls::dial(target, times.connect).await?;
            let tcp = tcp
                .into_std()
                .map_err(|_| DriverError::unreachable("no connection"))?;
            let settings = LdapConnSettings::new()
                .set_config(config)
                .set_std_stream(ldap3::StdStream::Tcp(tcp));
            LdapConnAsync::with_settings(settings, &url)
                .await
                .map_err(|e| match e {
                    LdapError::Io { source } => tls::handshake_error(&source),
                    e => DriverError::unreachable(format!("no connection: {}", why(&e))),
                })
        };
        let (connection, ldap) = tokio::time::timeout(times.connect, connect)
            .await
            .map_err(|_| DriverError::unreachable("no connection: time-out"))??;
        ldap3::drive!(connection);
        let mut session = Self {
            ldap,
            command: times.command,
            base: String::new(),
            domain: String::new(),
            level: None,
            vendor: None,
            now: None,
        };
        let wanted = [
            "defaultNamingContext",
            "domainFunctionality",
            "currentTime",
            "vendorName",
        ];
        let root = session
            .search("", Scope::Base, "(objectClass=*)", &wanted)
            .await?;
        let not_ad = || {
            DriverError::refused(
                "not_supported",
                "the server is not a domain controller of Active Directory",
            )
        };
        let root = root.first().ok_or_else(not_ad)?;
        session.base = root.text("defaultNamingContext").ok_or_else(not_ad)?;
        session.domain = rules::domain_of(&session.base).ok_or_else(not_ad)?;
        session.level = root.text("domainFunctionality");
        session.vendor = root.text("vendorName").map(|v| tls::plain(&v));
        session.now = root.text("currentTime").and_then(|t| rules::time_of(&t));
        Ok(session)
    }

    /// A simple bind. An empty password would be an anonymous bind that "succeeds": never sent.
    pub async fn bind(&mut self, login: &Login) -> TestOutcome {
        if login.password.expose().is_empty() || login.username.trim().is_empty() {
            return TestOutcome::Blocked("an empty name or password is never sent".to_owned());
        }
        let name = rules::bind_name(&login.username, &self.domain);
        let bind = self.ldap.simple_bind(&name, login.password.expose());
        match tokio::time::timeout(self.command, bind).await {
            Ok(Ok(result)) => rules::bind_outcome(result.rc, &result.text),
            Ok(Err(e)) => TestOutcome::Unreachable(format!("sign-in: {}", why(&e))),
            Err(_) => TestOutcome::Unreachable("sign-in: time-out".to_owned()),
        }
    }

    /// Entries only: what refers to another server is dropped, not followed.
    pub async fn search(
        &mut self,
        base: &str,
        scope: Scope,
        filter: &str,
        attributes: &[&str],
    ) -> Result<Vec<Entry>, DriverError> {
        let failed = |why: &str| DriverError::unreachable(format!("reading failed: {why}"));
        let read = self.ldap.search(base, scope, filter, attributes.to_vec());
        let answer = tokio::time::timeout(self.command, read)
            .await
            .map_err(|_| failed("time-out"))?
            .map_err(|e| failed(why(&e)))?;
        // Code 10 would be "ask another server": `success()` of ldap3 lets it pass.
        if answer.1.rc != 0 {
            return Err(failed(&format!("result code {}", answer.1.rc)));
        }
        Ok(answer
            .0
            .into_iter()
            .filter(|e| !e.is_ref() && !e.is_intermediate())
            .map(|e| Entry::new(SearchEntry::construct(e)))
            .collect())
    }

    /// Every entry that the name of an account stands for.
    pub async fn find(&mut self, name: &str) -> Result<Vec<Entry>, DriverError> {
        let filter = rules::filter(name, &self.domain)?;
        let base = self.base.clone();
        self.search(&base, Scope::Subtree, &filter, &ACCOUNT).await
    }

    pub async fn groups(&mut self, dn: &str) -> Result<Groups, DriverError> {
        let token = self
            .search(dn, Scope::Base, "(objectClass=*)", &["tokenGroups"])
            .await?;
        let filter = format!(
            "(&(objectClass=group)(member:{IN_CHAIN}:={}))",
            rules::escape(dn)
        );
        let base = self.base.clone();
        let chain = self
            .search(&base, Scope::Subtree, &filter, &["objectSid"])
            .await?;
        Ok(Groups {
            token: token
                .first()
                .map(|e| e.all("tokenGroups").to_vec())
                .unwrap_or_default(),
            chain: chain
                .iter()
                .map(|g| g.all("objectSid").first().cloned())
                .collect(),
        })
    }

    /// The SID of the account that signed in.
    pub async fn me(&mut self) -> Result<Vec<u8>, DriverError> {
        let unknown = || {
            DriverError::refused(
                "not_supported",
                "the domain controller does not say who the rotation account is",
            )
        };
        let ask = ldap3::exop::Exop {
            name: Some(WHO_AM_I.to_owned()),
            val: None,
        };
        let told = tokio::time::timeout(self.command, self.ldap.extended(ask))
            .await
            .map_err(|_| DriverError::unreachable("reading: time-out"))?
            .map_err(|e| DriverError::unreachable(why(&e)))?;
        if told.1.rc != 0 {
            return Err(unknown());
        }
        let text = told.0.val.and_then(|v| String::from_utf8(v).ok());
        // "u:DOMAIN\name"
        let name = text.as_deref().and_then(|t| t.strip_prefix("u:"));
        let name = name.and_then(|t| t.rsplit('\\').next());
        let name = name.filter(|n| !n.is_empty()).ok_or_else(unknown)?;
        let filter = format!("(sAMAccountName={})", rules::escape(name));
        let base = self.base.clone();
        let found = self
            .search(&base, Scope::Subtree, &filter, &["objectSid"])
            .await?;
        match found.as_slice() {
            [one] => one.all("objectSid").first().cloned().ok_or_else(unknown),
            _ => Err(unknown()),
        }
    }

    /// The one change. The server cannot be told to give a change up: once it was sent, a time-out
    /// or a lost connection leaves it open whether it is made, now or later.
    pub async fn replace_password(
        &mut self,
        dn: &str,
        value: &[u8],
    ) -> Result<(u32, String), DriverError> {
        let mods = vec![ldap3::Mod::Replace(
            b"unicodePwd".as_slice(),
            [value].into(),
        )];
        match tokio::time::timeout(self.command, self.ldap.modify(dn, mods)).await {
            Ok(Ok(result)) => Ok((result.rc, result.text)),
            Ok(Err(e)) => Err(DriverError::unknown(format!(
                "the change got no answer: {}",
                why(&e)
            ))),
            Err(_) => Err(DriverError::unknown("the change got no answer: time-out")),
        }
    }

    /// The user accounts of the domain, a page at a time.
    pub async fn users(&mut self) -> Result<Vec<Entry>, DriverError> {
        let failed = || DriverError::unreachable("listing the accounts failed");
        let paged: Vec<Box<dyn Adapter<'_, _, _>>> = vec![
            Box::new(EntriesOnly::new()),
            Box::new(PagedResults::new(500)),
        ];
        let read = async {
            let mut search = self
                .ldap
                .streaming_search_with(
                    paged,
                    &self.base,
                    Scope::Subtree,
                    "(&(objectCategory=person)(objectClass=user))",
                    ACCOUNT.to_vec(),
                )
                .await
                .map_err(|_| failed())?;
            let mut out = Vec::new();
            while let Some(found) = search.next().await.map_err(|_| failed())? {
                if out.len() >= MOST_DISCOVERED {
                    return Err(DriverError::refused(
                        "not_supported",
                        "the domain has more accounts than can be listed",
                    ));
                }
                out.push(Entry::new(SearchEntry::construct(found)));
            }
            search.finish().await.success().map_err(|_| failed())?;
            Ok(out)
        };
        tokio::time::timeout(self.command, read)
            .await
            .map_err(|_| failed())?
    }

    pub async fn close(mut self) {
        tokio::time::timeout(Duration::from_secs(2), self.ldap.unbind())
            .await
            .ok();
    }
}
