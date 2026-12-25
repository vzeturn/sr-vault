//! Cases L1 to L12 of docs/tests/sv-auth.md against a real Active Directory domain controller (Samba)
//! in a container that is made for this run and removed after it. All names and passwords are made up;
//! the passwords and certificates are new for every run.
//!
//! `docker build -t sv-test-samba crates/sv-auth/tests/samba`, then
//! `cargo test -p sv-auth --test ldap_ad -- --ignored`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[allow(dead_code)]
#[path = "oidc/fixture.rs"]
mod microsoft;

use std::io::Write as _;
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sv_auth::crypto::random_token;
use sv_auth::ldap::{AccountGate, LdapDirectory, PasswordDirectory};
use sv_auth::{AuthError, Principal, Refusal, Secret, SystemClock};
use sv_types::{LdapMode, LdapSettings};

const BASE: &str = "DC=vault,DC=test";
const FILTER: &str = "(&(objectCategory=person)(objectClass=user)\
                      (|(sAMAccountName={user})(userPrincipalName={user})))";
const ODD_GROUP: &str = "Ops\\, (EU) *";

fn docker(args: &[&str]) -> String {
    let out = Command::new("docker").args(args).output().expect("docker");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let error = String::from_utf8_lossy(&out.stderr);
    // The arguments can hold a (made-up) password, so only the first ones are named.
    assert!(
        out.status.success(),
        "docker {:?}: {text}{error}",
        &args[..3.min(args.len())]
    );
    text
}

/// Mixed characters, as the password rules of a domain ask for.
fn password() -> String {
    format!("Aa1{}", random_token().unwrap().expose())
}

struct Controller {
    name: String,
    ca: String,
    ldap: u16,
    ldaps: u16,
    service: String,
    person: String,
}

impl Drop for Controller {
    fn drop(&mut self) {
        let removed = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .output();
        assert!(
            removed.is_ok_and(|o| o.status.success()),
            "container is left over"
        );
    }
}

impl Controller {
    fn run(&self, args: &[&str]) -> String {
        let mut all = vec!["exec", self.name.as_str()];
        all.extend_from_slice(args);
        docker(&all)
    }

    fn put(&self, path: &str, text: &str) {
        let mut child = Command::new("docker")
            .args([
                "exec",
                "-i",
                &self.name,
                "sh",
                "-c",
                "cat > \"$1\" && chmod 600 \"$1\"",
                "sh",
                path,
            ])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }

    fn start() -> Self {
        let name = format!("sv-test-samba-{}", uuid::Uuid::new_v4().simple());
        docker(&[
            "run",
            "-d",
            "-m",
            "768m",
            "--name",
            &name,
            "--hostname",
            "dc1",
            "-p",
            "127.0.0.1::389",
            "-p",
            "127.0.0.1::636",
            "sv-test-samba",
        ]);
        let mut c = Self {
            name,
            ca: String::new(),
            ldap: 0,
            ldaps: 0,
            service: password(),
            person: password(),
        };
        let port = |p: &str| -> u16 {
            let text = docker(&["port", &c.name, p]);
            text.lines()
                .next()
                .unwrap()
                .rsplit(':')
                .next()
                .unwrap()
                .trim()
                .parse()
                .unwrap()
        };
        (c.ldap, c.ldaps) = (port("389"), port("636"));
        c.provision();
        c.people();
        c.wait();
        c
    }

    fn provision(&mut self) {
        self.run(&["rm", "-f", "/etc/samba/smb.conf"]);
        self.run(&[
            "samba-tool",
            "domain",
            "provision",
            "--realm=VAULT.TEST",
            "--domain=VAULT",
            "--server-role=dc",
            "--dns-backend=NONE",
            "--host-name=dc1",
            &format!("--adminpass={}", password()),
            "--option=vfs objects = dfs_samba4 acl_xattr xattr_tdb",
            "--option=log level = 1 auth_audit:3",
        ]);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        self.ca = ca.self_signed(&ca_key).unwrap().pem();
        let key = rcgen::KeyPair::generate().unwrap();
        let issuer = rcgen::Issuer::new(ca, ca_key);
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        let dir = "/var/lib/samba/private/tls";
        self.run(&["mkdir", "-p", dir]);
        self.put(&format!("{dir}/key.pem"), &key.serialize_pem());
        self.put(&format!("{dir}/cert.pem"), &cert.pem());
        self.put(&format!("{dir}/ca.pem"), &self.ca);
    }

    fn people(&self) {
        let tool = |args: &[&str]| {
            let mut all = vec!["samba-tool"];
            all.extend_from_slice(args);
            self.run(&all);
        };
        tool(&[
            "domain",
            "passwordsettings",
            "set",
            "--account-lockout-threshold=3",
            "--account-lockout-duration=30",
            "--reset-account-lockout-after=30",
        ]);
        tool(&["user", "create", "svc-vault", &self.service]);
        for who in ["alice", "bob", "carol", "dave", "erin", "frank", "hank"] {
            tool(&["user", "create", who, &self.person]);
        }
        tool(&["user", "disable", "bob"]);
        tool(&["user", "setexpiry", "carol", "--days=0"]);
        let new = format!("--newpassword={}", self.person);
        tool(&[
            "user",
            "setpassword",
            "erin",
            &new,
            "--must-change-at-next-login",
        ]);
        tool(&[
            "user",
            "rename",
            "hank",
            "--force-new-cn=O'Neil\\, Hank (x) * \\#1",
        ]);
        // samba-tool wants the name in its DN form.
        // alice and hank -> vault-inner -> vault-team -> vault-admins and the odd group
        for g in [
            "vault-inner",
            "vault-team",
            "vault-admins",
            "ops-eu",
            "vault-other",
        ] {
            tool(&["group", "add", g]);
        }
        tool(&["group", "addmembers", "vault-inner", "alice,hank"]);
        tool(&["group", "addmembers", "vault-team", "vault-inner"]);
        tool(&["group", "addmembers", "vault-admins", "vault-team"]);
        tool(&["group", "addmembers", "ops-eu", "vault-team"]);
        tool(&[
            "group",
            "rename",
            "ops-eu",
            &format!("--force-new-cn={ODD_GROUP}"),
        ]);
        tool(&["group", "addmembers", "vault-other", "frank"]);
    }

    fn wait(&self) {
        let command = "samba --foreground --no-process-group --debug-stdout > /tmp/log 2>&1";
        docker(&["exec", "-d", &self.name, "sh", "-c", command]);
        let end = Instant::now() + Duration::from_secs(60);
        let d = self.directory(|_| {});
        loop {
            let ready = block(d.probe()).iter().all(Result::is_ok);
            if ready {
                return;
            }
            assert!(
                Instant::now() < end,
                "{}",
                self.run(&["tail", "-20", "/tmp/log"])
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    fn directory(&self, change: impl FnOnce(&mut LdapSettings)) -> LdapDirectory {
        let mut s = LdapSettings {
            mode: LdapMode::Always,
            urls: vec![format!("ldaps://localhost:{}", self.ldaps)],
            start_tls: false,
            ca_pem: self.ca.clone(),
            bind_dn: format!("CN=svc-vault,CN=Users,{BASE}"),
            bind_password: Some(self.service.clone()),
            base_dn: BASE.into(),
            user_filter: FILTER.into(),
            group_base_dn: String::new(),
        };
        change(&mut s);
        LdapDirectory::new(&s, Arc::new(SystemClock)).unwrap()
    }

    /// Simple binds that the server has seen.
    fn binds(&self) -> usize {
        let log = self.run(&["cat", "/tmp/log"]);
        log.lines().filter(|l| l.contains("Auth: [LDAP")).count()
    }
}

fn block<T>(f: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

/// Keeps the identities it was asked about and says the same to all of them.
struct Gate {
    open: bool,
    asked: Mutex<Vec<String>>,
}

impl AccountGate for Gate {
    fn admit(&self, identity: &str) -> bool {
        self.asked.lock().unwrap().push(identity.to_owned());
        self.open
    }
}

fn gate(open: bool) -> Gate {
    Gate {
        open,
        asked: Mutex::default(),
    }
}

fn try_in(d: &LdapDirectory, name: &str, password: &str) -> Result<Principal, AuthError> {
    block(d.check(name, &Secret::from(password), &gate(true)))
}

fn refusal(d: &LdapDirectory, name: &str, password: &str) -> Refusal {
    match try_in(d, name, password) {
        Err(AuthError::Refused(r)) => r,
        Err(e) => panic!("{name}: not a refusal: {e}"),
        Ok(p) => panic!("{name}: signed in as {}", p.login),
    }
}

fn unavailable(d: &LdapDirectory) -> &'static str {
    match try_in(d, "alice", "x") {
        Err(AuthError::Unavailable(code)) => code,
        other => panic!("{:?}", other.map(|p| p.login)),
    }
}

fn group(cn: &str) -> String {
    format!("cn={cn},cn=users,{BASE}").to_lowercase()
}

fn good_sign_ins(c: &Controller) {
    let nested = {
        let mut g = vec![
            group("vault-inner"),
            group("vault-team"),
            group("vault-admins"),
            group(ODD_GROUP),
        ];
        g.sort();
        g
    };
    let start_tls = c.directory(|s| {
        s.urls = vec![format!("ldap://localhost:{}", c.ldap)];
        s.start_tls = true;
    });
    for d in [&c.directory(|_| {}), &start_tls] {
        for name in ["alice", "ALICE", " alice ", "alice@vault.test"] {
            let p = try_in(d, name, &c.person).unwrap();
            assert_eq!(p.login, "alice@vault.test");
            assert!(p.id.starts_with("ldap:vault.test|"));
            assert_eq!(p.groups, nested);
            // R18: every spelling asks for the same account, and a closed gate keeps the password back.
            let (open, closed) = (gate(true), gate(false));
            let secret = Secret::from(c.person.as_str());
            block(d.check(name, &secret, &open)).unwrap();
            assert_eq!(*open.asked.lock().unwrap(), [p.id.as_str()]);
            let e = block(d.check(name, &secret, &closed)).unwrap_err();
            assert_eq!(e.refusal(), Some(Refusal::AccountThrottled));
        }
    }
    let d = c.directory(|_| {});
    // Special characters in the DN of the person go into the bind and into the group search.
    let hank = try_in(&d, "hank", &c.person).unwrap();
    assert_eq!(hank.groups, nested);
    let frank = try_in(&d, "frank", &c.person).unwrap();
    assert_eq!(frank.groups, [group("vault-other")]);
}

fn refused_sign_ins(c: &Controller) {
    let d = c.directory(|_| {});
    assert_eq!(refusal(&d, "alice", &password()), Refusal::BadCredentials);
    assert_eq!(refusal(&d, "alice", ""), Refusal::EmptyPassword);
    assert_eq!(refusal(&d, "bob", &c.person), Refusal::AccountDisabled);
    assert_eq!(refusal(&d, "carol", &c.person), Refusal::AccountExpired);
    assert_eq!(refusal(&d, "erin", &c.person), Refusal::PasswordExpired);
    // Three wrong passwords lock the account in the directory; then the right one does not help.
    for _ in 0..3 {
        assert_eq!(refusal(&d, "dave", &password()), Refusal::BadCredentials);
    }
    assert_eq!(refusal(&d, "dave", &c.person), Refusal::AccountLocked);
    // Attempts to change the filter find nobody, with the password of a real person.
    for name in [
        "*",
        "al*",
        "alice)(objectClass=*",
        "*)(sAMAccountName=alice",
        "alice))(|(objectClass=*",
        "\\61lice",
        "nobody",
        "CN=alice,CN=Users,DC=vault,DC=test",
        "vault-team",
        "dc1$",
    ] {
        assert_eq!(
            refusal(&d, name, &c.person),
            Refusal::UnknownAccount,
            "{name}"
        );
    }
    let both = c.directory(|s| {
        s.user_filter = "(|(sAMAccountName={user})(sAMAccountName=frank))".into();
    });
    assert_eq!(
        refusal(&both, "alice", &c.person),
        Refusal::AmbiguousAccount
    );
}

/// Service bind and one more, whether the name exists or not.
fn equal_work(c: &Controller) {
    let d = c.directory(|_| {});
    let mut seen = Vec::new();
    for name in ["alice", "nobody"] {
        let before = c.binds();
        assert!(try_in(&d, name, &password()).is_err());
        std::thread::sleep(Duration::from_millis(300));
        seen.push(c.binds() - before);
    }
    assert_eq!(seen, [2, 2]);
}

fn servers(c: &Controller) {
    let foreign = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let wrong_ca = c.directory(|s| s.ca_pem = foreign.cert.pem());
    let before = c.binds();
    assert_eq!(unavailable(&wrong_ca), "ldap_tls");
    let wrong_ca_start_tls = c.directory(|s| {
        s.ca_pem = foreign.cert.pem();
        s.urls = vec![format!("ldap://localhost:{}", c.ldap)];
        s.start_tls = true;
    });
    assert_eq!(unavailable(&wrong_ca_start_tls), "ldap_tls");
    // The certificate names "localhost" only.
    let wrong_name = c.directory(|s| s.urls = vec![format!("ldaps://127.0.0.1:{}", c.ldaps)]);
    assert_eq!(unavailable(&wrong_name), "ldap_tls");
    assert_eq!(
        c.binds(),
        before,
        "a password was sent to a server that is not trusted"
    );

    let wrong_service = c.directory(|s| s.bind_password = Some(password()));
    assert_eq!(unavailable(&wrong_service), "ldap_service_bind");

    // One server that refuses connections and one that accepts and never answers.
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent_port = silent.local_addr().unwrap().port();
    let good = format!("ldaps://localhost:{}", c.ldaps);
    let d = c.directory(|s| {
        s.urls = vec![
            format!("ldaps://localhost:{closed}"),
            format!("ldaps://localhost:{silent_port}"),
            good,
        ];
    });
    let start = Instant::now();
    assert!(try_in(&d, "alice", &c.person).is_ok());
    let first = start.elapsed();
    assert!(first < Duration::from_secs(8), "{first:?}");
    // The good server is remembered.
    let start = Instant::now();
    assert!(try_in(&d, "alice", &c.person).is_ok());
    assert!(start.elapsed() < Duration::from_secs(3));
    let states: Vec<_> = block(d.probe()).iter().map(Result::is_ok).collect();
    assert_eq!(states, [false, false, true]);

    let down = c.directory(|s| s.urls = vec![format!("ldaps://localhost:{closed}")]);
    assert_eq!(unavailable(&down), "ldap_connection");
}

/// P12: the link and every later Microsoft sign-in against the real directory.
async fn microsoft_sign_ins(c: &Controller) {
    use microsoft::{ANN, BOB, MAIN, World, settings, why};
    use sv_auth::Clock;
    use sv_auth::signin::OidcOutcome;
    let now = SystemClock.now_ms();
    let directory = |d: LdapDirectory| -> Option<Arc<dyn PasswordDirectory>> { Some(Arc::new(d)) };
    let (w, _) = World::ready(directory(c.directory(|_| {})), now).await;
    let person = Secret::from(c.person.as_str());
    let tool = |args: &[&str]| c.run(&[&["samba-tool"], args].concat());
    // P18: the name at Microsoft is held against the principal name and the mail address.
    let needs_administrator = async |name: &str| {
        w.rename(ANN, name);
        let ticket = w.ticket(ANN).await;
        let first = w.begin(&ticket, "frank", &person, 1).await.unwrap();
        first.link.unwrap().needs_administrator
    };
    assert!(needs_administrator("alice@vault.test").await);
    assert!(needs_administrator("f.example@mail.test").await);
    tool(&[
        "user",
        "rename",
        "frank",
        "--mail-address=f.example@mail.test",
    ]);
    assert!(!needs_administrator("F.Example@mail.test").await);
    assert!(!needs_administrator("Frank@Vault.test").await);
    let ticket = w.ticket(ANN).await;
    let link = |name: &'static str, password: Secret, from: u8| {
        let (w, t) = (&w, &ticket);
        async move { w.begin(t, name, &password, from).await }
    };
    let r = link("frank", Secret::new(password()), 1).await;
    assert_eq!(why(r), Some(Refusal::BadCredentials));
    let r = link("bob", person.clone(), 2).await;
    assert_eq!(why(r), Some(Refusal::AccountDisabled));
    let r = link("carol", person.clone(), 3).await;
    assert_eq!(why(r), Some(Refusal::AccountExpired));
    // Password and code, with a Microsoft sign-in afterwards.
    let begun = link("frank", person.clone(), 4).await.unwrap();
    assert!(!begun.enrolled && w.s.people().list().unwrap().is_empty());
    let new = w.second(&begun).unwrap().session.principal;
    assert!(new.microsoft.is_none() && new.id.starts_with("ldap:vault.test|"));
    let first = w.session(&MAIN, ANN).await.session.principal;
    let group = |cn: &str| format!("cn={cn},cn=users,{}", BASE.to_ascii_lowercase());
    assert_eq!(first.groups, [group("vault-other")]);
    assert!(first.person.starts_with("ldap:vault.test|"));
    let ticket = w.ticket(BOB).await;
    let r = w.begin(&ticket, "frank", &person, 5).await;
    assert_eq!(why(r), Some(Refusal::PersonConflict));
    // Groups of now, nested ones too, and another name for the same account.
    tool(&["group", "addmembers", "vault-inner", "frank"]);
    tool(&["user", "rename", "frank", "--samaccountname=francis"]);
    let later = w.session(&MAIN, ANN).await.session.principal;
    assert_eq!(
        (later.person.as_str(), later.login.contains("fran")),
        (first.person.as_str(), true)
    );
    assert_eq!(later.groups.len(), 5, "{:?}", later.groups);
    for g in ["vault-other", "vault-inner", "vault-team", "vault-admins"] {
        assert!(later.groups.contains(&group(g)), "{g}");
    }
    // The user filter keeps people out here too, and a filter with other names finds the account.
    let world = |change: fn(&mut LdapSettings)| {
        World::on(
            w.store.clone(),
            directory(c.directory(change)),
            now,
            &settings(),
        )
    };
    let without = world(|s| {
        s.user_filter = "(&(sAMAccountName={user})(!(sAMAccountName=francis)))".into();
    });
    assert_eq!(why(without.come(ANN).await), Some(Refusal::UnknownAccount));
    let bare = world(|s| s.user_filter = "sAMAccountName={user}".into());
    assert!(bare.come(ANN).await.is_ok());
    let down = world(|s| s.urls = vec!["ldaps://localhost:1".into()]);
    let r = down.come(ANN).await;
    assert!(matches!(r, Err(AuthError::Unavailable("ldap_connection"))));
    let elsewhere = world(|s| s.base_dn = "CN=Users,DC=other,DC=test".into());
    assert_eq!(
        why(elsewhere.come(ANN).await),
        Some(Refusal::UnknownAccount)
    );
    // Microsoft still says yes, the directory does not.
    tool(&["user", "disable", "francis"]);
    assert_eq!(why(w.come(ANN).await), Some(Refusal::AccountDisabled));
    tool(&["user", "enable", "francis"]);
    assert!(matches!(
        w.come(ANN).await,
        Ok(OidcOutcome::SignedIn { .. })
    ));
    tool(&["user", "delete", "francis"]);
    assert_eq!(why(w.come(ANN).await), Some(Refusal::UnknownAccount));
}

#[test]
#[ignore = "needs Docker and the image sv-test-samba, see the top of this file"]
fn active_directory() {
    let c = Controller::start();
    good_sign_ins(&c);
    refused_sign_ins(&c);
    equal_work(&c);
    servers(&c);
    block(microsoft_sign_ins(&c));
}
