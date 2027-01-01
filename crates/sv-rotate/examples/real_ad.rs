//! The Active Directory driver against a real domain controller in a throw-away container with
//! made-up accounts (`docs/rotation.md`). It changes passwords: never point it at anything else.
//! SV_AD_ADDR=127.0.0.1:port, SV_AD_FINGERPRINT=sha256 of the certificate, SV_AD_LOGINS=file with
//! `name=password` lines, SV_AD_CONTAINER=name whose log is searched for passwords.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use async_trait::async_trait;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sv_rotate::driver::{
    Access, Capabilities, Certainty, Change, DenyList, Driver, DriverError, Presented, Target,
    TestOutcome,
};
use sv_rotate::drivers::ad::ActiveDirectoryDriver;
use sv_rotate::engine::{Engine, Job};
use sv_rotate::password;
use sv_rotate::secret::{Login, Secret, SecretFields};
use sv_rotate::service::{CheckState, Service, check_service};
use sv_rotate::store::{MemoryStore, RotationStore, StoreError};
use sv_rotate::trial::{TrialReport, TrialStore, trial};
use sv_types::{DiscoveredAccount, RotationPrecheck, RotationStrategy, TimeMs};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const SPECIAL: &str = "app (kế toán)";

/// Everything printed, to search it for passwords at the end.
#[derive(Default)]
struct Out {
    text: Mutex<String>,
    failed: AtomicBool,
}

impl Out {
    fn say(&self, line: impl AsRef<str>) {
        println!("{}", line.as_ref());
        let mut text = self.text.lock().unwrap();
        text.push_str(line.as_ref());
        text.push('\n');
    }
    fn result(&self, name: &str, good: bool, detail: impl AsRef<str>) {
        let word = if good { "PASS" } else { "FAIL" };
        self.failed.fetch_or(!good, Ordering::SeqCst);
        self.say(format!("RESULT {name}: {word} - {}", detail.as_ref()));
    }
}

/// The driver, with every new password kept so that the logs can be searched for it.
struct Recorder {
    inner: ActiveDirectoryDriver,
    made: Mutex<Vec<Secret>>,
}

#[async_trait]
impl Driver for Recorder {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    fn check_target(&self, target: &Target) -> Result<(), DriverError> {
        self.inner.check_target(target)
    }
    fn account_key(&self, target: &Target, account: &str) -> String {
        self.inner.account_key(target, account)
    }
    async fn describe(
        &self,
        target: &Target,
        access: Access<'_>,
        account: &str,
    ) -> RotationPrecheck {
        self.inner.describe(target, access, account).await
    }
    async fn set(&self, target: &Target, change: Change<'_>) -> Result<(), DriverError> {
        self.made.lock().unwrap().push(change.new.clone());
        self.inner.set(target, change).await
    }
    async fn test(&self, target: &Target, login: &Login) -> TestOutcome {
        self.inner.test(target, login).await
    }
    async fn probe(&self, target: &Target) -> Result<Presented, DriverError> {
        self.inner.probe(target).await
    }
    async fn clock(&self, target: &Target, login: &Login) -> Result<Option<TimeMs>, DriverError> {
        self.inner.clock(target, login).await
    }
    async fn discover(
        &self,
        target: &Target,
        admin: &Login,
    ) -> Result<Vec<DiscoveredAccount>, DriverError> {
        self.inner.discover(target, admin).await
    }
}

struct NoStore;
#[async_trait]
impl TrialStore for NoStore {
    async fn save(&self, _report: &TrialReport) -> Result<(), StoreError> {
        Ok(())
    }
}

struct Run {
    out: Out,
    driver: Arc<Recorder>,
    store: Arc<MemoryStore>,
    engine: Engine,
    target: Target,
    logins: HashMap<String, String>,
    admin: Login,
}

impl Run {
    fn login(&self, name: &str) -> Login {
        Login::new(name, Secret::new(self.logins[name].clone()))
    }
    fn fields(&self, name: &str) -> SecretFields {
        SecretFields::new()
            .with("username", name)
            .with("password", self.logins[name].clone())
    }
    fn fresh(&self, account: &str) -> Secret {
        let rules = self.driver.capabilities().rules;
        password::generate(&rules, 32, account).unwrap()
    }
    async fn current(&self, secret: &str) -> Login {
        let stored = self.store.load(secret).await.unwrap();
        stored.current.unwrap().login().unwrap()
    }
    fn job(&self, secret: &str, admin: &str) -> Job {
        let mut job = Job::new(secret, self.driver.clone(), vec![self.target.clone()]);
        job.admin = Some(self.login(admin));
        job.admin_version = "1".to_owned();
        job.force = true;
        job.overlap = Duration::ZERO;
        job
    }
    async fn set(&self, target: &Target, account: &str, new: &Secret) -> Result<(), DriverError> {
        let change = Change {
            access: Access::Admin(&self.admin),
            account,
            new,
            change_id: "real-run",
        };
        self.driver.set(target, change).await
    }
    async fn test(&self, login: &Login) -> TestOutcome {
        self.driver.test(&self.target, login).await
    }
    async fn old_word(&self, old: &Login) -> (bool, &'static str) {
        match self.test(old).await {
            TestOutcome::Rejected => (true, "old password refused"),
            TestOutcome::Accepted => (true, "old password still accepted"),
            _ => (false, "old password: no clear answer"),
        }
    }

    /// One rotation of one account through the engine of the vault.
    async fn change(&self, name: &str, account: &str) {
        // One account belongs to one secret: the same secret for every step of this program.
        let secret = format!("s-{account}");
        let stored = self.store.load(&secret).await.ok();
        if stored.and_then(|s| s.current).is_none() {
            self.store.put_current(&secret, self.fields(account));
        }
        let old = self.current(&secret).await;
        match self.engine.run(&self.job(&secret, "svc-rotate")).await {
            Ok(_) => {
                let new = self.current(&secret).await;
                let accepted = self.test(&new).await == TestOutcome::Accepted;
                let changed = new.password.expose() != old.password.expose();
                self.out
                    .result(name, changed, format!("account {account} rotated"));
                self.out.result(
                    &format!("{name}, new accepted"),
                    accepted,
                    "sign-in with the new password",
                );
                let (good, word) = self.old_word(&old).await;
                self.out.result(&format!("{name}, old"), good, word);
            }
            Err(e) => self.out.result(name, false, e.to_string()),
        }
    }
}

/// A TLS server with another certificate. Counts what arrives inside TLS: a bind would be there.
async fn impostor() -> (u16, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let made = rcgen::generate_simple_self_signed(vec!["dc1.example.test".to_owned()]).unwrap();
    let cert = CertificateDer::from(made.cert.der().to_vec());
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (seen, bytes) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (seen2, bytes2) = (seen.clone(), bytes.clone());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            seen2.fetch_add(1, Ordering::SeqCst);
            if let Ok(mut tls) = acceptor.accept(tcp).await {
                let mut buffer = [0u8; 4096];
                while let Ok(n @ 1..) = tls.read(&mut buffer).await {
                    bytes2.fetch_add(n, Ordering::SeqCst);
                }
            }
        }
    });
    (port, seen, bytes)
}

/// Forwards to the domain controller and notes the length of every TLS record of the client. With
/// `cut`: the record of that number is still sent on, then the client loses the connection.
async fn proxy(server: String, cut: Option<usize>) -> (u16, Arc<Mutex<Vec<usize>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let lengths = Arc::new(Mutex::new(Vec::new()));
    let seen = lengths.clone();
    tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let upstream = TcpStream::connect(server).await.unwrap();
        let (mut from_client, mut to_client) = client.into_split();
        let (mut from_server, mut to_server) = upstream.into_split();
        let back = tokio::spawn(async move {
            tokio::io::copy(&mut from_server, &mut to_client).await.ok();
        });
        let mut number = 0;
        loop {
            let mut record = vec![0u8; 5];
            if from_client.read_exact(&mut record).await.is_err() {
                break;
            }
            let length = usize::from(u16::from_be_bytes([record[3], record[4]]));
            record.resize(5 + length, 0);
            if from_client.read_exact(&mut record[5..]).await.is_err() {
                break;
            }
            seen.lock().unwrap().push(length);
            if cut == Some(number) {
                // No answer reaches the client any more, but the server gets the whole change.
                back.abort();
                to_server.write_all(&record).await.ok();
                drop(from_client);
                tokio::time::sleep(Duration::from_secs(3)).await;
                break;
            }
            if to_server.write_all(&record).await.is_err() {
                break;
            }
            number += 1;
        }
    });
    (port, lengths)
}

async fn check_and_trial(run: &Run) {
    let service = Service {
        driver: run.driver.clone(),
        instances: vec![run.target.clone()],
        admin: Some(run.login("svc-rotate")),
        admin_version: "1".to_owned(),
        allow_privileged: false,
    };
    let items = check_service(&run.engine, &service, &run.login("app")).await;
    for i in &items {
        let problem = i.problem.clone().unwrap_or_default();
        run.out.say(format!(
            "  check {:?} {:?} {problem} {}",
            i.code, i.state, i.message
        ));
    }
    let good = !items.is_empty()
        && items
            .iter()
            .all(|i| matches!(i.state, CheckState::Ok | CheckState::Warning));
    run.out
        .result("check", good, "no line of the checklist failed");
    let seen = run
        .driver
        .describe(&run.target, Access::Admin(&run.admin), "app")
        .await;
    run.out.say(format!(
        "  precheck {}",
        serde_json::to_string(&seen).unwrap()
    ));

    run.store.put_current("s-app", run.fields("app"));
    match trial(&run.engine, &service, "s-app", "app", None, &NoStore).await {
        Ok(report) => {
            run.out.say(format!(
                "  trial {}",
                serde_json::to_string(&report).unwrap()
            ));
            run.out
                .result("trial", report.passed(), "all steps of the trial");
        }
        Err(e) => run.out.result("trial", false, e.to_string()),
    }
    // The trial changes twice and stores what it set.
    let kept = run.test(&run.current("s-app").await).await;
    run.out.result(
        "trial, account left as stored",
        kept == TestOutcome::Accepted,
        "the stored password of the trial account signs in",
    );
}

async fn two_in_turn(run: &Run) {
    let first = run.fields("app-a").with("alternate_username", "app-b");
    run.store.put_current("pair", first);
    let mut job = run.job("pair", "svc-rotate");
    job.strategy = RotationStrategy::AlternatingUsers;
    let mut names = Vec::new();
    let mut before: Option<Login> = None;
    let mut good = true;
    for _ in 0..2 {
        match run.engine.run(&job).await {
            Ok(_) => {
                let now = run.current("pair").await;
                good &= run.test(&now).await == TestOutcome::Accepted;
                // The account of the turn before keeps working.
                if let Some(former) = &before {
                    good &= run.test(former).await == TestOutcome::Accepted;
                }
                names.push(now.username.clone());
                before = Some(now);
            }
            Err(e) => {
                run.out.say(format!("  two accounts: {e}"));
                good = false;
            }
        }
    }
    good &= names == ["app-b", "app-a"];
    run.out.result(
        "two accounts in turn",
        good,
        format!("current account after each run: {names:?}, both sign in"),
    );
}

async fn wrong_certificate(run: &Run) {
    let (port, connections, bytes) = impostor().await;
    // The vault still trusts the certificate of the real domain controller.
    let mut fake = run.target.clone();
    fake.port = port;
    let checked = run
        .driver
        .describe(&fake, Access::Admin(&run.admin), "app")
        .await;
    let changed = run.set(&fake, "app", &run.fresh("app")).await;
    let tested = run.driver.test(&fake, &run.login("app")).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let refused = checked.problems.iter().any(|p| p.code == "tls_not_trusted")
        && changed.as_ref().is_err_and(|e| e.code == "tls_not_trusted")
        && matches!(tested, TestOutcome::Unreachable(_));
    let (n, b) = (
        connections.load(Ordering::SeqCst),
        bytes.load(Ordering::SeqCst),
    );
    run.out.result(
        "wrong certificate",
        refused && n >= 3 && b == 0,
        format!(
            "check, change, sign-in refused; {n} connections, {b} bytes inside TLS, 0 binds seen"
        ),
    );
}

async fn no_connection(run: &Run) {
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut gone = run.target.clone();
    gone.port = free.local_addr().unwrap().port();
    drop(free);
    let changed = run.set(&gone, "app", &run.fresh("app")).await;
    let good = changed
        .as_ref()
        .is_err_and(|e| e.code == "unreachable" && e.certainty == Certainty::NotApplied);
    let text = changed.err().map(|e| e.message).unwrap_or_default();
    run.out
        .result("no connection", good, format!("not applied: {text}"));
}

async fn right_missing(run: &Run) {
    let now = run.current("s-app").await;
    let failed = run.engine.run(&run.job("s-app", "svc-norights")).await;
    let text = failed.err().map(|e| e.to_string()).unwrap_or_default();
    let direct = {
        let admin = run.login("svc-norights");
        let new = run.fresh("app");
        let change = Change {
            access: Access::Admin(&admin),
            account: "app",
            new: &new,
            change_id: "real-run",
        };
        run.driver.set(&run.target, change).await
    };
    let code = direct.as_ref().err().map_or("none", |e| e.code);
    let stays = run.test(&now).await == TestOutcome::Accepted;
    run.out.result(
        "right missing",
        code == "missing_right" && !text.is_empty() && stays,
        format!("code {code}, the password stays; engine: {text}"),
    );
}

async fn protected_and_names(run: &Run) {
    let mut good = true;
    for (account, code) in [
        ("Administrator", "denied_account"),
        ("krbtgt", "privileged_account"),
        ("pc1$", "denied_account"),
        ("app-nested", "privileged_account"),
        ("svc-rotate", "denied_account"),
        ("svc-rotate@example.test", "denied_account"),
    ] {
        let got = run.set(&run.target, account, &run.fresh("xx")).await;
        let (seen, text) =
            got.map_or_else(|e| (e.code, e.message), |()| ("CHANGED", String::new()));
        run.out.say(format!("  protected {account}: {seen} {text}"));
        good &= seen == code;
    }
    for name in ["Administrator", "app-nested", "svc-rotate"] {
        good &= run.test(&run.login(name)).await == TestOutcome::Accepted;
    }
    run.out.result(
        "protected account refused",
        good,
        "built-in, krbtgt, computer, nested Domain Admins member, rotation account; sign-ins kept",
    );

    let mut good = true;
    for name in [
        "*",
        "app*",
        "app)(objectClass=*",
        "app\\",
        "EXAMPLE\\app",
        "app\0",
        "john.smith@example.test",
        "nobody",
    ] {
        let got = run.set(&run.target, name, &run.fresh("xx")).await;
        let seen = got.map_or_else(|e| e.code, |()| "CHANGED");
        run.out.say(format!("  name {name:?}: {seen}"));
        good &= seen != "CHANGED";
    }
    good &= run.test(&run.login("jsmith")).await == TestOutcome::Accepted;
    run.out.result(
        "strange names",
        good,
        "filter characters, a domain before a backslash and a second spelling change nothing",
    );
    run.change(
        "strange names, account with spaces, brackets and unicode",
        SPECIAL,
    )
    .await;
}

/// The other name of the same account: its userPrincipalName.
async fn principal_name(run: &Run) {
    let new = run.fresh("app-a");
    let name = "app-a@example.test";
    let set = run.set(&run.target, name, &new).await;
    let text = set.as_ref().err().map_or("changed", |e| e.code);
    let good = set.is_ok()
        && run.test(&Login::new(name, new.clone())).await == TestOutcome::Accepted
        && run.test(&Login::new("app-a", new)).await == TestOutcome::Accepted;
    run.out.result(
        "userPrincipalName",
        good,
        format!("{name}: {text}; signs in by both names"),
    );
}

async fn cut_after_modify(run: &Run) {
    let server = format!("{}:{}", run.target.host, run.target.port);
    let through = |port| {
        let mut t = run.target.clone();
        t.port = port;
        t
    };
    // Which record is the change: the one that grows with the length of the password.
    let mut runs = Vec::new();
    for length in [40, 100] {
        let (port, lengths) = proxy(server.clone(), None).await;
        let rules = run.driver.capabilities().rules;
        let new = password::generate(&rules, length, "jsmith").unwrap();
        if let Err(e) = run.set(&through(port), "jsmith", &new).await {
            run.out
                .result("connection cut after the modify", false, e.message);
            return;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let seen = lengths.lock().unwrap().clone();
        runs.push(seen);
    }
    let grown: Vec<usize> = (0..runs[0].len().min(runs[1].len()))
        .filter(|&i| runs[1][i] >= runs[0][i] + 120)
        .collect();
    let [number] = grown[..] else {
        run.out.result(
            "connection cut after the modify",
            false,
            format!("the record of the change was not found: {runs:?}"),
        );
        return;
    };
    let (port, _) = proxy(server.clone(), Some(number)).await;
    let new = run.fresh("jsmith");
    let got = run.set(&through(port), "jsmith", &new).await;
    let (unknown, text) = match got {
        Err(e) => (e.certainty == Certainty::Unknown, e.message),
        Ok(()) => (false, "reported as made".to_owned()),
    };
    tokio::time::sleep(Duration::from_secs(4)).await;
    let after = run.test(&Login::new("jsmith", new)).await;
    let live = match after {
        TestOutcome::Accepted => "the server did make the change",
        TestOutcome::Rejected => "the new password is not accepted",
        _ => "no clear answer",
    };
    run.out.result(
        "connection cut after the modify",
        unknown,
        format!("outcome unknown ({text}); afterwards: {live}"),
    );
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let env = |name: &str| std::env::var(name).map_err(|_| format!("set {name}"));
    let (host, port) = env("SV_AD_ADDR")?
        .rsplit_once(':')
        .map(|(h, p)| (h.to_owned(), p.parse::<u16>()))
        .ok_or("SV_AD_ADDR is host:port")?;
    let fingerprint = env("SV_AD_FINGERPRINT")?;
    let options = BTreeMap::from([("tls_fingerprint_sha256".to_owned(), fingerprint)]);
    let mut target = Target::one(&host, port?, &options)?;
    // Loopback is for tests only.
    target.local = true;
    let logins: HashMap<String, String> = std::fs::read_to_string(env("SV_AD_LOGINS")?)?
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(n, p)| (n.to_owned(), p.to_owned()))
        .collect();
    let driver = Arc::new(Recorder {
        inner: ActiveDirectoryDriver::new(DenyList::new(Vec::<String>::new())),
        made: Mutex::default(),
    });
    let store = Arc::new(MemoryStore::new());
    let admin = Login::new("svc-rotate", Secret::new(logins["svc-rotate"].clone()));
    let run = Run {
        out: Out::default(),
        driver,
        engine: Engine::new(store.clone()),
        store,
        target,
        logins,
        admin,
    };

    let presented = run.driver.probe(&run.target).await?;
    run.out.say(format!(
        "  certificate of the server: {:?} {:?}",
        presented.version, presented.certificate
    ));
    check_and_trial(&run).await;
    run.change("change", "app").await;
    two_in_turn(&run).await;
    wrong_certificate(&run).await;
    no_connection(&run).await;
    right_missing(&run).await;
    protected_and_names(&run).await;
    principal_name(&run).await;
    cut_after_modify(&run).await;
    match run.driver.discover(&run.target, &run.admin).await {
        Ok(found) => run.out.result(
            "discover",
            found.len() > 5,
            format!("{} accounts", found.len()),
        ),
        Err(e) => run.out.result("discover", false, e.message),
    }

    // No password, old or new, in what was printed or in the log of the domain controller.
    let mut text = run.out.text.lock().unwrap().clone();
    let mut source = "the output of this program";
    if let Ok(container) = env("SV_AD_CONTAINER") {
        let log = std::process::Command::new("docker")
            .args(["logs", &container])
            .output()?;
        if !log.status.success() || (log.stdout.is_empty() && log.stderr.is_empty()) {
            run.out.result(
                "no password in logs",
                false,
                "the log of the container was not read",
            );
        }
        text.push_str(&String::from_utf8_lossy(&log.stdout));
        text.push_str(&String::from_utf8_lossy(&log.stderr));
        source = "the output of this program and the log of the container";
    }
    let made = run.driver.made.lock().unwrap().clone();
    let all = run
        .logins
        .values()
        .map(String::as_str)
        .chain(made.iter().map(Secret::expose));
    let found = all.clone().filter(|p| text.contains(p)).count();
    run.out.result(
        "no password in logs",
        found == 0,
        format!(
            "{found} of {} passwords found in {source} ({} bytes)",
            all.count(),
            text.len()
        ),
    );
    if run.out.failed.load(Ordering::SeqCst) {
        return Err("at least one result failed".into());
    }
    Ok(())
}
