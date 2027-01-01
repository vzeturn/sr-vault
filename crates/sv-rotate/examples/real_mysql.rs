//! The MySQL driver against a real MySQL or MariaDB in a throw-away container with made-up accounts
//! (`docs/rotation.md`). It changes passwords: never point it at anything else.
//! SV_MY_ADDR=127.0.0.1:port, SV_MY_FINGERPRINT=sha256 of the certificate, SV_MY_LOGINS=file with
//! `name=password` lines, SV_MY_CONTAINER=name whose logs are searched for passwords,
//! SV_MY_PLAIN_ADDR=a server without TLS (optional).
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
use sv_rotate::drivers::mysql::MysqlDriver;
use sv_rotate::engine::{Engine, Job};
use sv_rotate::password;
use sv_rotate::secret::{Login, Secret, SecretFields};
use sv_rotate::service::{CheckState, Service, check_service};
use sv_rotate::store::{MemoryStore, RotationStore, StoreError};
use sv_rotate::trial::{TrialReport, TrialStore, trial};
use sv_types::{DiscoveredAccount, RotationPrecheck, RotationStrategy, TimeMs};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ROTATOR: &str = "sv-rotate";
/// The request for TLS: the only bytes a client may send before it.
const SSL_REQUEST: usize = 36;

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
    inner: MysqlDriver,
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
    fn fresh(&self, length: u16) -> Secret {
        let rules = self.driver.capabilities().rules;
        password::generate(&rules, length, "app").unwrap()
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
    async fn set_as(
        &self,
        admin: &str,
        target: &Target,
        account: &str,
        new: &Secret,
    ) -> Result<(), DriverError> {
        let admin = self.login(admin);
        let change = Change {
            access: Access::Admin(&admin),
            account,
            new,
            change_id: "real-run",
        };
        self.driver.set(target, change).await
    }
    async fn set(&self, target: &Target, account: &str, new: &Secret) -> Result<(), DriverError> {
        self.set_as(ROTATOR, target, account, new).await
    }
    async fn test(&self, login: &Login) -> TestOutcome {
        self.driver.test(&self.target, login).await
    }
    fn at(&self, port: u16) -> Target {
        let mut other = self.target.clone();
        other.port = port;
        other
    }
}

async fn check_and_trial(run: &Run) {
    let service = Service {
        driver: run.driver.clone(),
        instances: vec![run.target.clone()],
        admin: Some(run.login(ROTATOR)),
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
    let admin = run.login(ROTATOR);
    let seen = run
        .driver
        .describe(&run.target, Access::Admin(&admin), "app")
        .await;
    run.out.say(format!(
        "  precheck {}",
        serde_json::to_string(&seen).unwrap()
    ));

    run.store.put_current("s-trial", run.fields("sv-trial"));
    match trial(&run.engine, &service, "s-trial", "sv-trial", None, &NoStore).await {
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
}

async fn change(run: &Run) {
    run.store.put_current("s-app", run.fields("app"));
    let old = run.current("s-app").await;
    if let Err(e) = run.engine.run(&run.job("s-app", ROTATOR)).await {
        return run.out.result("change", false, e.to_string());
    }
    let new = run.current("s-app").await;
    run.out.result(
        "change",
        new.password.expose() != old.password.expose(),
        "account app rotated",
    );
    run.out.result(
        "new accepted",
        run.test(&new).await == TestOutcome::Accepted,
        "sign-in with the new password",
    );
    run.out.result(
        "old refused",
        run.test(&old).await == TestOutcome::Rejected,
        "sign-in with the old password",
    );
}

async fn two_in_turn(run: &Run) {
    let first = run.fields("app_a").with("alternate_username", "app_b");
    run.store.put_current("pair", first);
    let mut job = run.job("pair", ROTATOR);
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
    good &= names == ["app_b", "app_a"];
    run.out.result(
        "two accounts in turn",
        good,
        format!("current account after each run: {names:?}, both sign in"),
    );
}

#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    clear: AtomicUsize,
    inside: AtomicUsize,
}

/// A server in the middle: passes the greeting of the real server on, then either takes TLS away
/// from it, or does TLS with its own certificate. Counts what the client sends.
async fn impostor(server: String, without_tls: bool) -> (u16, Arc<Seen>) {
    let made = rcgen::generate_simple_self_signed(vec!["db.example.test".to_owned()]).unwrap();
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
    let seen = Arc::new(Seen::default());
    let count = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            count.connections.fetch_add(1, Ordering::SeqCst);
            let mut upstream = TcpStream::connect(&server).await.unwrap();
            let mut greeting = vec![0u8; 4];
            upstream.read_exact(&mut greeting).await.unwrap();
            let length = u32::from_le_bytes([greeting[0], greeting[1], greeting[2], 0]) as usize;
            greeting.resize(4 + length, 0);
            upstream.read_exact(&mut greeting[4..]).await.unwrap();
            if without_tls {
                // Version text, its zero, 4 bytes of number, 9 of nonce: the low capabilities.
                let end = greeting[5..].iter().position(|b| *b == 0).unwrap() + 5;
                greeting[end + 1 + 4 + 9 + 1] &= !0x08;
            }
            tcp.write_all(&greeting).await.ok();
            let mut request = [0u8; SSL_REQUEST];
            let mut buffer = [0u8; 4096];
            if without_tls {
                while let Ok(n @ 1..) = tcp.read(&mut buffer).await {
                    count.clear.fetch_add(n, Ordering::SeqCst);
                }
                continue;
            }
            if tcp.read_exact(&mut request).await.is_err() {
                continue;
            }
            count.clear.fetch_add(SSL_REQUEST, Ordering::SeqCst);
            if let Ok(mut tls) = acceptor.accept(tcp).await {
                while let Ok(n @ 1..) = tls.read(&mut buffer).await {
                    count.inside.fetch_add(n, Ordering::SeqCst);
                }
            }
        }
    });
    (port, seen)
}

/// Check, change and sign-in against a server in the middle: were all three refused with `code`?
async fn all_refused(run: &Run, target: &Target, code: &str) -> bool {
    let admin = run.login(ROTATOR);
    let checked = run
        .driver
        .describe(target, Access::Admin(&admin), "app")
        .await;
    let changed = run.set(target, "app", &run.fresh(32)).await;
    let tested = run.driver.test(target, &admin).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    checked.problems.iter().any(|p| p.code == code)
        && changed.as_ref().is_err_and(|e| e.code == code)
        && matches!(tested, TestOutcome::Unreachable(_))
}

async fn certificate_and_tls(run: &Run, server: &str, plain: Option<String>) {
    let (port, seen) = impostor(server.to_owned(), false).await;
    let refused = all_refused(run, &run.at(port), "tls_not_trusted").await;
    let n = seen.connections.load(Ordering::SeqCst);
    let (clear, inside) = (
        seen.clear.load(Ordering::SeqCst),
        seen.inside.load(Ordering::SeqCst),
    );
    run.out.result(
        "wrong certificate",
        refused && n == 3 && clear == 3 * SSL_REQUEST && inside == 0,
        format!("{n} connections, only the TLS request in clear, {inside} sign-in bytes seen"),
    );
    let (port, seen) = impostor(server.to_owned(), true).await;
    let refused = all_refused(run, &run.at(port), "tls_not_offered").await;
    let clear = seen.clear.load(Ordering::SeqCst);
    run.out.result(
        "no TLS offered (greeting changed on the way)",
        refused && clear == 0,
        format!("check, change, sign-in refused; {clear} bytes of the client"),
    );
    if let Some(port) = plain.and_then(|a| a.rsplit_once(':')?.1.parse().ok()) {
        let refused = all_refused(run, &run.at(port), "tls_not_offered").await;
        run.out.result(
            "no TLS on the server refused",
            refused,
            "a real server started without TLS",
        );
    }
}

async fn no_connection(run: &Run) {
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gone = run.at(free.local_addr().unwrap().port());
    drop(free);
    let changed = run.set(&gone, "app", &run.fresh(32)).await;
    let good = changed
        .as_ref()
        .is_err_and(|e| e.code == "unreachable" && e.certainty == Certainty::NotApplied);
    let text = changed.err().map(|e| e.message).unwrap_or_default();
    run.out
        .result("no connection", good, format!("not applied: {text}"));
}

async fn right_missing(run: &Run) {
    let now = run.current("s-app").await;
    let failed = run.engine.run(&run.job("s-app", "sv-weak")).await;
    let text = failed.err().map(|e| e.to_string()).unwrap_or_default();
    let direct = run
        .set_as("sv-weak", &run.target, "app", &run.fresh(32))
        .await;
    let code = direct.err().map_or("none", |e| e.code);
    let stays = run.test(&now).await == TestOutcome::Accepted;
    run.out.result(
        "right missing",
        code == "missing_right" && !text.is_empty() && stays,
        format!("code {code}, the password stays; engine: {text}"),
    );
}

/// The same change against the server while it is read-only, set from inside the container.
async fn read_only(run: &Run, mariadb: bool) {
    const NAME: &str = "read-only server refused";
    let Ok(container) = std::env::var("SV_MY_CONTAINER") else {
        return run.out.result(NAME, false, "set SV_MY_CONTAINER");
    };
    let client = if mariadb { "mariadb" } else { "mysql" };
    let switch = |value: u8| {
        let command = format!(
            "MYSQL_PWD=\"$MYSQL_ROOT_PASSWORD\" {client} -uroot -e 'SET GLOBAL read_only={value}'"
        );
        std::process::Command::new("docker")
            .args(["exec", &container, "sh", "-c", &command])
            .output()
            .is_ok_and(|o| o.status.success())
    };
    let now = run.current("s-app").await;
    let switched = switch(1);
    let got = run.set(&run.target, "app", &run.fresh(32)).await;
    let code = got.err().map_or("none", |e| e.code);
    let back = switch(0);
    let stays = run.test(&now).await == TestOutcome::Accepted;
    run.out.result(
        NAME,
        switched && back && code == "read_only" && stays,
        format!("code {code}, the password stays"),
    );
}

async fn protected(run: &Run, mariadb: bool) {
    let mut cases = vec![
        ("root", "denied_account"),
        ("root@localhost", "denied_account"),
        ("dba", "privileged_account"),
        ("viarole", "privileged_account"),
        ("granter", "privileged_account"),
        (ROTATOR, "denied_account"),
        ("payroll", "denied_account"),
        ("nobody", "account_not_found"),
        ("locked", "account_disabled"),
    ];
    if mariadb {
        cases.push(("mariadb.sys@localhost", "denied_account"));
        cases.push(("sock", "denied_account"));
    } else {
        cases.push(("mysql.sys@localhost", "denied_account"));
        cases.push(("sysuser", "privileged_account"));
        cases.push(("second", "denied_account"));
    }
    let mut good = true;
    for (account, code) in cases {
        let got = run.set(&run.target, account, &run.fresh(32)).await;
        let (seen, text) =
            got.map_or_else(|e| (e.code, e.message), |()| ("CHANGED", String::new()));
        good &= seen == code;
        run.out.say(format!("  {account}: {seen} {text}"));
    }
    run.out.result(
        "protected account refused",
        good,
        "built-in, high rights (also through a role), the rotation account, deny list, locked, a second password",
    );
}

async fn names(run: &Run, mariadb: bool) {
    let mut good = true;
    // On MySQL also an account of the older plugin; on MariaDB every account here is one.
    let mut list = vec!["o'brien (kế toán)", "back\\slash", "a@b@%", "semi;--\"`"];
    if !mariadb {
        list.push("native");
    }
    for name in list {
        let new = run.fresh(40);
        let got = run.set(&run.target, name, &new).await;
        let accepted = run.test(&Login::new(name, new)).await;
        good &= got.is_ok() && accepted == TestOutcome::Accepted;
        let text = got.err().map_or_else(String::new, |e| e.message);
        run.out.say(format!("  {name}: {accepted:?} {text}"));
    }
    run.out.result(
        "strange names",
        good,
        "quote, backslash, @, unicode, mysql_native_password: changed and signed in",
    );

    let bare = run.set(&run.target, "twin", &run.fresh(32)).await;
    let bare = bare.err().map_or("CHANGED", |e| e.code);
    let new = run.fresh(32);
    let named = run.set(&run.target, "twin@%", &new).await.is_ok();
    let own = run.test(&Login::new("twin@%", new.clone())).await;
    let other = run.test(&Login::new("twin@192.0.2.7", new)).await;
    run.out.result(
        "same name with two hosts",
        bare == "config"
            && named
            && own == TestOutcome::Accepted
            && matches!(other, TestOutcome::Blocked(_)),
        format!(
            "without host: {bare}; twin@% changed; sign-in meant for the other host: {other:?}"
        ),
    );
}

/// Forwards to the server and notes the length of every TLS record of the client. With `cut`: the
/// record of that number is still sent on, then the client loses the connection.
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
        let mut request = [0u8; SSL_REQUEST];
        if from_client.read_exact(&mut request).await.is_err() {
            return;
        }
        to_server.write_all(&request).await.ok();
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

async fn cut_after_alter(run: &Run, server: &str) {
    const NAME: &str = "connection cut after the ALTER";
    // The first run only counts. Behind the change come the goodbye and the end of TLS.
    let (port, lengths) = proxy(server.to_owned(), None).await;
    if let Err(e) = run.set(&run.at(port), "app_a", &run.fresh(48)).await {
        return run.out.result(NAME, false, e.message);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let counted = lengths.lock().unwrap().clone();
    let Some(number) = counted.len().checked_sub(3) else {
        return run.out.result(NAME, false, "too few records seen");
    };
    let (port, lengths) = proxy(server.to_owned(), Some(number)).await;
    let new = run.fresh(48);
    let got = run.set(&run.at(port), "app_a", &new).await;
    let (unknown, text) = match got {
        Err(e) => (e.certainty == Certainty::Unknown, e.message),
        Ok(()) => (false, "reported as made".to_owned()),
    };
    // A backslash or a quote in a password makes the record a little longer.
    let cut = lengths.lock().unwrap().get(number).copied().unwrap_or(0);
    let right_record = cut.abs_diff(counted[number]) < 24;
    tokio::time::sleep(Duration::from_secs(4)).await;
    let after = run.test(&Login::new("app_a", new)).await;
    run.out.result(
        NAME,
        unknown && right_record && after == TestOutcome::Accepted,
        format!("outcome unknown ({text}); the server had made the change: {after:?}"),
    );
}

/// No password, old or new, in what was printed or in a log of the server.
fn logs(run: &Run) {
    let mut text = run.out.text.lock().unwrap().clone().into_bytes();
    let mut read = true;
    if let Ok(container) = std::env::var("SV_MY_CONTAINER") {
        let docker = |args: &[&str]| {
            std::process::Command::new("docker")
                .args(args)
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| [o.stdout, o.stderr].concat())
                .unwrap_or_default()
        };
        for file in ["general.log", "binlog.0*"] {
            let command = format!("cat /var/lib/mysql/{file}");
            let log = docker(&["exec", &container, "sh", "-c", &command]);
            read &= holds(&log, b"ALTER USER");
            run.out.say(format!("  {file}: {} bytes read", log.len()));
            text.extend(log);
        }
        let log = docker(&["logs", &container]);
        read &= !log.is_empty();
        text.extend(log);
    } else {
        read = false;
    }
    let made = run.driver.made.lock().unwrap().clone();
    let all = run
        .logins
        .values()
        .map(String::as_str)
        .chain(made.iter().map(Secret::expose));
    let found = all.clone().filter(|p| holds(&text, p.as_bytes())).count();
    run.out.result(
        "no password in logs",
        read && found == 0,
        format!(
            "{found} of {} passwords in own output, container log, general log, binary log (read \
             and showing the changes: {read}; {} bytes)",
            all.count(),
            text.len()
        ),
    );
}

fn holds(bytes: &[u8], part: &[u8]) -> bool {
    !part.is_empty() && bytes.windows(part.len()).any(|w| w == part)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let env = |name: &str| std::env::var(name).map_err(|_| format!("set {name}"));
    let server = env("SV_MY_ADDR")?;
    let (host, port) = server.rsplit_once(':').ok_or("SV_MY_ADDR is host:port")?;
    let fingerprint = env("SV_MY_FINGERPRINT")?;
    let options = BTreeMap::from([("tls_fingerprint_sha256".to_owned(), fingerprint)]);
    let mut target = Target::one(host, port.parse()?, &options)?;
    // Loopback is for tests only.
    target.local = true;
    let logins: HashMap<String, String> = std::fs::read_to_string(env("SV_MY_LOGINS")?)?
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(n, p)| (n.to_owned(), p.to_owned()))
        .collect();
    let driver = Arc::new(Recorder {
        inner: MysqlDriver::new(DenyList::new(["payroll"])),
        made: Mutex::default(),
    });
    let store = Arc::new(MemoryStore::new());
    let run = Run {
        out: Out::default(),
        driver,
        engine: Engine::new(store.clone()),
        store,
        target,
        logins,
    };

    let presented = run.driver.probe(&run.target).await?;
    let version = presented.version.clone().unwrap_or_default();
    run.out.say(format!(
        "  certificate of the server: {version} {:?}",
        presented.certificate
    ));
    check_and_trial(&run).await;
    change(&run).await;
    two_in_turn(&run).await;
    certificate_and_tls(&run, &server, env("SV_MY_PLAIN_ADDR").ok()).await;
    no_connection(&run).await;
    right_missing(&run).await;
    read_only(&run, version.contains("MariaDB")).await;
    protected(&run, version.contains("MariaDB")).await;
    names(&run, version.contains("MariaDB")).await;
    cut_after_alter(&run, &server).await;
    let admin = run.login(ROTATOR);
    match run.driver.discover(&run.target, &admin).await {
        Ok(found) => run.out.result(
            "discover",
            found.len() > 8,
            format!("{} accounts", found.len()),
        ),
        Err(e) => run.out.result("discover", false, e.message),
    }
    let clock = run.driver.clock(&run.target, &admin).await;
    run.out.result(
        "clock",
        clock.is_ok_and(|c| c.is_some()),
        "time of the server",
    );
    logs(&run);
    if run.out.failed.load(Ordering::SeqCst) {
        return Err("at least one result failed".into());
    }
    Ok(())
}
