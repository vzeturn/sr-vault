//! The Linux driver against a real OpenSSH server in a throw-away container.
//! `real_ssh setup <image>` makes the container, `real_ssh` runs against it (docs/rotation.md).
//! `SV_SSH_CONTAINER` is its name, `SV_SSH_LOGINS` the file of its made-up passwords.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)]

use async_trait::async_trait;
use std::collections::{BTreeMap, HashMap};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sv_rotate::driver::{
    Access, Capabilities, Certainty, Change, DenyList, Driver, DriverError, Presented, Target,
    TestOutcome,
};
use sv_rotate::drivers::linux::{LinuxDriver, OPT_HOST_KEY};
use sv_rotate::engine::{Engine, Job};
use sv_rotate::password;
use sv_rotate::secret::{Login, Secret, SecretFields};
use sv_rotate::service::{CheckState, Service, check_service};
use sv_rotate::store::{MemoryStore, RotationStore, StoreError};
use sv_rotate::trial::{TrialReport, TrialStore, trial};
use sv_types::{RotationPrecheck, RotationStrategy, TimeMs};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

#[path = "real_ssh_setup/setup.rs"]
mod setup;

const ROTATOR: &str = "sv-rotate";
/// SSH_MSG_NEWKEYS: everything the client sends after it is encrypted.
const NEWKEYS: u8 = 21;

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
    inner: LinuxDriver,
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
}

struct NoStore;
#[async_trait]
impl TrialStore for NoStore {
    async fn save(&self, _report: &TrialReport) -> Result<(), StoreError> {
        Ok(())
    }
}

/// The throw-away container.
struct Container(String);

impl Container {
    fn docker(args: &[&str]) -> Option<Vec<u8>> {
        let out = Command::new("docker").args(args).output().ok()?;
        out.status
            .success()
            .then(|| [out.stdout, out.stderr].concat())
    }
    /// A command as root inside; empty when it failed.
    fn sh(&self, command: &str) -> Vec<u8> {
        Self::docker(&["exec", &self.0, "sh", "-c", command]).unwrap_or_default()
    }
    fn port(&self, inside: u16) -> Option<u16> {
        let out = Self::docker(&["port", &self.0, &inside.to_string()])?;
        let text = String::from_utf8_lossy(&out);
        text.lines().next()?.rsplit_once(':')?.1.trim().parse().ok()
    }
}

struct Run {
    out: Out,
    driver: Arc<Recorder>,
    store: Arc<MemoryStore>,
    engine: Engine,
    target: Target,
    logins: HashMap<String, String>,
    server: Container,
    /// Process lists taken while the change command ran.
    processes: Mutex<Vec<u8>>,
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
    fn fresh(&self) -> Secret {
        let rules = self.driver.capabilities().rules;
        password::generate(&rules, 32, "app").unwrap()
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

async fn host_key(server: &Container, target: &Target, file: &str) -> (bool, String) {
    let driver = LinuxDriver::new(DenyList::default());
    let command = format!("ssh-keygen -lf /etc/ssh/{file}.pub");
    let told = String::from_utf8_lossy(&server.sh(&command)).into_owned();
    let told = told
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    match driver.probe(target).await {
        Ok(p) => {
            let same = !told.is_empty() && p.fingerprint.ends_with(&told);
            (same, p.fingerprint)
        }
        Err(e) => (false, e.message),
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
    let odd = Secret::new("Aa1-'\"$(id)`x`;|&: \\ %s *?<>");
    let set = run.set(&run.target, "app", &odd).await;
    let login = Login::new("app", odd.clone());
    let accepted = run.test(&login).await == TestOutcome::Accepted;
    run.out.result(
        "password with shell characters",
        set.is_ok() && accepted,
        "taken literally",
    );
    run.set(&run.target, "app", &new.password).await.ok();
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

/// What passed through the proxy.
#[derive(Default)]
struct Wire {
    connections: AtomicUsize,
    /// Bytes of the client after its NEWKEYS: the only place a sign-in can be.
    encrypted: AtomicUsize,
    /// Closes every connection at once.
    cut: Notify,
}

/// The client's side, read as far as it is in clear.
async fn upwards(
    mut from: impl AsyncReadExt + Unpin,
    mut to: impl AsyncWriteExt + Unpin,
    wire: &Wire,
) -> std::io::Result<()> {
    loop {
        let byte = from.read_u8().await?;
        to.write_u8(byte).await?;
        if byte == b'\n' {
            break;
        }
    }
    loop {
        let length = from.read_u32().await?;
        let mut body = vec![0; (length as usize).min(40_000)];
        from.read_exact(&mut body).await?;
        to.write_u32(length).await?;
        to.write_all(&body).await?;
        if body.get(1) == Some(&NEWKEYS) {
            break;
        }
    }
    let mut buffer = vec![0; 4096];
    loop {
        let n = from.read(&mut buffer).await?;
        if n == 0 {
            return Ok(());
        }
        wire.encrypted.fetch_add(n, Ordering::SeqCst);
        to.write_all(&buffer[..n]).await?;
    }
}

async fn proxy(server: u16) -> (u16, Arc<Wire>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let wire = Arc::new(Wire::default());
    let seen = wire.clone();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let wire = seen.clone();
            wire.connections.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let Ok(upstream) = TcpStream::connect(("127.0.0.1", server)).await else {
                    return;
                };
                let (from_client, mut to_client) = client.into_split();
                let (mut from_server, to_server) = upstream.into_split();
                tokio::select! {
                    _ = upwards(from_client, to_server, &wire) => {}
                    _ = tokio::io::copy(&mut from_server, &mut to_client) => {}
                    () = wire.cut.notified() => {}
                }
            });
        }
    });
    (port, wire)
}

fn attempts(run: &Run) -> usize {
    let mut log = run.server.sh("cat /var/log/auth.log");
    log.extend(Container::docker(&["logs", &run.server.0]).unwrap_or_default());
    let text = String::from_utf8_lossy(&log);
    ["Accepted ", "Failed ", "authentication failure"]
        .iter()
        .map(|w| text.matches(w).count())
        .sum()
}

async fn wrong_host_key(run: &Run) {
    let (port, wire) = proxy(run.target.port).await;
    let mut wrong = run.at(port);
    let made_up = format!("ssh-ed25519 SHA256:{}", "A".repeat(43));
    wrong.options.insert(OPT_HOST_KEY.to_owned(), made_up);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = attempts(run);
    let admin = run.login(ROTATOR);
    let checked = run
        .driver
        .describe(&wrong, Access::Admin(&admin), "app")
        .await;
    let changed = run.set(&wrong, "app", &run.fresh()).await;
    let tested = run.driver.test(&wrong, &admin).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let code = "host_key_not_trusted";
    let refused = checked.problems.iter().any(|p| p.code == code)
        && changed.is_err_and(|e| e.code == code)
        && matches!(tested, TestOutcome::Unreachable(_));
    let (n, sent) = (
        wire.connections.load(Ordering::SeqCst),
        wire.encrypted.load(Ordering::SeqCst),
    );
    let after = attempts(run);
    // The counter counts: with the right key the same way carries the sign-in.
    let control = run.driver.test(&run.at(port), &admin).await == TestOutcome::Accepted
        && wire.encrypted.load(Ordering::SeqCst) > 0;
    run.out.result(
        "wrong host key",
        refused && n == 3 && sent == 0 && after == before && control,
        format!(
            "check, change, sign-in refused; {n} connections, {sent} sign-in bytes sent, {} new \
             lines about a sign-in in the auth log",
            after - before
        ),
    );
}

async fn old_servers(run: &Run) {
    let (Some(signatures), Some(exchange)) = (run.server.port(2201), run.server.port(2202)) else {
        return;
    };
    let admin = run.login(ROTATOR);
    let listening = String::from_utf8_lossy(&run.server.sh("ps -eww -o args")).into_owned();
    if !listening.contains("old1.conf") {
        return run
            .out
            .say("  the server has no old sshd: SHA-1 only not run here");
    }
    // The key of the old server is confirmed, so that only the algorithms stand in the way.
    let told = run
        .server
        .sh("ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub");
    let told = String::from_utf8_lossy(&told).into_owned();
    let print = told.split_whitespace().nth(1).unwrap_or_default();
    let mut good = !print.is_empty();
    for port in [signatures, exchange] {
        let mut old = run.at(port);
        old.options
            .insert(OPT_HOST_KEY.to_owned(), format!("rsa {print}"));
        let changed = run.set(&old, "app", &run.fresh()).await;
        let code = changed.as_ref().err().map_or("none", |e| e.code);
        run.out.say(format!("  old server: {code}"));
        good &= code == "tls_not_offered";
        good &= matches!(
            run.driver.test(&old, &admin).await,
            TestOutcome::Unreachable(_)
        );
    }
    run.out.result(
        "SHA-1 only server refused",
        good,
        "ssh-rsa signatures only; group14-sha1, hmac-sha1 and CBC only",
    );
}

async fn asks(run: &Run) {
    let Some(port) = run.server.port(2203) else {
        return run.out.result("keyboard-interactive", false, "no port");
    };
    let target = run.at(port);
    let new = run.fresh();
    let set = run.set(&target, "app_a", &new).await;
    let login = Login::new("app_a", new);
    let accepted = run.driver.test(&target, &login).await == TestOutcome::Accepted;
    run.out.result(
        "keyboard-interactive",
        set.is_ok() && accepted,
        "change and sign-in on a server that only asks for the password",
    );
}

async fn no_connection(run: &Run) {
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gone = run.at(free.local_addr().unwrap().port());
    drop(free);
    let changed = run.set(&gone, "app", &run.fresh()).await;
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
        .set_as("sv-weak", &run.target, "app", &run.fresh())
        .await;
    let code = direct.err().map_or("none", |e| e.code);
    let stays = run.test(&now).await == TestOutcome::Accepted;
    run.out.result(
        "sudo right missing",
        code == "missing_right" && !text.is_empty() && stays,
        format!("code {code}, the password stays; engine: {text}"),
    );
}

async fn protected(run: &Run) {
    let cases = [
        ("root", "privileged_account"),
        ("svc", "privileged_account"),
        ("boss", "privileged_account"),
        ("ruled", "privileged_account"),
        (ROTATOR, "privileged_account"),
        ("payroll", "denied_account"),
        ("locked", "account_disabled"),
        ("expired", "account_disabled"),
        ("nobody", "privileged_account"),
        ("ghost", "account_not_found"),
    ];
    // Compared, never printed.
    let before = run.server.sh("cat /etc/shadow");
    let mut seen = Vec::new();
    let mut good = !before.is_empty();
    for (name, want) in cases {
        let got = run.set(&run.target, name, &run.fresh()).await;
        let code = got.err().map_or("none", |e| e.code);
        good &= code == want;
        seen.push(format!("{name}={code}"));
    }
    good &= run.server.sh("cat /etc/shadow") == before;
    run.out.result(
        "protected accounts refused",
        good,
        format!("{}; no password changed", seen.join(" ")),
    );
}

async fn names(run: &Run) {
    let (port, wire) = proxy(run.target.port).await;
    let target = run.at(port);
    let long = "a".repeat(33);
    let cases = [
        "a:b",
        "app\nroot",
        "app\rx",
        "-x",
        "a b",
        "$(id)",
        "a;b",
        "app'",
        "",
        &long,
    ];
    let mut good = true;
    for name in cases {
        let got = run.set(&target, name, &run.fresh()).await;
        good &= got.is_err_and(|e| e.certainty == Certainty::NotApplied);
    }
    for bad in ["a\nroot:x", "a\rb", "a\0b"] {
        let got = run.set(&target, "app", &Secret::new(bad)).await;
        good &= got.is_err_and(|e| e.code == "password_policy");
    }
    let n = wire.connections.load(Ordering::SeqCst);
    run.out.result(
        "strange names",
        good && n == 0,
        format!("names and passwords with colon or line break refused; {n} connections made"),
    );
}

async fn password_rule(run: &Run) {
    // The Red Hat family builds chpasswd without PAM: no rule is asked there.
    if !holds(&run.server.sh("ldd /usr/sbin/chpasswd"), b"libpam") {
        return run
            .out
            .say("  chpasswd of this server does not use PAM: the password rule not run here");
    }
    let now = run.current("s-app").await;
    run.server
        .sh("cp /etc/security/pwquality.conf /root/pwquality.kept && \
         printf 'minlen = 200\\nenforce_for_root\\n' >>/etc/security/pwquality.conf");
    let got = run.set(&run.target, "app", &run.fresh()).await;
    run.server
        .sh("cp /root/pwquality.kept /etc/security/pwquality.conf");
    let text = got.as_ref().err().map(|e| e.message.clone());
    let code = got.err().map_or("none", |e| e.code);
    let stays = run.test(&now).await == TestOutcome::Accepted;
    run.out.result(
        "refused by the password rule",
        code == "password_policy" && stays,
        format!(
            "code {code}, the password stays: {}",
            text.unwrap_or_default()
        ),
    );
}

/// The connection is closed after the line was sent, while sudo has not yet ended; a slow session
/// step of sudo, for chpasswd only, makes that moment long.
async fn cut(run: &Run) {
    run.server.sh("cp /etc/pam.d/sudo /root/sudo.kept && \
         printf '#!/bin/sh\\ngrep -q chpasswd /proc/$PPID/cmdline && sleep 4\\nexit 0\\n' \
         >/usr/local/bin/sv-slow && chmod 755 /usr/local/bin/sv-slow && \
         printf 'session optional pam_exec.so /usr/local/bin/sv-slow\\n' >>/etc/pam.d/sudo");
    let (port, wire) = proxy(run.target.port).await;
    let target = run.at(port);
    let new = run.fresh();
    let watch = async {
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let seen = run.server.sh("ps -eww -o user,args");
            if String::from_utf8_lossy(&seen).contains("sv-slow") {
                run.processes.lock().unwrap().extend(seen);
                wire.cut.notify_waiters();
                return true;
            }
        }
        false
    };
    let (got, was_cut) = tokio::join!(run.set(&target, "app_b", &new), watch);
    tokio::time::sleep(Duration::from_secs(12)).await;
    run.server.sh("cp /root/sudo.kept /etc/pam.d/sudo");
    let unknown = got
        .as_ref()
        .is_err_and(|e| e.certainty == Certainty::Unknown);
    let text = got.err().map(|e| e.message).unwrap_or_default();
    let after = run.test(&Login::new("app_b", new)).await;
    run.out.result(
        "connection cut after the password was sent",
        was_cut && unknown,
        format!("outcome unknown ({text}); sign-in with the new password then: {after:?}"),
    );
}

fn holds(bytes: &[u8], part: &[u8]) -> bool {
    !part.is_empty() && bytes.windows(part.len()).any(|w| w == part)
}

/// No password, old or new, in what was printed, in a log of the server or in its process list.
fn logs(run: &Run) {
    let mut text = run.out.text.lock().unwrap().clone().into_bytes();
    let auth = run.server.sh("cat /var/log/auth.log");
    let container = Container::docker(&["logs", &run.server.0]).unwrap_or_default();
    let processes = run.processes.lock().unwrap().clone();
    // Each of them shows that it would have shown the command.
    let read = holds(&auth, b"COMMAND=/usr/sbin/chpasswd")
        && holds(&container, b"Accepted ")
        && holds(&processes, b"chpasswd");
    for part in [&auth, &container, &processes] {
        text.extend_from_slice(part);
    }
    let made = run.driver.made.lock().unwrap().clone();
    let all = run
        .logins
        .values()
        .map(String::as_str)
        .chain(made.iter().map(Secret::expose))
        // The refused shapes with line breaks are too short to search for.
        .filter(|p| p.len() > 8);
    let found = all.clone().filter(|p| holds(&text, p.as_bytes())).count();
    run.out.result(
        "no password in logs",
        read && found == 0,
        format!(
            "{found} of {} passwords in own output, container log, auth log, process list while \
             the command ran (read and showing the command: {read}; {} bytes)",
            all.count(),
            text.len()
        ),
    );
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let env = |name: &str| std::env::var(name).map_err(|_| format!("set {name}"));
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [word, image] = args.as_slice()
        && word == "setup"
    {
        setup::setup(image, &env("SV_SSH_CONTAINER")?, &env("SV_SSH_LOGINS")?)?;
        return Ok(());
    }
    let server = Container(env("SV_SSH_CONTAINER")?);
    let logins: HashMap<String, String> = std::fs::read_to_string(env("SV_SSH_LOGINS")?)?
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(n, p)| (n.to_owned(), p.to_owned()))
        .collect();
    let port = server.port(22).ok_or("the container has no port 22")?;
    let mut target = Target::one("127.0.0.1", port, &BTreeMap::new())?;
    // Loopback is for tests only.
    target.local = true;

    let out = Out::default();
    let (same, shown) = host_key(&server, &target, "ssh_host_ed25519_key").await;
    out.result(
        "host key shown",
        same,
        format!("{shown}, as ssh-keygen says on the server"),
    );
    // What the administrator confirms.
    target.options.insert(OPT_HOST_KEY.to_owned(), shown);

    let driver = Arc::new(Recorder {
        inner: LinuxDriver::new(DenyList::new(["payroll"])),
        made: Mutex::default(),
    });
    let store = Arc::new(MemoryStore::new());
    let run = Run {
        out,
        driver,
        engine: Engine::new(store.clone()),
        store,
        target,
        logins,
        server,
        processes: Mutex::default(),
    };

    check_and_trial(&run).await;
    change(&run).await;
    two_in_turn(&run).await;
    wrong_host_key(&run).await;
    old_servers(&run).await;
    asks(&run).await;
    no_connection(&run).await;
    right_missing(&run).await;
    protected(&run).await;
    names(&run).await;
    password_rule(&run).await;
    cut(&run).await;
    let admin = run.login(ROTATOR);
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
