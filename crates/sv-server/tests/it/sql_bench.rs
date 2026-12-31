//! The bench for the runs against a real SQL Server in a throw-away container: made-up
//! logins, a TCP proxy that can lose the network, and a vault set up with one service.
//! `docs/rotation.md` says how to start the containers.
use crate::people::Person;
use crate::support::{OWNER, PASSWORD, Server};
use serde_json::{Value, json};
use std::io::Write;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sv_core::Context;
use sv_types::{Capability, SecretInput};

pub const SQL: &str = "sv-rot-sql-1";
pub const OTHER: &str = "sv-rot-sql-2";
const SQLCMD: &str = "/opt/mssql-tools18/bin/sqlcmd";
pub const ADMIN: &str = "sv_rot_admin";
pub const TRIAL: &str = "sv_rot_trial";

pub fn password() -> String {
    format!("Aa1!{}", uuid::Uuid::new_v4().simple())
}

/// The end of the run: success, and what was printed.
fn docker(args: &[&str], secret: Option<&str>, stdin: Option<&str>) -> (bool, String) {
    let mut c = Command::new("docker");
    c.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    // In the environment of the client only, never in an argument.
    if let Some(secret) = secret {
        c.env("SQLCMDPASSWORD", secret);
    }
    c.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut child = c.spawn().unwrap();
    if let Some(text) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

/// A statement as the owner of the container, straight to the server.
pub fn sql_on(container: &str, statement: &str) -> String {
    let inside = format!(
        "SQLCMDPASSWORD=\"$MSSQL_SA_PASSWORD\" exec {SQLCMD} -C -b -h -1 -W -S localhost -U sa"
    );
    let input = format!("SET NOCOUNT ON\nGO\n{statement}\nGO\n");
    let (done, text) = docker(
        &["exec", "-i", container, "sh", "-c", &inside],
        None,
        Some(&input),
    );
    assert!(done, "the statement failed on {container}: {text}");
    text
}
pub fn sql(statement: &str) -> String {
    sql_on(SQL, statement)
}

/// Whether the server takes this password. Anything but yes and "Login failed" stops the test.
pub fn accepts(user: &str, password: &str) -> bool {
    let (done, text) = docker(
        &[
            "exec",
            "-e",
            "SQLCMDPASSWORD",
            SQL,
            SQLCMD,
            "-C",
            "-b",
            "-l",
            "5",
            "-S",
            "localhost",
            "-U",
            user,
            "-Q",
            "SELECT 1",
        ],
        Some(password),
        None,
    );
    assert!(
        done || text.contains("Login failed"),
        "no answer of the server: {text}"
    );
    done
}

fn published(container: &str) -> u16 {
    let (done, text) = docker(&["port", container, "1433"], None, None);
    assert!(done, "container {container} is not running: {text}");
    let port = text.lines().next().and_then(|l| l.rsplit(':').next());
    port.and_then(|p| p.trim().parse().ok()).unwrap()
}

pub fn port_of(container: &str) -> u16 {
    let start = Instant::now();
    let port = published(container);
    loop {
        let inside = format!(
            "SQLCMDPASSWORD=\"$MSSQL_SA_PASSWORD\" exec {SQLCMD} -C -b -l 3 -S localhost -U sa -Q \"SELECT 1\""
        );
        if docker(&["exec", container, "sh", "-c", &inside], None, None).0 {
            return port;
        }
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "{container} does not answer"
        );
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Passes bytes on. `cut` closes every connection and takes no new one.
pub struct Proxy {
    pub port: u16,
    upstream: Arc<AtomicU16>,
    cut: Arc<AtomicBool>,
    open: Arc<Mutex<Vec<TcpStream>>>,
}
impl Proxy {
    pub fn new(to: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let upstream = Arc::new(AtomicU16::new(to));
        let cut = Arc::new(AtomicBool::new(false));
        let open: Arc<Mutex<Vec<TcpStream>>> = Arc::default();
        let (to, lost, all) = (upstream.clone(), cut.clone(), open.clone());
        std::thread::spawn(move || {
            for near in listener.incoming().flatten() {
                if lost.load(Ordering::SeqCst) {
                    continue;
                }
                let address = ("127.0.0.1", to.load(Ordering::SeqCst));
                let Ok(far) = TcpStream::connect(address) else {
                    continue;
                };
                let mut all = all.lock().unwrap();
                all.push(near.try_clone().unwrap());
                all.push(far.try_clone().unwrap());
                pipe(near.try_clone().unwrap(), far.try_clone().unwrap());
                pipe(far, near);
            }
        });
        Self {
            port,
            upstream,
            cut,
            open,
        }
    }
    pub fn cut(&self) {
        self.cut.store(true, Ordering::SeqCst);
        for s in self.open.lock().unwrap().drain(..) {
            s.shutdown(Shutdown::Both).ok();
        }
    }
    pub fn restore(&self) {
        self.cut.store(false, Ordering::SeqCst);
    }
    pub fn point_at(&self, port: u16) {
        self.upstream.store(port, Ordering::SeqCst);
    }
}
fn pipe(mut from: TcpStream, mut to: TcpStream) {
    std::thread::spawn(move || {
        std::io::copy(&mut from, &mut to).ok();
        to.shutdown(Shutdown::Both).ok();
    });
}

/// Every change of a login waits this long inside the server, before it is committed.
pub fn slow_changes(seconds: u8) {
    sql(&format!(
        "CREATE TRIGGER sv_rot_slow ON ALL SERVER FOR ALTER_LOGIN AS WAITFOR DELAY '00:00:{seconds:02}'"
    ));
}
/// Returns as soon as a change is held by the trigger.
pub async fn change_is_under_way() {
    let start = Instant::now();
    let held =
        "SELECT COUNT(*) FROM sys.dm_exec_requests WHERE wait_type = 'WAITFOR' AND session_id > 50";
    while sql(held).trim() == "0" {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "no change arrived"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
pub fn clear_triggers() {
    for name in ["sv_rot_slow", "sv_rot_refuse"] {
        sql(&format!(
            "IF EXISTS (SELECT 1 FROM sys.server_triggers WHERE name = '{name}') DROP TRIGGER {name} ON ALL SERVER"
        ));
    }
}

fn make_login(name: &str, password: &str) {
    sql(&format!(
        "IF SUSER_ID('{name}') IS NOT NULL DROP LOGIN [{name}]\nCREATE LOGIN [{name}] WITH PASSWORD = '{password}'"
    ));
}

pub fn secret(s: &Server, name: &str, values: Value) -> String {
    let input: SecretInput = serde_json::from_value(json!({
        "name": name, "kind": "login", "sensitivity": "normal", "description": "",
        "tags": {}, "expires_at": null, "require_reason": false, "require_approval": false,
        "values": values,
    }))
    .unwrap();
    let ctx = Context::system("test");
    let made = s.app().vault.create_secret(&ctx, input, None);
    made.unwrap().meta.id
}

/// The present value and, if a change was started and not finished, the new one.
pub struct Held {
    pub username: String,
    pub password: String,
    pub pending: Option<(String, String)>,
    pub summary: Value,
}
impl Held {
    /// The rule of every fault: a password the vault holds signs in.
    pub fn usable(&self) -> bool {
        accepts(&self.username, &self.password)
            || self.pending.as_ref().is_some_and(|(u, p)| accepts(u, p))
    }
}
pub fn held(s: &Server, id: &str) -> Held {
    let ctx = Context::system("test");
    let read = s.app().vault.read_for_rotation(&ctx, id, &[]).unwrap();
    let staged = |stage: &str| {
        let found = read
            .versions
            .iter()
            .find(|(v, _)| v.stages.iter().any(|x| x == stage));
        found.map(|(_, v)| {
            let field = |f: &str| v.get(f).unwrap_or_default().to_owned();
            (field("username"), field("password"))
        })
    };
    let (username, password) = staged("AWSCURRENT").unwrap();
    Held {
        username,
        password,
        pending: staged("AWSPENDING"),
        summary: serde_json::to_value(&read.rotation).unwrap(),
    }
}

/// How one run ended, as the audit says it: success or the code of the problem.
#[derive(Debug)]
pub struct Ran {
    pub success: bool,
    pub line: String,
    pub took: Duration,
}

pub struct Bench {
    pub s: Server,
    pub owner: Person,
    pub shares: Vec<String>,
    pub proxy: Proxy,
    pub service: String,
}

pub fn runs(s: &Server) -> usize {
    s.audit("rotation.run").len()
}
/// Waits for the end of the run that follows the `before` ones.
pub async fn ran(s: &Server, before: usize) -> Ran {
    let start = Instant::now();
    while runs(s) == before {
        assert!(
            start.elapsed() < Duration::from_secs(240),
            "the run does not end"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // The hold on the secret ends right after the record.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let all = s.audit("rotation.run");
    assert_eq!(all.len(), before + 1, "one run, not more");
    let newest = all.iter().max_by_key(|r| r.seq).unwrap();
    Ran {
        success: format!("{:?}", newest.outcome) == "Success",
        line: serde_json::to_string(newest).unwrap(),
        took: start.elapsed(),
    }
}

impl Bench {
    /// A vault with a SQL Server service that passed its check and its trial.
    pub async fn new() -> Self {
        let direct = port_of(SQL);
        clear_triggers();
        let (admin, trial) = (password(), password());
        make_login(ADMIN, &admin);
        make_login(TRIAL, &trial);
        sql(&format!(
            "GRANT ALTER ANY LOGIN TO {ADMIN}\nGRANT VIEW SERVER STATE TO {ADMIN}"
        ));

        let s = Server::with_hooks(|_| {}, |h| h.local_services = true).await;
        let code = s.setup_code();
        let shares = s.set_up().await;
        let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
        s.give(
            &owner,
            "sql",
            &[
                Capability::List,
                Capability::Reveal,
                Capability::Write,
                Capability::Rotate,
            ],
        );
        let admin = secret(
            &s,
            "sql/admin",
            json!({"username": ADMIN, "password": admin}),
        );
        let trial = secret(
            &s,
            "sql/trial",
            json!({"username": TRIAL, "password": trial}),
        );
        let proxy = Proxy::new(direct);
        owner.step_up(&s).await;
        let at = json!([{"host": "127.0.0.1", "port": proxy.port, "named_instance": null}]);
        let input = json!({"name": "made-up", "driver": "mssql", "version": "2022",
            "way": "rotation_account", "instances": at, "options": {}, "admin_secret": admin,
            "trial_secret": trial, "revision": 0});
        let made = owner.post("/api/v1/services", &input).await.is(200);
        let service = made.json()["id"].as_str().unwrap().to_owned();
        let path = |end: &str| format!("/api/v1/services/{service}{end}");

        let seen = owner.post(&path("/probe"), &json!({})).await.is(200).json();
        let fingerprint = seen[0]["fingerprint"].as_str().unwrap().to_owned();
        let instance = seen[0]["instance"].as_str().unwrap().to_owned();
        // Not the certificate that was seen.
        let wrong = json!({"instance": instance, "fingerprint": "0".repeat(64)});
        owner
            .post(&path("/trust"), &wrong)
            .await
            .fails(409, "fingerprint_changed");
        let right = json!({"instance": instance, "fingerprint": fingerprint});
        owner.post(&path("/trust"), &right).await.is(200);
        let check = owner.post(&path("/check"), &json!({})).await.is(200).json();
        assert_eq!(check["passed"], true, "check: {check}");
        owner.post(&path("/trial"), &json!({})).await.is(200);
        let start = Instant::now();
        loop {
            let now = owner.get(&path("")).await.is(200).json();
            if now["state"] == "ready" {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(120),
                "not ready: {now}"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        Self {
            s,
            owner,
            shares,
            proxy,
            service,
        }
    }

    /// A secret of a new login, or of two in turn, with rotation switched on.
    pub async fn rotating(&self, login: &str, other: Option<&str>, window: Value) -> String {
        let first = password();
        make_login(login, &first);
        let mut values = json!({"username": login, "password": first});
        let mut strategy = "single_user";
        if let Some(other) = other {
            make_login(other, &password());
            values["alternate_username"] = json!(other);
            strategy = "alternating_users";
        }
        let id = secret(&self.s, &format!("sql/{login}"), values);
        let attach = json!({"service_id": self.service, "options": {}});
        let at = |end: &str| format!("/api/v1/secrets/{id}/{end}");
        self.owner.post(&at("service"), &attach).await.is(200);
        let config = json!({"driver": "mssql", "strategy": strategy, "target_id": "",
            "interval_days": 30, "window": window, "password_length": 32, "after_reveal": false});
        self.owner.put(&at("rotation"), &config).await.is(200);
        id
    }

    /// A new session: the old one ended while the clock of the vault went on.
    pub async fn sign_in_again(&mut self) {
        self.s.clock.advance(31_000);
        let r = self
            .s
            .sign_in("local", OWNER, PASSWORD, &self.owner)
            .await
            .is(200);
        self.owner = Person::from(&self.s.client(), &r, self.owner.totp.clone());
    }

    /// Asks for a run now and waits for its end.
    pub async fn rotate(&self, id: &str) -> Ran {
        let before = runs(&self.s);
        self.ask(id).await;
        ran(&self.s, before).await
    }
    pub async fn ask(&self, id: &str) {
        let path = format!("/api/v1/secrets/{id}/rotate");
        self.owner.post(&path, &json!({})).await.is(204);
    }
}
