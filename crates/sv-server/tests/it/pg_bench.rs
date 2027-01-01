//! The bench for the runs against a real PostgreSQL in a throw-away container: made-up roles
//! and a vault set up with one service. `docs/rotation.md` says how to start the containers.
use crate::sql_bench::{Bench, Proxy, password, secret};
use crate::support::{OWNER, PASSWORD, Server};
use serde_json::{Value, json};
use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use sv_types::Capability;

/// Stands for a server with another certificate.
pub const OTHER: &str = "sv-rot-pg-2";
pub const ADMIN: &str = "sv_rot_admin";
pub const TRIAL: &str = "sv_rot_trial";

/// The server under test. Another name is another version of PostgreSQL.
pub fn server() -> String {
    std::env::var("SV_ROT_PG_SERVER").unwrap_or_else(|_| "sv-rot-pg-1".into())
}

/// A name as PostgreSQL takes it in a statement. Only for the made-up names of these tests.
pub fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The end of the run: success, and what was printed.
fn docker(args: &[&str], password: Option<&str>, stdin: Option<&str>) -> (bool, String) {
    let mut c = Command::new("docker");
    c.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    // In the environment of the client only, never in an argument.
    if let Some(password) = password {
        c.env("PGPASSWORD", password);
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

/// The owner of the container, over its own socket.
fn psql(container: &str) -> [&str; 13] {
    [
        "exec",
        "-i",
        container,
        "psql",
        "-X",
        "-qAt",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        "postgres",
        "-d",
        "postgres",
        "-f-",
    ]
}

pub fn pg_on(container: &str, statements: &str) -> String {
    let (done, text) = docker(&psql(container), None, Some(statements));
    assert!(done, "the statement failed on {container}: {text}");
    text.trim().to_owned()
}
pub fn pg(statements: &str) -> String {
    pg_on(&server(), statements)
}

/// `server_version_num`, as in 170004.
pub fn version() -> u32 {
    pg("SHOW server_version_num;").parse().unwrap()
}

/// Whether the server takes this password. Anything but yes and "failed" stops the test.
pub fn accepts(user: &str, password: &str) -> bool {
    let container = server();
    let args = [
        "exec",
        "-e",
        "PGPASSWORD",
        "-e",
        "PGSSLMODE=require",
        &container,
        "psql",
        "-X",
        "-w",
        "-h",
        "127.0.0.1",
        "-U",
        user,
        "-d",
        "postgres",
        "-c",
        "SELECT 1",
    ];
    let (done, text) = docker(&args, Some(password), None);
    assert!(
        done || text.contains("password authentication failed"),
        "no answer of the server: {text}"
    );
    done
}

/// The port on the host, once the server answers over TCP.
pub fn port_of(container: &str) -> u16 {
    let (done, text) = docker(&["port", container, "5432"], None, None);
    assert!(done, "container {container} is not running: {text}");
    let port = text.lines().next().and_then(|l| l.rsplit(':').next());
    let port = port.and_then(|p| p.trim().parse().ok()).unwrap();
    let start = Instant::now();
    let ready = ["exec", container, "pg_isready", "-q", "-h", "127.0.0.1"];
    while !docker(&ready, None, None).0 {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "{container} does not answer"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    port
}

/// A made-up role, made anew. Its password stays out of the log of the server, so that a password
/// found there was put there by the vault.
pub fn make_role(container: &str, name: &str, password: &str, options: &str) {
    let name = quoted(name);
    pg_on(
        container,
        &format!(
            "SET log_statement = 'none';\nSET log_min_error_statement = 'panic';\n\
             DROP ROLE IF EXISTS {name};\nCREATE ROLE {name} LOGIN {options} PASSWORD '{password}';\n"
        ),
    );
}

/// What the administrator of the server gives the rotation account for one role, from 16 on.
pub fn manages(container: &str, name: &str) {
    let number: u32 = pg_on(container, "SHOW server_version_num;")
        .parse()
        .unwrap();
    if number >= 160_000 {
        let name = quoted(name);
        pg_on(
            container,
            &format!("GRANT {name} TO {ADMIN} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;\n"),
        );
    }
}

/// Everything the server wrote to its log.
pub fn log_of(container: &str) -> String {
    let (done, text) = docker(&["logs", container], None, None);
    assert!(done, "no log of {container}");
    text
}

/// A transaction that holds the row of a role: a change of that role waits inside the server
/// until the hold ends, which it does with a roll back.
pub struct Hold(Child);
impl Hold {
    pub fn new(role: &str, seconds: u8) -> Self {
        let container = server();
        let mut child = Command::new("docker")
            .args(psql(&container))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let text = format!(
            "BEGIN;\nALTER ROLE {} CONNECTION LIMIT 50;\nSELECT pg_sleep({seconds});\nROLLBACK;\n",
            quoted(role)
        );
        let mut input = child.stdin.take().unwrap();
        input.write_all(text.as_bytes()).unwrap();
        drop(input);
        let held = "SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'PgSleep';";
        let start = Instant::now();
        while pg(held) == "0" {
            assert!(start.elapsed() < Duration::from_secs(30), "no hold");
            std::thread::sleep(Duration::from_millis(100));
        }
        Self(child)
    }
    pub fn end(mut self) {
        assert!(self.0.wait().unwrap().success());
    }
}

/// Returns as soon as a change of a password waits inside the server.
pub async fn change_is_under_way() {
    let start = Instant::now();
    let waiting = "SELECT count(*) FROM pg_stat_activity \
        WHERE wait_event_type = 'Lock' AND query LIKE 'ALTER ROLE % PASSWORD %';";
    while pg(waiting) == "0" {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "no change arrived"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The rotation account and the trial account, new in the server.
fn accounts(container: &str, admin: &str, trial: &str) {
    make_role(container, ADMIN, admin, "CREATEROLE");
    make_role(container, TRIAL, trial, "");
    manages(container, TRIAL);
}

/// A vault with a PostgreSQL service that passed its check and its trial, and what the check said.
pub async fn new() -> (Bench, Value) {
    let direct = port_of(&server());
    let (admin, trial) = (password(), password());
    accounts(&server(), &admin, &trial);

    let s = Server::with_hooks(|_| {}, |h| h.local_services = true).await;
    let code = s.setup_code();
    let shares = s.set_up().await;
    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    let may = [
        Capability::List,
        Capability::Reveal,
        Capability::Write,
        Capability::Rotate,
    ];
    s.give(&owner, "sql", &may);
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
    let major = (version() / 10_000).to_string();
    let input = json!({"name": "made-up", "driver": "postgres", "version": major,
        "way": "rotation_account", "instances": at, "options": {}, "admin_secret": admin,
        "trial_secret": trial, "revision": 0});
    let made = owner.post("/api/v1/services", &input).await.is(200);
    let service = made.json()["id"].as_str().unwrap().to_owned();
    let path = |end: &str| format!("/api/v1/services/{service}{end}");

    let seen = owner.post(&path("/probe"), &json!({})).await.is(200).json();
    let fingerprint = seen[0]["fingerprint"].as_str().unwrap().to_owned();
    let instance = seen[0]["instance"].as_str().unwrap().to_owned();
    let right = json!({"instance": instance, "fingerprint": fingerprint});
    owner.post(&path("/trust"), &right).await.is(200);
    let check = owner.post(&path("/check"), &json!({})).await.is(200).json();
    assert_eq!(check["passed"], true, "check: {check}");
    owner.post(&path("/trial"), &json!({})).await.is(200);
    let start = Instant::now();
    loop {
        let shown = owner.get(&path("")).await.is(200).json();
        if shown["state"] == "ready" {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(60), "trial: {shown}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let bench = Bench {
        s,
        owner,
        shares,
        proxy,
        service,
    };
    (bench, check)
}

/// Makes the role (and the second one) in the server and in the vault, and attaches the secret.
pub async fn rotating(b: &Bench, login: &str, other: Option<&str>) -> String {
    let first = password();
    make_role(&server(), login, &first, "");
    manages(&server(), login);
    let mut values = json!({"username": login, "password": first});
    let mut strategy = "single_user";
    if let Some(other) = other {
        make_role(&server(), other, &password(), "");
        manages(&server(), other);
        values["alternate_username"] = json!(other);
        strategy = "alternating_users";
    }
    // A name of a secret takes fewer characters than a name of a role.
    let short: String = login.chars().filter(char::is_ascii_alphanumeric).collect();
    attached(b, &format!("sql/{short}"), values, strategy).await
}

pub async fn attached(b: &Bench, name: &str, values: Value, strategy: &str) -> String {
    let id = secret(&b.s, name, values);
    let attach = json!({"service_id": b.service, "options": {}});
    let at = |end: &str| format!("/api/v1/secrets/{id}/{end}");
    b.owner.post(&at("service"), &attach).await.is(200);
    let config = json!({"driver": "postgres", "strategy": strategy, "target_id": "",
        "interval_days": 30, "window": null, "password_length": 32, "after_reveal": false});
    b.owner.put(&at("rotation"), &config).await.is(200);
    id
}
