//! The server, the containers and the few lines that a program in a container says to the test:
//! `@ok <case>`, `@no <case> <why>`, `@version <text>`, `@create <secret>` (value "v1"), `@requests` (answered with the number of requests that the server
//! has had), `@put <secret> <value>` and `@rotate <password>` (both answered with `done`).
use crate::aws::{App, machine};
use crate::samples::{World, start_as};
use crate::signer::sign;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader, Write as _};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use sv_auth::clock::ManualClock;
use sv_server::limits::Rate;
use sv_types::Capability;

pub const NETWORK: &str = "sv-sdk-net";
const LIMIT: Duration = Duration::from_secs(600);

static REQUESTS: OnceLock<Arc<AtomicU64>> = OnceLock::new();

/// Counts the lines that the server writes for its requests.
struct Count(Arc<AtomicU64>);
impl std::io::Write for Count {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if b.windows(9)
            .any(|w| w == b"request\x1b[" || w == b": request")
        {
            self.0.fetch_add(1, Relaxed);
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn requests() -> Arc<AtomicU64> {
    REQUESTS
        .get_or_init(|| {
            let count = Arc::new(AtomicU64::new(0));
            let to = count.clone();
            let log = sv_server::logging::subscriber("off,sv_server::dispatch=debug", move || {
                Count(to.clone())
            });
            tracing::subscriber::set_global_default(log).expect("no other log in these runs");
            count
        })
        .clone()
}

fn real_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

pub fn docker(args: &[&str]) -> (bool, String) {
    let done = Command::new("docker").args(args).output().expect("docker");
    let mut text = String::from_utf8_lossy(&done.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&done.stderr));
    (done.status.success(), text)
}

pub fn tail(text: &str) -> String {
    let lines: Vec<_> = text.lines().collect();
    lines[lines.len().saturating_sub(60)..].join("\n")
}

/// The network of these runs. No error when another run made it.
pub fn network() {
    docker(&["network", "create", NETWORK]);
}

pub struct Bench {
    pub w: World,
    pub ops: App,
    pub app: App,
    /// "https://host.docker.internal:port"
    pub address: String,
    count: Arc<AtomicU64>,
}

impl Bench {
    pub async fn new() -> Self {
        let count = requests();
        // Behind at first: a write signed in the first 30 s after the vault was opened is refused.
        let clock = Arc::new(ManualClock::new(real_ms() - 90_000));
        let s = start_as(
            |c| {
                c.tls_names.push("host.docker.internal".into());
                // Low, so that a run of calls is throttled.
                c.limits.machine = Rate::new(5, 40);
            },
            clock.clone(),
        )
        .await;
        let w = World::on(s).await;
        clock.set(real_ms());
        tokio::spawn(async move {
            loop {
                clock.set(real_ms());
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        use Capability::{List, Manage, Reveal, Rotate, Use, Write};
        let ops = machine(&w, "ops", &[List, Reveal, Use, Write, Rotate, Manage]).await;
        let app = machine(&w, "app", &[List, Use]).await;
        let address = format!(
            "https://host.docker.internal:{}",
            w.s.running.address.port()
        );
        network();
        Self {
            w,
            ops,
            app,
            address,
            count,
        }
    }

    pub fn ca(&self) -> String {
        self.w.s.app().tls.ca_pem().unwrap()
    }

    /// A call of the "ops" machine from the test itself.
    pub async fn call(&self, operation: &str, body: Value) -> Value {
        let (body, target) = (body.to_string(), format!("secretsmanager.{operation}"));
        for _ in 0..40 {
            let c = sign(
                &self.w.s.client(),
                &self.ops.key,
                self.w.s.now(),
                &target,
                &body,
            );
            let r = c.send(hyper::Method::POST, "/", body.clone()).await;
            if r.status == 200 {
                return r.json();
            }
            assert!(r.text().contains("Throttling"), "{operation}: {}", r.text());
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        panic!("{operation} stays throttled");
    }

    /// Builds the image "sv-sdk-<name>". The CA of this run is beside the files as "ca.pem".
    pub fn image(&self, name: &str, files: &[(&str, &str)]) {
        let dir = tempfile::tempdir().unwrap();
        for (path, text) in files {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        std::fs::write(dir.path().join("ca.pem"), self.ca()).unwrap();
        let tag = format!("sv-sdk-{name}");
        let (ok, text) = docker(&["build", "--tag", &tag, dir.path().to_str().unwrap()]);
        assert!(ok, "build of {tag}:\n{}", tail(&text));
    }

    /// What every program gets. Nothing of it stands in a command line.
    fn environment(&self, name: &str) -> Vec<(&'static str, String)> {
        let address = self.address.clone();
        vec![
            ("AWS_ENDPOINT_URL_SECRETS_MANAGER", address),
            ("AWS_REGION", "us-east-1".into()),
            ("AWS_DEFAULT_REGION", "us-east-1".into()),
            ("AWS_ACCESS_KEY_ID", self.ops.key.id.clone()),
            ("AWS_SECRET_ACCESS_KEY", self.ops.key.secret.clone()),
            ("APP_KEY_ID", self.app.key.id.clone()),
            ("APP_SECRET_KEY", self.app.key.secret.clone()),
            ("AWS_CA_BUNDLE", "/ca.pem".into()),
            ("SSL_CERT_FILE", "/ca.pem".into()),
            ("NODE_EXTRA_CA_CERTS", "/ca.pem".into()),
            ("AWS_MAX_ATTEMPTS", "10".into()),
            ("AWS_EC2_METADATA_DISABLED", "true".into()),
            ("PREFIX", format!("erp/{name}/")),
        ]
    }

    /// Runs the image and answers it. Panics unless every expected case said "ok" and the program ended well.
    pub async fn run(&self, name: &str, expect: &[&str]) {
        let container = format!("sv-sdk-{name}-run");
        docker(&["rm", "--force", &container]);
        let env = self.environment(name);
        let mut command = Command::new("docker");
        command.args(["run", "--rm", "--interactive", "--name", &container]);
        command.args(["--network", NETWORK]);
        command.args(["--add-host", "host.docker.internal:host-gateway"]);
        for (key, value) in &env {
            command.args(["--env", key]).env(key, value);
        }
        command.arg(format!("sv-sdk-{name}"));
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("docker run");
        let mut input = child.stdin.take().unwrap();
        let (send, mut lines) = tokio::sync::mpsc::unbounded_channel();
        let output = BufReader::new(child.stdout.take().unwrap());
        let errors = BufReader::new(child.stderr.take().unwrap());
        let other = send.clone();
        std::thread::spawn(move || {
            for line in output.lines().map_while(Result::ok) {
                let _ = send.send((true, line));
            }
        });
        std::thread::spawn(move || {
            for line in errors.lines().map_while(Result::ok) {
                let _ = other.send((false, line));
            }
        });
        let (mut passed, mut failed, mut log) = (BTreeSet::new(), Vec::new(), Vec::new());
        loop {
            let next = tokio::time::timeout(LIMIT, lines.recv()).await;
            let Ok(next) = next else {
                docker(&["rm", "--force", &container]);
                panic!("{name}: no end\n{}", tail(&log.join("\n")));
            };
            let Some((said, line)) = next else { break };
            log.push(line.clone());
            if !said || !line.starts_with('@') {
                continue;
            }
            let mut words = line.splitn(3, ' ');
            let (verb, first) = (words.next().unwrap(), words.next().unwrap_or_default());
            let rest = words.next().unwrap_or_default().trim_end();
            let answer = match verb {
                "@ok" => {
                    println!("{name}: ok {first} {rest}");
                    passed.insert(first.trim_end().to_owned());
                    None
                }
                "@no" => {
                    println!("{name}: NOT ok {first} {rest}");
                    failed.push(format!("{first} {rest}"));
                    None
                }
                "@version" => {
                    println!("{name}: version {first} {rest}");
                    None
                }
                "@requests" => {
                    let seen = self.count.load(Relaxed);
                    // A count that stays at nothing would make every cache look good.
                    assert!(seen > 0, "no request is counted");
                    Some(seen.to_string())
                }
                "@create" => {
                    let body = json!({ "Name": first.trim_end(), "SecretString": "v1" });
                    self.call("CreateSecret", body).await;
                    Some("done".into())
                }
                "@put" => {
                    let body = json!({ "SecretId": first, "SecretString": rest });
                    self.call("PutSecretValue", body).await;
                    Some("done".into())
                }
                "@rotate" => {
                    super::jdbc::rotate(self, first.trim_end()).await;
                    Some("done".into())
                }
                _ => None,
            };
            if let Some(answer) = answer {
                writeln!(input, "{answer}").expect("the program reads");
            }
        }
        let status = child.wait().unwrap();
        let missing: Vec<_> = expect.iter().filter(|c| !passed.contains(**c)).collect();
        assert!(
            status.success() && failed.is_empty() && missing.is_empty(),
            "{name}: exit {status}, failed {failed:?}, missing {missing:?}\n{}",
            tail(&log.join("\n"))
        );
        println!("{name}: {} of {} cases ok", expect.len(), expect.len());
    }

    /// Builds, runs and removes.
    pub async fn check(&self, name: &str, files: &[(&str, &str)], expect: &[&str]) {
        self.image(name, files);
        self.run(name, expect).await;
        remove(name);
    }
}

/// The container and the image of a run. SV_SDK_KEEP keeps the image for the next one.
pub fn remove(name: &str) {
    if std::env::var_os("SV_SDK_KEEP").is_none() {
        docker(&["image", "rm", "--force", &format!("sv-sdk-{name}")]);
        docker(&["network", "rm", NETWORK]);
    }
}
