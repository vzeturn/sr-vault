//! The server as a process of its own, on real files, with the real clock, the limits and the password hashing of an
//! installation. For the tests that measure and for those that let other programs in: flood.rs and aws_sdk.rs.
use crate::aws::{Key, everything_in_erp};
use crate::people::Directory;
use crate::samples::{Disk, World, machine_input};
use crate::support::{Client, OPEN_LONG_ENOUGH_MS, Server, clock};
use hyper::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use sv_auth::local::HashCost;
use sv_server::Hooks;
use sv_server::config::Limits;

const WHERE: &str = "SV_TEST_SERVER_FILE";
const PROXY: &str = "SV_TEST_SERVER_PROXY";
/// The name of the computer inside a container.
pub const HOST: &str = "host.docker.internal";

#[derive(Serialize, Deserialize)]
pub struct Facts {
    pub port: u16,
    pub ca: String,
    pub key: (String, String),
    pub machine: Value,
}

/// Ends the process, also when the test fails.
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        // It ends when its input closes; the rest is for the case that it hangs.
        drop(self.0.stdin.take());
        std::thread::sleep(Duration::from_millis(500));
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
pub struct Outside {
    child: Process,
    pub facts: Facts,
    _dir: tempfile::TempDir,
}
impl Outside {
    /// `proxy`: requests from 127.0.0.1 may name another client, so a flood can come from many addresses.
    pub async fn start(proxy: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let file: PathBuf = dir.path().join("facts");
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["outside::serve", "--exact", "--ignored"])
            .env(WHERE, &file)
            .env(PROXY, if proxy { "127.0.0.1" } else { "" })
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn();
        let child = Process(child.unwrap());
        for _ in 0..1200 {
            if let Ok(text) = std::fs::read(&file) {
                let facts = serde_json::from_slice(&text).unwrap();
                return Self {
                    child,
                    facts,
                    _dir: dir,
                };
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the server did not start");
    }
    /// From 127.0.0.1 or from ::1: two addresses for the limits.
    pub fn client(&self, from: &str) -> Client {
        let to = SocketAddr::new(from.parse().unwrap(), self.facts.port);
        Client::new(to, &self.facts.ca, None)
    }
    pub fn key(&self) -> Key {
        let (id, secret) = self.facts.key.clone();
        Key { id, secret }
    }
    /// Memory of the process in MiB.
    pub fn memory(&self) -> u64 {
        let id = self.child.0.id().to_string();
        let out = Command::new("ps")
            .args(["-o", "rss=", "-p", &id])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u64>()
            .unwrap()
            / 1024
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "the process that Outside starts"]
async fn serve() {
    let Ok(file) = std::env::var(WHERE) else {
        return;
    };
    // Filled without the limits, which would slow the many sign-ins of the set-up down.
    let names = ["localhost", HOST].map(str::to_owned).to_vec();
    let s = Server::with_hooks(
        |c| c.tls_names = names,
        |h| {
            h.hash_cost = HashCost::default();
            h.directory = Some(Arc::new(Directory));
        },
    )
    .await;
    let w = World::on(s, Disk::default()).await;
    everything_in_erp(&w);
    let mut open = machine_input("erp-app");
    open["allowed_cidrs"] = json!(["0.0.0.0/0", "::/0"]);
    let path = format!("/api/v1/machines/{}", w.machine_id);
    w.owner.client.json(Method::PUT, &path, &open).await.is(200);
    let machine = w.machine_sign_in.clone();

    let World {
        s: Server { running, dir, .. },
        shares,
        key,
        ..
    } = w;
    let mut c = running.app.config.clone();
    running.stop().await;
    c.limits = Limits::default();
    c.listen = "[::]:0".parse().unwrap();
    let proxy = std::env::var(PROXY).unwrap_or_default();
    c.trusted_proxies = Some(proxy).filter(|p| !p.is_empty()).into_iter().collect();
    let hooks = Hooks {
        directory: Some(Arc::new(Directory)),
        rotate: Some(Arc::new(|_, _, _| Ok(()))),
        ..Hooks::default()
    };
    let running = sv_server::start(c, hooks).await.unwrap();
    let port = running.address.port();
    let ca = running.app.tls.ca_pem().unwrap();
    let mut client = Client::new(SocketAddr::new("::1".parse().unwrap(), port), &ca, None);
    for share in &shares[..3] {
        let r = client
            .post("/api/v1/unseal", &json!({ "share": share }))
            .await
            .is(200);
        let cookie = r.header("set-cookie").split(';').next().unwrap().to_owned();
        if !cookie.is_empty() {
            client = client.with("cookie", &cookie);
        }
    }
    assert!(!running.app.vault.status().sealed);
    // Somebody works at the address of the application: it is a known one.
    let s = Server {
        running,
        clock: clock(),
        dir,
    };
    s.person("carol").await;
    let Server { running, dir, .. } = s;
    // The applications of the tests write at once.
    tokio::time::sleep(Duration::from_millis(OPEN_LONG_ENOUGH_MS as u64)).await;
    let facts = Facts {
        port,
        ca,
        key: (key.id, key.secret),
        machine,
    };
    let part = format!("{file}.part");
    std::fs::write(&part, serde_json::to_vec(&facts).unwrap()).unwrap();
    std::fs::rename(&part, &file).unwrap();

    tokio::task::spawn_blocking(|| std::io::stdin().read_to_end(&mut Vec::new()))
        .await
        .unwrap()
        .unwrap();
    running.stop().await;
    drop(dir);
}
