//! A flood while an application reads its secret (docs/tests/sv-server.md, L1 to L4). Run by hand, on a quiet computer:
//! cargo test --release -p sv-server --test it flood:: -- --ignored --nocapture
//! The load comes from the same computer and takes its share of the processor, so the numbers are on the safe side.
use crate::aws;
use crate::outside::Outside;
use crate::support::{Client, OWNER, PASSWORD};
use http_body_util::BodyExt as _;
use hyper::Method;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt as _;
use tokio::task::JoinSet;
use tokio::time::sleep;

/// The application comes from an address of its own.
const APP: &str = "::1";
const FLOOD: &str = "127.0.0.1";
const LOCAL: &str = "/api/v1/auth/local";
const N: usize = 200;

pub type Count = Arc<Mutex<BTreeMap<String, u64>>>;
fn add(c: &Count, what: impl ToString) {
    *c.lock().unwrap().entry(what.to_string()).or_default() += 1;
}

struct Row {
    ms: Vec<f64>,
    failed: usize,
}
impl Row {
    fn print(&mut self, name: &str) -> f64 {
        self.ms.sort_by(f64::total_cmp);
        let at = |p: f64| {
            let last = self.ms.len().saturating_sub(1);
            self.ms
                .get((last as f64 * p).round() as usize)
                .copied()
                .unwrap_or(f64::NAN)
        };
        let (n, p95) = (self.ms.len() + self.failed, at(0.95));
        println!(
            "  {name:<34} n={n} failed={} median={:.2} ms p95={p95:.2} ms max={:.2} ms",
            self.failed,
            at(0.5),
            at(1.0)
        );
        p95
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// Reads with a token over one connection that stays open.
async fn reads(c: &Client) -> Row {
    let mut row = Row {
        ms: Vec::new(),
        failed: 0,
    };
    let mut send = c.connect().await.unwrap();
    for _ in 0..N {
        let mut r = c.request(Method::GET, "/", "");
        *r.uri_mut() = "/api/v1/app/secrets/erp/db".parse().unwrap();
        let start = Instant::now();
        send.ready().await.unwrap();
        let res = send.send_request(r).await.unwrap();
        let ok = res.status() == 200;
        res.into_body().collect().await.unwrap();
        match ok {
            true => row.ms.push(start.elapsed().as_secs_f64() * 1000.0),
            false => row.failed += 1,
        }
        sleep(Duration::from_millis(10)).await;
    }
    row
}

/// Requests of an AWS client, each on a new connection with its handshake.
async fn aws_reads(o: &Outside, n: usize) -> Row {
    let (mut row, key) = (
        Row {
            ms: Vec::new(),
            failed: 0,
        },
        o.key(),
    );
    for _ in 0..n {
        let body = r#"{"SecretId":"erp/db"}"#;
        let c = aws::sign(
            &o.client(APP),
            &key,
            now_ms(),
            "secretsmanager.GetSecretValue",
            body,
        );
        let start = Instant::now();
        match c.try_send(Method::POST, "/", body).await {
            Some(r) if r.status == 200 => row.ms.push(start.elapsed().as_secs_f64() * 1000.0),
            _ => row.failed += 1,
        }
        sleep(Duration::from_millis(40)).await;
    }
    row
}

/// The first step of a person with the right password.
async fn sign_ins(o: &Outside) -> Row {
    let mut row = Row {
        ms: Vec::new(),
        failed: 0,
    };
    let body = json!({ "username": OWNER, "password": PASSWORD });
    for _ in 0..30 {
        let start = Instant::now();
        let c = o.client(APP).with("content-type", "application/json");
        match c.try_send(Method::POST, LOCAL, body.to_string()).await {
            Some(r) if r.status == 200 => row.ms.push(start.elapsed().as_secs_f64() * 1000.0),
            _ => row.failed += 1,
        }
        sleep(Duration::from_millis(500)).await;
    }
    row
}

/// Each guess on a new connection, as fast as the server lets it in.
async fn guess_from_one_address(c: Client, stop: Arc<AtomicBool>, count: Count) {
    let c = c.with("content-type", "application/json");
    while !stop.load(Relaxed) {
        let body = json!({ "username": "somebody", "password": "a wrong password" }).to_string();
        match c.try_send(Method::POST, LOCAL, body).await {
            Some(r) => add(&count, r.status.as_u16()),
            None => {
                add(&count, "refused");
                sleep(Duration::from_millis(1)).await;
            }
        }
    }
}

/// Guesses that all come from other addresses, so that no limit per address helps.
pub async fn guess_from_many_addresses(c: Client, stop: Arc<AtomicBool>, count: Count) {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    while !stop.load(Relaxed) {
        let Ok(mut send) = c.connect().await else {
            add(&count, "refused");
            sleep(Duration::from_millis(50)).await;
            continue;
        };
        while !stop.load(Relaxed) {
            let n = NEXT.fetch_add(1, Relaxed);
            let from = std::net::Ipv4Addr::from(0x0a00_0000 + n % 0x00ff_ffff).to_string();
            let c = c
                .with("content-type", "application/json")
                .with("x-forwarded-for", &from);
            let body =
                json!({ "username": format!("somebody{n}"), "password": "a wrong password" });
            let mut r = c.request(Method::POST, "/", body.to_string());
            *r.uri_mut() = LOCAL.parse().unwrap();
            if send.ready().await.is_err() {
                break;
            }
            let Ok(res) = send.send_request(r).await else {
                break;
            };
            add(&count, res.status().as_u16());
            let _ = res.into_body().collect().await;
        }
    }
}

/// Connections that say nothing, headers and bodies that never end. Each one is opened again when it was closed.
async fn hold(c: Client, kind: usize, stop: Arc<AtomicBool>, count: Count) {
    while !stop.load(Relaxed) {
        let Ok(mut t) = c.tls(false).await else {
            add(&count, "refused");
            sleep(Duration::from_millis(100)).await;
            continue;
        };
        add(&count, "held");
        let head: &[u8] = match kind {
            0 => b"",
            1 => b"GET /api/v1/health HTTP/1.1\r\nhost: localhost\r\nx-a: ",
            _ => {
                b"POST /api/v1/auth/local HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
                  content-length: 1000\r\n\r\n{"
            }
        };
        let mut good = t.write_all(head).await.is_ok();
        while good && !stop.load(Relaxed) {
            sleep(Duration::from_millis(200)).await;
            if kind > 0 {
                good = t.write_all(b"a").await.is_ok() && t.flush().await.is_ok();
            } else {
                let mut b = [0; 1];
                let read = tokio::io::AsyncReadExt::read(&mut t, &mut b);
                good = tokio::time::timeout(Duration::from_millis(10), read)
                    .await
                    .is_err();
            }
        }
    }
}

async fn reset(c: Client, stop: Arc<AtomicBool>, count: Count) {
    while !stop.load(Relaxed) {
        let Ok(t) = c.tls(true).await else {
            add(&count, "refused");
            sleep(Duration::from_millis(20)).await;
            continue;
        };
        let Ok((mut send, conn)) = h2::client::handshake(t).await else {
            continue;
        };
        tokio::spawn(conn);
        while let Ok(mut ready) = send.clone().ready().await {
            let r = hyper::Request::post("https://localhost/api/v1/auth/local")
                .body(())
                .unwrap();
            let Ok((_, mut stream)) = ready.send_request(r, false) else {
                break;
            };
            stream.send_reset(h2::Reason::CANCEL);
            add(&count, "reset");
            send = ready;
            tokio::task::yield_now().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement of about three minutes; run it with --release"]
async fn an_application_keeps_its_secret_during_a_flood() {
    let mut servers = Vec::new();
    for proxy in [false, true] {
        let o = Outside::start(proxy).await;
        let c = o.client(APP);
        let r = c
            .post("/api/v1/auth/machine", &o.facts.machine)
            .await
            .is(200);
        let bearer = format!("Bearer {}", r.json()["token"].as_str().unwrap());
        let app = c.with("authorization", &bearer);
        // Warm caches first.
        reads(&app).await;
        servers.push((o, app));
    }
    let mut worst: f64 = 0.0;
    let mut failed = 0;
    let kinds = [
        "quiet",
        "one address",
        "many addresses",
        "one address, idle and slow",
        "http/2 reset",
        "quiet again",
    ];
    for (kind, name) in kinds.into_iter().enumerate() {
        let (o, app) = &servers[usize::from(kind == 2)];
        let (stop, count) = (Arc::new(AtomicBool::new(false)), Count::default());
        let mut all = JoinSet::new();
        let c = || (o.client(FLOOD), stop.clone(), count.clone());
        if kind == 1 || kind == 3 {
            for _ in 0..64 {
                let (c, stop, count) = c();
                all.spawn(guess_from_one_address(c, stop, count));
            }
        }
        if kind == 2 {
            for _ in 0..100 {
                let (c, stop, count) = c();
                all.spawn(guess_from_many_addresses(c, stop, count));
            }
        }
        if kind == 3 {
            for n in 0..150 {
                let (c, stop, count) = c();
                all.spawn(hold(c, n % 3, stop, count));
            }
        }
        if kind == 4 {
            for _ in 0..16 {
                let (c, stop, count) = c();
                all.spawn(reset(c, stop, count));
            }
        }
        sleep(Duration::from_secs(2)).await;
        println!("{name}");
        let start = Instant::now();
        let mut read = reads(app).await;
        let mut aws = aws_reads(o, 60).await;
        let mut people = sign_ins(o).await;
        failed += read.failed + aws.failed;
        worst = worst.max(read.print("application, token, open connection"));
        worst = worst.max(aws.print("application, AWS, new connection"));
        people.print("person, right password");
        let memory = o.memory();
        stop.store(true, Relaxed);
        while let Ok(Some(r)) = tokio::time::timeout(Duration::from_secs(5), all.join_next()).await
        {
            r.unwrap();
        }
        all.shutdown().await;
        let seconds = start.elapsed().as_secs_f64() + 2.0;
        let count: Vec<_> = count
            .lock()
            .unwrap()
            .iter()
            .map(|(k, n)| format!("{k}: {:.0}/s", *n as f64 / seconds))
            .collect();
        println!(
            "  flood: {}; memory of the server {memory} MiB",
            count.join(", ")
        );
        // The budgets of the addresses fill up again.
        sleep(Duration::from_secs(12)).await;
    }
    assert_eq!(failed, 0, "no application was refused");
    assert!(worst < 500.0, "{worst} ms");
}
