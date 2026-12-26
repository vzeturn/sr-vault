//! What a stranger reaches before anybody knows who he is, and what one caller can hold (docs/tests/sv-server.md, H, M,
//! X6 and W7).
use crate::aws::{Key, sign};
use crate::connections::{LONG, eventually};
use crate::people::Directory;
use crate::samples::{Disk, LOGO_PATH, World};
use crate::support::{Client, OWNER, PASSWORD, Server};
use hyper::Method;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sv_core::{AuditEvent, Context};
use sv_server::aws::BODY;
use sv_server::config::{Config, Limits};
use sv_server::limits::{Limiter, Place, Pool};
use sv_server::routes::{self, Access, Body, SMALL};
use sv_types::Outcome;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;

type Line = TlsStream<TcpStream>;

/// Requests from 127.0.0.1 may name another client, so one test can be many.
async fn world(change: impl FnOnce(&mut Config)) -> World {
    let s = Server::with_hooks(
        |c| {
            c.trusted_proxies = vec!["127.0.0.1".into()];
            change(c);
        },
        |h| {
            h.directory = Some(Arc::new(Directory));
            h.rotate = Some(Arc::new(|_, _, _| Ok(())));
        },
    )
    .await;
    World::on(s, Disk::default()).await
}

/// Announces a body of so many bytes, sends this part of it and leaves the connection open.
async fn begin(c: &Client, method: &str, path: &str, length: usize, part: &str) -> Line {
    let mut t = c.narrow().await.unwrap();
    let mut head = format!("{method} {path} HTTP/1.1\r\ncontent-length: {length}\r\n");
    if !c.headers.contains_key("host") {
        head += "host: localhost\r\n";
    }
    for (k, v) in &c.headers {
        head += &format!("{k}: {}\r\n", v.to_str().unwrap());
    }
    t.write_all(format!("{head}\r\n{part}").as_bytes())
        .await
        .unwrap();
    t.flush().await.unwrap();
    t
}
/// Status and body of the answer that comes now.
async fn answer(t: &mut Line) -> (u16, Value) {
    let mut got = Vec::new();
    let read = async {
        loop {
            let text = String::from_utf8_lossy(&got).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let head = head.to_lowercase();
                let length = head.split("content-length: ").nth(1).unwrap();
                let length: usize = length.split("\r\n").next().unwrap().parse().unwrap();
                if body.len() >= length {
                    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
                    return (status, serde_json::from_str(body).unwrap());
                }
            }
            let mut part = [0; 4096];
            let n = t.read(&mut part).await.unwrap();
            assert!(n > 0, "closed after {text:?}");
            got.extend(&part[..n]);
        }
    };
    timeout(LONG, read).await.expect("an answer")
}

const GET: &str = "secretsmanager.GetSecretValue";
const PUT: &str = "secretsmanager.PutSecretValue";
const READ: &str = r#"{"SecretId":"erp/db"}"#;

async fn signed(w: &World, from: &Client, target: &str, body: &str) -> (u16, String) {
    let c = sign(from, &w.key, w.s.now(), target, body);
    let r = c.send(Method::POST, "/", body.to_owned()).await;
    let kind = r.json()["__type"].as_str().unwrap_or_default().to_owned();
    (r.status.as_u16(), kind)
}
async fn applications_work(w: &World) {
    assert_eq!(signed(w, &w.s.client(), GET, READ).await.0, 200);
    let sign_in = "/api/v1/auth/machine";
    w.s.client().post(sign_in, &w.machine_sign_in).await.is(200);
}

/// H1
#[tokio::test(flavor = "multi_thread")]
async fn unfinished_bodies_of_two_addresses_do_not_stop_the_applications() {
    let w = world(|_| {}).await;
    let limiter = &w.s.app().limiter;
    let free = || limiter.intake(Pool::Machine).memory.available_permits();
    let all = free();
    let part = "x".repeat(8000);
    let json = w.s.client().with("content-type", "application/json");
    let mut held = Vec::new();
    for n in 0..16 {
        let ip = format!("10.0.0.{}", n % 2 + 1);
        let from = json.with("x-forwarded-for", &ip);
        // Without a signature: refused before the body, also when it is announced as large as it may be.
        let mut t = begin(&from, "POST", "/", BODY, &part).await;
        let (status, body) = answer(&mut t).await;
        assert_eq!(
            (status, &body["__type"]),
            (400, &json!("MissingAuthenticationToken"))
        );
        // With the id of a real key and without its secret, and a sign-in of a machine.
        let known = sign(&from, &w.key, w.s.now(), GET, "another");
        held.push(begin(&known, "POST", "/", BODY, &part).await);
        held.push(begin(&from, "POST", "/api/v1/auth/machine", SMALL, &part).await);
    }
    eventually(|| limiter.intake(Pool::Machine).places.used() == 16).await;
    eventually(|| limiter.intake(Pool::MachineSignIn).places.used() == 16).await;
    applications_work(&w).await;
    drop(held);
    eventually(|| free() == all).await;
}

/// H2
#[tokio::test(flavor = "multi_thread")]
async fn applications_that_were_here_before_have_a_reserve_of_everything() {
    let w = world(|_| {}).await;
    let limiter = &w.s.app().limiter;
    let places = |enter: &dyn Fn(IpAddr) -> Option<Place>| -> Vec<Place> {
        let stranger = |n: u32| IpAddr::from(Ipv4Addr::from(0xc612_0000 + n));
        let held: Vec<_> = (0..5000).map_while(|n| enter(stranger(n))).collect();
        assert!(held.len() < 5000);
        held
    };
    let mut held = Vec::new();
    let mut memory = Vec::new();
    for pool in [Pool::Machine, Pool::MachineSignIn] {
        held.extend(places(&|ip| limiter.receive(pool, ip).ok()));
        let all = Arc::clone(&limiter.intake(pool).memory);
        let n = u32::try_from(all.available_permits()).unwrap();
        memory.push(all.try_acquire_many_owned(n).unwrap());
    }
    held.extend(places(&|ip| limiter.enter(Pool::Machine, ip).ok()));
    let stranger = w.s.client().with("x-forwarded-for", "203.0.113.9");
    assert_eq!(signed(&w, &stranger, GET, READ).await.0, 503);
    let r = stranger
        .post("/api/v1/auth/machine", &w.machine_sign_in)
        .await;
    r.fails(503, "overloaded");
    for _ in 0..5 {
        applications_work(&w).await;
    }
}

/// H3
#[tokio::test(flavor = "multi_thread")]
async fn the_head_of_an_aws_call_is_checked_before_its_body() {
    let w = World::new().await;
    let (c, now) = (w.s.client(), w.s.now());
    let good = sign(&c, &w.key, now, GET, READ);
    let nobody = Key {
        id: "AKSVNOBODY".into(),
        ..w.key.clone()
    };
    let hashed = |c: &Client| {
        let names = c
            .header("authorization")
            .replace(";x-amz-date", ";x-amz-content-sha256;x-amz-date");
        c.with("authorization", &names)
            .with("x-amz-content-sha256", &"0".repeat(64))
    };
    let at = |ms: i64, target| sign(&c, &w.key, now + ms, target, READ);
    let other_day = good
        .header("authorization")
        .replace("/eu-central-1/", "/x/eu-central-1/");
    for (name, c, kind) in [
        (
            "no signature",
            good.without("authorization"),
            "MissingAuthenticationToken",
        ),
        (
            "rubbish",
            good.with("authorization", "AWS4-HMAC-SHA256 x"),
            "IncompleteSignature",
        ),
        (
            "scope",
            good.with("authorization", &other_day),
            "IncompleteSignature",
        ),
        ("no date", good.without("x-amz-date"), "IncompleteSignature"),
        (
            "no key",
            sign(&c, &nobody, now, GET, READ),
            "InvalidSignatureException",
        ),
        (
            "no key, hash",
            hashed(&sign(&c, &nobody, now, GET, READ)),
            "InvalidSignatureException",
        ),
        ("old", at(-6 * 60_000, GET), "RequestExpired"),
        ("old, hash", hashed(&at(-6 * 60_000, GET)), "RequestExpired"),
        ("early", at(6 * 60_000, GET), "RequestExpired"),
        ("early write", at(60_000, PUT), "RequestExpired"),
    ] {
        let (status, body) = answer(&mut begin(&c, "POST", "/", 1000, "{").await).await;
        assert_eq!(
            (status, body["__type"].as_str()),
            (400, Some(kind)),
            "{name}"
        );
    }
    // A good head is not the whole proof: the body decides.
    let (start, end) = READ.split_at(5);
    for (end, status) in [(end.to_owned(), 200), (end.replace("db", "dc"), 400)] {
        let mut t = begin(&good, "POST", "/", READ.len(), start).await;
        t.write_all(end.as_bytes()).await.unwrap();
        assert_eq!(answer(&mut t).await.0, status);
    }
}

/// H4
#[tokio::test(flavor = "multi_thread")]
async fn the_answer_of_an_identity_provider_that_is_not_set_up_is_not_read() {
    let s = Server::start().await;
    s.owner().await;
    let c = s
        .client()
        .with("content-type", "application/x-www-form-urlencoded");
    let mut t = begin(&c, "POST", "/api/v1/auth/saml/acs", 1000, "x").await;
    let (status, body) = answer(&mut t).await;
    assert_eq!((status, &body["code"]), (404, &json!("not_configured")));
}

/// H5
#[tokio::test(flavor = "multi_thread")]
async fn an_aws_call_has_at_most_256_kib() {
    let w = World::new().await;
    assert_eq!(BODY, 256 * 1024);
    let target = "secretsmanager.GetRandomPassword";
    let c = w.s.client();
    let body = |n: usize| format!("{{{}}}", " ".repeat(n - 2));
    assert_eq!(signed(&w, &c, target, &body(BODY)).await.0, 200);
    let large = sign(&c, &w.key, w.s.now(), target, &body(BODY + 1));
    let (status, body) = answer(&mut begin(&large, "POST", "/", BODY + 1, "{").await).await;
    // Not the answer for a body that never comes to its end.
    assert_eq!(
        (status, &body["Message"]),
        (400, &json!("The request is too large."))
    );
}

/// H6: for the routes that come later.
#[test]
fn no_route_takes_much_from_somebody_unknown() {
    for r in routes::all() {
        let name = format!("{} {}", r.method, r.path);
        let size = match r.body {
            Body::None => continue,
            Body::Json(n) | Body::Form(n) => n,
            Body::Upload(_) | Body::Restore(_) => usize::MAX,
        };
        match r.access {
            Access::Signed(_) => assert!(r.before.is_some(), "{name}"),
            // Their bodies must not stand in the way of signed calls.
            Access::Open(_) => assert!(r.pool != Pool::Machine, "{name}"),
            _ => continue,
        }
        assert!(
            size <= SMALL || r.before.is_some(),
            "{name}: large without a check"
        );
        assert!(size <= BODY || size == usize::MAX, "{name}: {size}");
        assert!(Limiter::has_reserve(r.pool), "{name}: no reserve");
    }
}

/// Records that make an export of some MiB, more than a connection takes without a reader.
fn fill(w: &World, records: usize) {
    let ctx = Context::system("test");
    for _ in 0..records {
        let mut e = AuditEvent::new("test.fill", Outcome::Success);
        // A value is cut at a few hundred characters.
        for n in 0..8 {
            e = e.detail(&format!("x{n}"), "y".repeat(4000));
        }
        w.s.app().vault.record(&ctx, e).unwrap();
    }
}
const EXPORT: &str = "/api/v1/audit/export";
/// An export of which nobody reads more than the start.
async fn unread(c: &Client) -> (Line, usize) {
    let c = c.with("content-type", "application/json");
    started(begin(&c, "POST", EXPORT, 2, "{}").await).await
}
/// Reads the start of a large answer, and gives its length.
async fn started(mut t: Line) -> (Line, usize) {
    let mut start = [0; 1200];
    timeout(LONG, t.read_exact(&mut start))
        .await
        .unwrap()
        .unwrap();
    let start = String::from_utf8_lossy(&start).to_lowercase();
    assert!(start.starts_with("http/1.1 200"), "{start}");
    let length = start.split("content-length: ").nth(1).unwrap();
    let length: usize = length.split("\r\n").next().unwrap().parse().unwrap();
    assert!(length > 4_000_000, "{length}");
    (t, length)
}
/// Places in the pool, files on their way and bytes.
fn in_use(w: &World) -> (usize, u64, usize) {
    let app = w.s.app();
    let files = std::fs::read_dir(&app.config.temp_dir).unwrap().count();
    (app.limiter.pool(Pool::Ui).used(), app.temp.used(), files)
}

/// M1, M2
#[tokio::test(flavor = "multi_thread")]
async fn an_export_that_nobody_reads_keeps_its_place_and_is_the_only_one_of_its_person() {
    let w = World::new().await;
    fill(&w, 500);
    let (t, length) = unread(&w.auditor.client).await;
    let (places, bytes, files) = in_use(&w);
    assert_eq!((places, files), (1, 1));
    assert!(bytes >= length as u64 - 1200, "{bytes} {length}");
    for _ in 0..20 {
        let r = w.auditor.post(EXPORT, &json!({})).await;
        r.fails(409, "conflict");
    }
    assert_eq!(in_use(&w), (1, bytes, 1));
    // Somebody else gets the whole file meanwhile.
    let r = w.owner.post(EXPORT, &json!({})).await.is(200);
    assert_eq!(r.header("content-length"), r.body.len().to_string());
    assert!(r.body.len() >= length);
    // The caller goes away: everything is free.
    drop(t);
    eventually(|| in_use(&w) == (0, 0, 0)).await;
    w.auditor.post(EXPORT, &json!({})).await.is(200);
}

/// M3
#[tokio::test(flavor = "multi_thread")]
async fn an_export_ends_at_its_time_also_when_nobody_reads() {
    let w = World::on(
        Server::with_hooks(
            |c| {
                c.limits.download_ms = 15_000;
                // The connection has a limit for a reader that stands still. Here the file ends, not the connection.
                c.limits.body_ms = 600_000;
            },
            |h| h.directory = Some(Arc::new(Directory)),
        )
        .await,
        Disk::default(),
    )
    .await;
    fill(&w, 500);
    let (mut t, length) = unread(&w.auditor.client).await;
    assert_eq!(in_use(&w).0, 1);
    eventually(|| in_use(&w) == (0, 0, 0)).await;
    // What was on its way still comes, but it does not look like the whole file.
    let mut rest = Vec::new();
    let _ = timeout(LONG, t.read_to_end(&mut rest)).await.unwrap();
    assert!(rest.len() < length - 1200, "{} of {length}", rest.len());
}

/// M4
#[tokio::test(flavor = "multi_thread")]
async fn an_export_without_space_is_refused_and_leaves_nothing() {
    let w = World::on(
        Server::with_hooks(
            |c| c.temp_bytes = 4 * 1024 * 1024,
            |h| h.directory = Some(Arc::new(Directory)),
        )
        .await,
        Disk::default(),
    )
    .await;
    w.auditor.post(EXPORT, &json!({})).await.is(200);
    fill(&w, 1000);
    let r = w.auditor.post(EXPORT, &json!({})).await;
    r.fails(503, "too_much");
    eventually(|| in_use(&w) == (0, 0, 0)).await;
    let few = json!({ "action": "auth.sign_in" });
    w.auditor.post(EXPORT, &few).await.is(200);
}

/// M5
#[tokio::test(flavor = "multi_thread")]
async fn one_person_sends_one_file_at_a_time() {
    let w = World::new().await;
    let c = &w.owner.client;
    let t = begin(c, "PUT", LOGO_PATH, 900_000, &"x".repeat(9000)).await;
    eventually(|| in_use(&w).1 > 0).await;
    w.owner.upload(LOGO_PATH, "x").await.fails(409, "conflict");
    // It waits for its body without a place in the pool.
    assert_eq!(in_use(&w).0, 0);
    drop(t);
    eventually(|| in_use(&w) == (0, 0, 0)).await;
    w.owner.upload(LOGO_PATH, "x").await.fails(400, "invalid");
}

/// X6
#[tokio::test(flavor = "multi_thread")]
async fn a_known_person_is_not_kept_out_by_a_neighbour() {
    let s = Server::with(|c| {
        c.trusted_proxies = vec!["127.0.0.1".into()];
        c.limits.sign_ins = Limits::default().sign_ins;
    })
    .await;
    let owner = s.owner().await;
    let from = |ip: &str| s.client().with("x-forwarded-for", ip);
    let path = "/api/v1/auth/local";
    let (good, bad) = ("fd00:1::600d", "fd00:1::bad");
    let right = json!({ "username": OWNER, "password": PASSWORD });
    let first = from(good).post(path, &right).await.is(200).json();
    let second = json!({ "ticket": first["ticket"], "code": owner.code(&s) });
    from(good).post("/api/v1/auth/totp", &second).await.is(200);

    let guess = json!({ "username": "x", "password": "y" });
    let mut n = 0;
    while from(bad).post(path, &guess).await.status != 429 {
        n += 1;
        assert!(n < 1000);
    }
    // Nothing comes back into the bucket during the rest of the test.
    let limiter = &s.app().limiter;
    let ahead = Instant::now() + Duration::from_secs(3600);
    while limiter
        .take(&limiter.sign_ins, bad.parse().unwrap(), ahead)
        .is_ok()
    {}
    // A stranger in the same network waits with the attacker, the known address does not.
    from("fd00:1::2")
        .post(path, &right)
        .await
        .fails(429, "rate_limited");
    from(good).post(path, &right).await.is(200);
    let known = &limiter.known;
    let holds = |ip: &str| known.holds(ip.parse().unwrap(), Instant::now());
    assert!(holds(good) && !holds(bad) && !holds("fd00:1::"));
}

/// W7
#[tokio::test(flavor = "multi_thread")]
async fn a_signed_write_is_not_done_again_after_seal_and_unseal() {
    let w = World::new().await;
    crate::aws::everything_in_erp(&w);
    let body =
        json!({ "SecretId": "erp/db", "SecretString": "{\"password\":\"made up\"}" }).to_string();
    let c = w.s.client();
    let write = |at: i64| sign(&c, &w.key, at, PUT, &body);
    let send = async |c: &Client| {
        let r = c.send(Method::POST, "/", body.clone()).await;
        let kind = r.json()["__type"].as_str().unwrap_or_default().to_owned();
        (r.status.as_u16(), kind)
    };
    let refused = || (400, "ThrottlingException".to_owned());
    let now = write(w.s.now());
    // The most that the server takes ahead of its clock.
    let ahead = write(w.s.now() + 29_000);
    for c in [&now, &ahead] {
        assert_eq!(send(c).await.0, 200);
        assert_eq!(send(c).await, refused());
    }
    // This one is on its way during all of it.
    let (start, end) = body.split_at(10);
    let late = write(w.s.now() + 1_000);
    let mut late = begin(&late, "POST", "/", body.len(), start).await;
    let limiter = &w.s.app().limiter;
    eventually(|| limiter.intake(Pool::Machine).places.used() == 1).await;

    w.owner.post("/api/v1/seal", &json!({})).await.is(200);
    let (last, share) = w.shares_but_one().await;
    last.post("/api/v1/unseal", &share).await.is(200);
    for c in [&now, &ahead] {
        assert_eq!(send(c).await, refused());
    }
    late.write_all(end.as_bytes()).await.unwrap();
    let (status, answer) = answer(&mut late).await;
    assert_eq!(
        (status, &answer["__type"]),
        (400, &json!("ThrottlingException"))
    );
    // Reads work at once, writes a little later.
    assert_eq!(signed(&w, &c, GET, READ).await.0, 200);
    assert_eq!(send(&write(w.s.now())).await, refused());
    w.s.clock.advance(30_000);
    for c in [&now, &ahead] {
        assert_eq!(send(c).await, refused());
    }
    assert_eq!(send(&write(w.s.now() + 1_000)).await.0, 200);
}

/// M12
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_that_nobody_reads_keeps_its_place_and_is_the_only_one_of_its_person() {
    let w = World::new().await;
    fill(&w, 500);
    w.owner.step_up(&w.s).await;
    let r = w.owner.post("/api/v1/backup", &json!({})).await.is(200);
    let path = format!("/api/v1/backups/{}/file", r.json()["id"].as_str().unwrap());
    let (t, _) = started(begin(&w.owner.client, "GET", &path, 0, "").await).await;
    assert_eq!(in_use(&w), (1, 0, 0));
    for _ in 0..20 {
        w.owner.get(&path).await.fails(409, "conflict");
    }
    assert_eq!(in_use(&w), (1, 0, 0));
    // An export of the same person is another kind.
    w.owner.post(EXPORT, &json!({})).await.is(200);
    drop(t);
    eventually(|| in_use(&w) == (0, 0, 0)).await;
    let r = w.owner.get(&path).await.is(200);
    assert_eq!(r.header("content-length"), r.body.len().to_string());
}

/// M13
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_that_comes_back_waits_on_the_disk_of_the_vault_one_for_a_person() {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let c = w
        .owner
        .client
        .with("content-type", "application/octet-stream");
    let dir = w.s.app().config.data_dir.clone();
    let waiting = || {
        let all = std::fs::read_dir(&dir).unwrap();
        let name = |f: std::io::Result<std::fs::DirEntry>| f.unwrap().file_name();
        all.map(name)
            .filter(|n| n.to_string_lossy().starts_with("upload-"))
            .count()
    };
    let path = "/api/v1/restore";
    let t = begin(&c, "POST", path, 1 << 30, "the start").await;
    eventually(|| waiting() == 1).await;
    // Neither a place of the pool nor bytes of the small directory.
    eventually(|| in_use(&w) == (0, 0, 0)).await;
    for _ in 0..5 {
        c.send(Method::POST, path, "x").await.fails(409, "conflict");
    }
    assert_eq!(waiting(), 1);
    drop(t);
    eventually(|| waiting() == 0).await;
}
