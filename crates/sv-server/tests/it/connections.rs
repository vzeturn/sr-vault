//! Clients that misuse connections (SPEC section 9).
use crate::flood::{Count, guess_from_many_addresses};
use crate::support::{Client, OWNER, PASSWORD, Reply, Server};
use hyper::Method;
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};
use sv_server::config::Limits;
use sv_server::limits::{Place, Pool, Rate};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

/// Only against a test that hangs. No test here measures how fast something is: other work may take the processor.
pub const LONG: Duration = Duration::from_secs(60);

async fn closed(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
    let mut got = Vec::new();
    timeout(LONG, stream.read_to_end(&mut got))
        .await
        .expect("the server closes the connection")
        .ok();
    got
}

async fn lives(c: &Client) {
    c.get("/api/v1/health").await.is(200);
}

#[tokio::test]
async fn slow_headers_are_cut_off() {
    // No other limit may be the one that ends it.
    let s = Server::with(|c| {
        c.limits.header_ms = 400;
        c.limits.first_request_ms = 600_000;
        c.limits.idle_ms = 600_000;
    })
    .await;
    let c = s.client();
    let mut t = c.tls(false).await.unwrap();
    let slow = async {
        for b in b"GET /api/v1/health HTTP/1.1\r\nhost: localhost\r\nx-a: aaaaaaaaaaaaaaaaaaaaaaaa"
        {
            if t.write_all(&[*b]).await.is_err() || t.flush().await.is_err() {
                break;
            }
            sleep(Duration::from_millis(30)).await;
        }
        closed(&mut t).await
    };
    let got = slow.await;
    assert!(got.is_empty(), "{}", String::from_utf8_lossy(&got));
    lives(&c).await;
}

#[tokio::test]
async fn a_slow_body_gets_no_place_and_no_patience() {
    // One place in the pool: a slow sender must not hold it.
    let s = Server::with(|c| (c.limits.pool_sign_in, c.limits.body_ms) = (1, 600)).await;
    let c = s.client();
    let mut t = c.tls(false).await.unwrap();
    t.write_all(
        b"POST /api/v1/unseal HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
          content-length: 1000\r\n\r\n{",
    )
    .await
    .unwrap();
    t.flush().await.unwrap();
    sleep(Duration::from_millis(150)).await;
    c.post("/api/v1/unseal", &json!({ "share": "x" }))
        .await
        .fails(503, "not_initialised");
    let mut head = [0; 12];
    timeout(LONG, t.read_exact(&mut head))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&head, b"HTTP/1.1 408");
}

/// Announces a body that is too large, sends this part of it and reads the refusal.
async fn refused(
    c: &Client,
    more: &str,
    length: usize,
    part: usize,
) -> impl AsyncRead + AsyncWrite + Unpin {
    let mut t = c.tls(false).await.unwrap();
    let head = format!(
        "POST /api/v1/unseal HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n{more}\
         content-length: {length}\r\n\r\n"
    );
    t.write_all(head.as_bytes()).await.unwrap();
    t.write_all(&vec![b' '; part]).await.unwrap();
    t.flush().await.unwrap();
    let head = answer_head(&mut t).await;
    assert!(head.starts_with("http/1.1 413"), "{head}");
    t
}
/// The headers of the next answer, in small letters; its body is read too.
async fn answer_head(t: &mut (impl AsyncRead + Unpin)) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let b = timeout(LONG, t.read_u8()).await.unwrap();
        head.push(b.expect("an answer"));
    }
    let head = String::from_utf8(head).unwrap().to_lowercase();
    let length = head.split("content-length: ").nth(1).unwrap();
    let length = length.split("\r\n").next().unwrap().parse().unwrap();
    let mut body = vec![0; length];
    timeout(LONG, t.read_exact(&mut body))
        .await
        .unwrap()
        .unwrap();
    head
}

#[tokio::test]
async fn a_refused_body_may_be_sent_to_its_end() {
    // The rest arrives more slowly than headers may.
    let s = Server::with(|c| c.limits.header_ms = 300).await;
    let c = s.client();
    let mut t = refused(&c, "", 1_500_000, 500_000).await;
    for _ in 0..4 {
        sleep(Duration::from_millis(200)).await;
        t.write_all(&vec![b' '; 250_000])
            .await
            .expect("the connection stays open for the rest");
        t.flush().await.unwrap();
    }
    t.write_all(b"GET /api/v1/health HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .await
        .unwrap();
    t.flush().await.unwrap();
    let head = answer_head(&mut t).await;
    assert!(head.starts_with("http/1.1 200"), "{head}");
}

#[tokio::test]
async fn a_refused_body_without_end_is_cut_off() {
    // No other limit may be the one that ends it.
    let s = Server::with(|c| {
        c.limits.body_ms = 600_000;
        c.limits.header_ms = 600_000;
        c.limits.idle_ms = 600_000;
    })
    .await;
    let c = s.client();
    let length = 200_000_000;
    let mut t = refused(&c, "", length, 1).await;
    let part = vec![b' '; 100_000];
    let mut sent = 1;
    let send = async {
        while sent + part.len() < length && t.write_all(&part).await.is_ok() {
            sent += part.len();
        }
    };
    timeout(LONG, send)
        .await
        .expect("nobody waits for the server");
    // What the two sockets hold comes on top of the limit.
    assert!(sent < length / 2, "{sent}");
    lives(&c).await;
}

#[tokio::test]
async fn a_refused_body_that_stops_is_cut_off() {
    let s = Server::with(|c| {
        c.limits.body_ms = 600;
        c.limits.header_ms = 600_000;
        c.limits.idle_ms = 600_000;
    })
    .await;
    let c = s.client();
    let mut t = refused(&c, "", 1_500_000, 1000).await;
    let got = closed(&mut t).await;
    assert!(got.is_empty(), "{}", String::from_utf8_lossy(&got));
    lives(&c).await;
}

#[tokio::test]
async fn a_sender_that_asks_first_is_not_told_to_go_on_after_a_refusal() {
    let s = Server::with(|c| {
        c.limits.body_ms = 600_000;
        c.limits.header_ms = 600_000;
        c.limits.idle_ms = 600_000;
    })
    .await;
    let c = s.client();
    let mut t = refused(&c, "expect: 100-continue\r\n", 1_500_000, 0).await;
    let got = closed(&mut t).await;
    assert!(got.is_empty(), "{}", String::from_utf8_lossy(&got));
}

#[tokio::test]
async fn idle_connections_end_and_the_cap_per_address_holds() {
    let s = Server::with(|c| {
        c.limits.connections_per_ip = 40;
        c.limits.first_request_ms = 5_000;
        c.limits.idle_ms = 5_000;
    })
    .await;
    let c = s.client();
    let mut open = Vec::new();
    for _ in 0..40 {
        open.push(c.tls(false).await.unwrap());
    }
    assert!(c.tls(false).await.is_err());
    for mut t in open {
        closed(&mut t).await;
    }
    lives(&c).await;
    let gate = &s.app().limiter.connections;
    timeout(LONG, async {
        while gate.used() > 0 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("no place is lost");
}

#[tokio::test]
async fn a_connection_that_says_nothing_ends_at_the_handshake_limit() {
    let s = Server::with(|c| {
        c.limits.handshake_ms = 5_000;
        c.limits.handshakes_per_ip = 5;
    })
    .await;
    let c = s.client();
    let mut open = Vec::new();
    for _ in 0..5 {
        open.push(tokio::net::TcpStream::connect(c.address).await.unwrap());
    }
    let gate = &s.app().limiter.handshakes;
    timeout(LONG, async {
        while gate.used() < 5 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(c.tls(false).await.is_err());
    for mut t in open {
        closed(&mut t).await;
    }
    lives(&c).await;
}

#[tokio::test]
async fn too_many_new_connections_and_requests_are_refused() {
    let s = Server::with(|c| {
        c.limits.new_connections = Rate::new(1, 6);
        c.limits.requests = Rate::new(1, 4);
    })
    .await;
    let c = s.client();
    let mut send = c.connect().await.unwrap();
    let mut codes = Vec::new();
    let start = Instant::now();
    // One more for each second that the test takes.
    let more = || usize::try_from(start.elapsed().as_secs()).unwrap() + 1;
    for _ in 0..30 {
        let mut r = c.request(Method::GET, "/", "");
        *r.uri_mut() = "/api/v1/health".parse().unwrap();
        let res = send.send_request(r).await.unwrap();
        codes.push(res.status().as_u16());
        if res.status() == 429 {
            assert_eq!(res.headers()["retry-after"], "1");
            assert!(res.headers().contains_key("content-security-policy"));
        }
        send.ready().await.unwrap();
    }
    assert_eq!(codes[..4], [200; 4]);
    let good = codes.iter().filter(|c| **c == 200).count();
    assert!(good <= 4 + more(), "{codes:?}");
    let mut opened = 1;
    for _ in 0..30 {
        opened += usize::from(c.tls(false).await.is_ok());
    }
    assert!((6..=6 + more()).contains(&opened), "{opened}");
}

#[tokio::test]
async fn http2_rapid_reset_ends_the_connection_and_bars_the_address() {
    let s = Server::with(|c| c.limits.penalty_ms = 5_000).await;
    let c = s.client();
    let (mut send, conn) = h2::client::handshake(c.tls(true).await.unwrap())
        .await
        .unwrap();
    let conn = tokio::spawn(conn);
    let start = Instant::now();
    let mut sent = 0_u32;
    loop {
        assert!(start.elapsed() < LONG, "still open after {sent}");
        let Ok(mut ready) = send.clone().ready().await else {
            break;
        };
        let r = hyper::Request::get("https://localhost/api/v1/status")
            .body(())
            .unwrap();
        let Ok((_, mut stream)) = ready.send_request(r, true) else {
            break;
        };
        stream.send_reset(h2::Reason::CANCEL);
        sent += 1;
        if sent.is_multiple_of(10) {
            tokio::task::yield_now().await;
        }
        send = ready;
    }
    drop(send);
    assert!(conn.await.unwrap().is_err());
    let reached = s.app().requests.load(std::sync::atomic::Ordering::Relaxed);
    assert!(reached < 1_000, "{reached} of {sent}");
    // The address waits, then it may come back.
    assert!(c.tls(false).await.is_err());
    timeout(LONG, async {
        while c.tls(false).await.is_err() {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    lives(&c).await;
}

#[tokio::test]
async fn http2_carries_many_requests_at_once() {
    let s = Server::start().await;
    let c = s.client();
    let mut send = c.connect2().await;
    // The first answer brings the limit of 64 streams, so the client queues the rest itself.
    let first = c.request(Method::GET, "/api/v1/status", "");
    assert_eq!(send.send_request(first).await.unwrap().status(), 200);
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..200 {
        let (mut send, r) = (send.clone(), c.request(Method::GET, "/api/v1/status", ""));
        all.spawn(async move { send.send_request(r).await.unwrap().status().as_u16() });
    }
    // More than the pool of this address holds is answered at once, not queued.
    let codes = all.join_all().await;
    assert!(codes.iter().all(|c| [200, 503].contains(c)));
    assert!(codes.iter().filter(|c| **c == 200).count() >= 32);
}

#[tokio::test]
async fn a_known_client_signs_in_while_strangers_have_every_place() {
    let s = Server::with(|c| {
        c.trusted_proxies = vec!["127.0.0.1".into(), "::1".into()];
        c.limits.pool_sign_in = 1;
    })
    .await;
    s.owner().await;
    let stranger = "198.51.100.7".parse().unwrap();
    let _place = s.app().limiter.enter(Pool::SignIn, stranger).unwrap();
    let body = json!({ "username": OWNER, "password": PASSWORD });
    let from = |ip: &str| s.client().with("x-forwarded-for", ip);
    let path = "/api/v1/auth/local";
    from("198.51.100.8")
        .post(path, &body)
        .await
        .fails(503, "overloaded");
    // The owner signed in from here before.
    s.client().post(path, &body).await.is(200);
}

/// Everything that a sign-in needs, held by strangers at the same time.
#[tokio::test]
async fn a_known_person_signs_in_while_strangers_hold_every_resource() {
    let s = Server::with(|c| {
        (c.limits.connections, c.limits.handshakes) = (64, 8);
        // The connections of the strangers are held for good, so nothing may be freed by pressure.
        c.limits.idle_under_pressure_ms = 600_000;
    })
    .await;
    s.set_up().await;
    let body = json!({ "username": OWNER, "password": PASSWORD });
    let client = s.client().with("content-type", "application/json");
    let sign_in = || client.try_send(Method::POST, "/api/v1/auth/local", body.to_string());
    let limiter = &s.app().limiter;
    let stranger = |n: u32| IpAddr::from(Ipv4Addr::from(0xc612_0000 + n));
    let places = |enter: &dyn Fn(IpAddr) -> Option<Place>| -> Vec<Place> {
        let held: Vec<_> = (0..5000).map_while(|n| enter(stranger(n))).collect();
        assert!(held.len() < 5000);
        held
    };
    let connections = || places(&|ip| limiter.connect(Some(ip)).ok());
    let handshakes = || places(&|ip| limiter.handshake(ip).ok());
    let work = || places(&|ip| limiter.enter(Pool::SignIn, ip).ok());
    let bodies = || places(&|ip| limiter.receive(Pool::SignIn, ip).ok());
    let memory = || {
        let all = Arc::clone(&limiter.intake(Pool::SignIn).memory);
        let n = u32::try_from(all.available_permits()).unwrap();
        all.try_acquire_many_owned(n).unwrap()
    };
    // Each of them alone keeps an unknown address out.
    let good = |r: Option<Reply>| r.is_some_and(|r| r.status == 200);
    assert!(good(sign_in().await));
    for (name, hold) in [
        ("connections", &connections as &dyn Fn() -> Vec<Place>),
        ("handshakes", &handshakes),
        ("work", &work),
        ("bodies", &bodies),
    ] {
        // The connection before is counted until its task has ended.
        eventually(|| limiter.connections.used() == 0).await;
        let held = hold();
        assert!(!good(sign_in().await), "{name}");
        drop(held);
    }
    let held = memory();
    assert!(!good(sign_in().await), "memory");
    drop(held);
    // None of them, and not all together, keeps out somebody who signed in from here before.
    limiter
        .known
        .add("127.0.0.1".parse().unwrap(), Instant::now());
    eventually(|| limiter.connections.used() == 0).await;
    let _all = (connections(), handshakes(), work(), bodies(), memory());
    for _ in 0..5 {
        assert!(good(sign_in().await));
    }
}

pub async fn eventually(done: impl Fn() -> bool) {
    timeout(LONG, async {
        while !done() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

/// Guesses that come from a new address each time, as fast as they can be sent, and tables of the rates that are full of
/// such addresses (docs/tests/sv-server.md, C13). The measurement in flood.rs is the long form.
#[tokio::test(flavor = "multi_thread")]
async fn a_known_person_signs_in_during_a_flood_from_many_addresses() {
    let s = Server::with_hooks(
        |c| {
            c.trusted_proxies = vec!["127.0.0.1".into()];
            let normal = Limits::default();
            c.limits.requests = normal.requests;
            c.limits.sign_ins = normal.sign_ins;
        },
        // Dear enough that the guesses fill the line of the hashes.
        |h| h.hash_cost.memory_kib = 1024,
    )
    .await;
    s.owner().await;
    let body = json!({ "username": OWNER, "password": PASSWORD });
    let path = "/api/v1/auth/local";
    let from = |ip: &str| s.client().with("x-forwarded-for", ip);

    let (stop, count) = (Arc::new(AtomicBool::new(false)), Count::default());
    let mut flood = JoinSet::new();
    for _ in 0..64 {
        let c = s.client();
        flood.spawn(guess_from_many_addresses(c, stop.clone(), count.clone()));
    }
    let refused = || {
        let c = count.lock().unwrap();
        c.get("503").copied().unwrap_or(0)
    };
    eventually(|| refused() > 0).await;
    for _ in 0..5 {
        s.client().post(path, &body).await.is(200);
    }
    // More addresses than the tables have places. An hour ahead, so that none of them is forgotten during the test.
    let limiter = &s.app().limiter;
    let ahead = Instant::now() + Duration::from_secs(3600);
    for table in [&limiter.requests, &limiter.sign_ins] {
        for n in 0..110_000 {
            let _ = limiter.take(table, Ipv4Addr::from(0x6440_0000 + n).into(), ahead);
        }
    }
    from("198.51.100.8")
        .post(path, &body)
        .await
        .fails(429, "rate_limited");
    for _ in 0..5 {
        s.client().post(path, &body).await.is(200);
    }
    stop.store(true, Relaxed);
    flood.shutdown().await;
}

#[tokio::test]
async fn stop_lets_a_running_request_end() {
    let s = Server::start().await;
    let c = s.client();
    let mut idle = c.tls(false).await.unwrap();
    lives(&c).await;
    let start = Instant::now();
    s.running.stop().await;
    // Long before the idle limit of 75 s.
    assert!(start.elapsed() < LONG);
    closed(&mut idle).await;
    assert!(c.tls(false).await.is_err());
}

#[tokio::test]
async fn the_listener_for_applications_serves_nothing_else() {
    let s = Server::start().await;
    let ca = s.app().tls.ca_pem().unwrap();
    let c = Client::new(s.running.address_client_cert.unwrap(), &ca, None);
    lives(&c).await;
    for path in ["/", "/api/v1/status"] {
        c.get(path).await.fails(404, "not_found");
    }
    c.post("/api/v1/unseal", &json!({ "share": "x" }))
        .await
        .fails(404, "not_found");
}
