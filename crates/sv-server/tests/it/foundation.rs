//! Life cycle, headers, files, certificate.
use crate::support::{Client, OWNER, PASSWORD, Server};
use hyper::Method;
use serde_json::json;
use std::fs;
use sv_types::{Capability, Outcome};

#[tokio::test]
async fn a_new_server_is_healthy_not_set_up_and_serves_the_page() {
    let s = Server::start().await;
    let c = s.client();
    c.get("/api/v1/health").await.is(200);
    let st = c.get("/api/v1/status").await.is(200).json();
    assert_eq!(
        (&st["initialised"], &st["sealed"]),
        (&json!(false), &json!(true))
    );
    let page = c.get("/").await.is(200);
    assert_eq!(page.header("content-type"), "text/html; charset=utf-8");
    c.get("/index.htm").await.fails(404, "not_found");
    c.get("/../data/setup-code").await.fails(404, "not_found");
    c.get("/%2e%2e/data/setup-code")
        .await
        .fails(404, "not_found");
    c.get("/api/v1/nothing").await.fails(404, "not_found");
    c.json(Method::PUT, "/api/v1/status", &json!({}))
        .await
        .fails(405, "wrong_method");
}

#[tokio::test]
async fn every_answer_has_the_safety_headers_and_its_own_id() {
    let s = Server::start().await;
    let c = s.client().with("x-request-id", "mine");
    let mut ids = Vec::new();
    for path in ["/", "/api/v1/status", "/nothing", "/api/v1/seal"] {
        let r = c.get(path).await;
        let csp = r.header("content-security-policy");
        assert!(csp.starts_with("default-src 'none'; script-src 'self' 'wasm-unsafe-eval';"));
        assert!(csp.contains("frame-ancestors 'none'") && !csp.contains("unsafe-inline"));
        assert!(
            r.header("strict-transport-security")
                .contains("max-age=31536000")
        );
        assert_eq!(r.header("x-content-type-options"), "nosniff");
        assert_eq!(r.header("cross-origin-opener-policy"), "same-origin");
        assert_eq!(r.header("cross-origin-resource-policy"), "same-origin");
        assert_eq!(r.header("x-frame-options"), "DENY");
        let caches = if path == "/" { "no-cache" } else { "no-store" };
        assert_eq!(r.header("cache-control"), caches, "{path}");
        assert!(r.headers.get("server").is_none());
        ids.push(r.header("x-request-id").to_owned());
        if path != "/" && !path.ends_with("status") {
            assert_eq!(r.json()["request_id"], ids.last().unwrap().as_str());
        }
    }
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 4);
    assert!(!ids.contains(&"mine".to_owned()));
}

#[tokio::test]
async fn setup_needs_the_code_and_ends_with_the_confirmed_shares() {
    let s = Server::start().await;
    let c = s.client();
    let code = s.setup_code();
    let ask = |code: &str, shares: u8, threshold: u8, password: &str, auto: bool| {
        json!({ "setup_code": code, "shares": shares, "threshold": threshold, "auto_unseal": auto,
            "owner_username": OWNER, "owner_password": password })
    };
    for (body, status, error) in [
        (
            ask("AAAAA-AAAAA-AAAAA-AAAAA", 5, 3, PASSWORD, false),
            403,
            "bad_setup_code",
        ),
        (ask("", 5, 3, PASSWORD, false), 403, "bad_setup_code"),
        (ask(&code, 5, 1, PASSWORD, false), 400, "invalid"),
        (ask(&code, 2, 3, PASSWORD, false), 400, "invalid"),
        (ask(&code, 200, 3, PASSWORD, false), 400, "invalid"),
        (ask(&code, 5, 3, "short", false), 400, "invalid"),
        (
            ask(&code, 5, 3, &format!("xx{OWNER}xx"), false),
            400,
            "invalid",
        ),
        (ask(&code, 5, 3, PASSWORD, true), 400, "invalid"),
        (json!({ "setup_code": code }), 400, "invalid"),
    ] {
        c.post("/api/v1/init", &body).await.fails(status, error);
        assert_eq!(c.get("/api/v1/status").await.json()["initialised"], false);
    }
    // Nothing of these tries is left over that would stop the real one.
    let lost = s.init().await;
    // The answer got lost: the same code starts the setup again, and the first shares are worth nothing.
    let shares = s.init().await;
    assert_eq!(shares.len(), 5);
    let old = json!({ "share": lost[0] });
    c.post("/api/v1/init/confirm", &old)
        .await
        .fails(400, "bad_share");
    let share = json!({ "share": shares[0] });
    let r = c.post("/api/v1/init/confirm", &share).await.is(200);
    assert_eq!(r.json(), json!({ "needed": 3, "given": 1, "done": false }));
    // One share is one share, however often it comes.
    let browser = s.client().with("cookie", &crate::people::cookie(&r));
    browser
        .post("/api/v1/init/confirm", &share)
        .await
        .fails(400, "bad_share");
    assert!(s.dir.path().join("data/setup-code").exists());
    let r = s.shares("/api/v1/init/confirm", &shares[1..4]).await;
    assert_eq!(r.json()["done"], true);
    // The setup goes on until the owner has shown that signing in works, and the code stays its guard.
    assert!(s.dir.path().join("data/setup-code").exists());
    c.post("/api/v1/init/confirm", &share)
        .await
        .fails(409, "conflict");
    let steps = s.audit("vault.confirm_share");
    assert!(steps.iter().any(|a| a.outcome == Outcome::Denied));
    assert!(steps.iter().any(|a| a.outcome == Outcome::Success));
    let st = c.get("/api/v1/status").await.json();
    assert_eq!(
        (&st["initialised"], &st["sealed"]),
        (&json!(true), &json!(false))
    );
    c.post("/api/v1/init", &ask(&code, 5, 3, PASSWORD, false))
        .await
        .fails(409, "conflict");
}

#[tokio::test]
async fn two_setups_at_once_give_one_vault() {
    let s = Server::start().await;
    let code = s.setup_code();
    let body = json!({ "setup_code": code, "shares": 3, "threshold": 2, "auto_unseal": false,
        "owner_username": OWNER, "owner_password": PASSWORD });
    let c = s.client();
    let (a, b) = tokio::join!(c.post("/api/v1/init", &body), c.post("/api/v1/init", &body));
    // The later one began from nothing: only its shares count.
    let mut good = 0;
    for r in [a, b] {
        let shares: Vec<String> =
            serde_json::from_value(r.is(200).json()["shares"].clone()).unwrap();
        let share = json!({ "share": shares[0] });
        good += usize::from(c.post("/api/v1/init/confirm", &share).await.status == 200);
    }
    assert_eq!(good, 1);
}

/// Between the setup and the confirmed shares: no secret can be stored, and after a restart the shares still do it.
#[tokio::test]
async fn no_secret_before_the_shares_are_confirmed() {
    let s = Server::start().await;
    let code = s.setup_code();
    let shares = s.init().await;
    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    s.give(&owner, "/", &[Capability::Write, Capability::Manage]);
    let new = crate::samples::input("erp/db");
    owner
        .post("/api/v1/secrets", &new)
        .await
        .fails(409, "setup_not_finished");
    drop(owner);
    let s = s.again().await;
    let r = s.shares("/api/v1/unseal", &shares[..3]).await;
    assert_eq!(r.json()["sealed"], false);
    assert!(s.app().vault.status().shares_confirmed);
    // The further right that was given above ends the setup, and the code with it.
    assert!(!s.dir.path().join("data/setup-code").exists());
}

#[tokio::test]
async fn after_a_restart_the_shares_open_the_vault() {
    let s = Server::start().await;
    let c = s.client();
    c.post("/api/v1/unseal", &json!({ "share": "x" }))
        .await
        .fails(503, "not_initialised");
    let shares = s.set_up().await;
    let ca = s.app().tls.ca_pem().unwrap();
    let s = s.again().await;
    assert_eq!(s.app().tls.ca_pem().unwrap(), ca);
    let mut c = s.client();
    let st = c.get("/api/v1/status").await.json();
    assert_eq!(
        (&st["sealed"], &st["shares_needed"]),
        (&json!(true), &json!(3))
    );
    c.post("/api/v1/seal", &json!({}))
        .await
        .fails(503, "sealed");
    for bad in ["", "rubbish", &shares[0][..shares[0].len() - 2]] {
        c.post("/api/v1/unseal", &json!({ "share": bad }))
            .await
            .fails(400, "bad_share");
    }
    for (n, share) in shares.iter().take(3).enumerate() {
        let r = c
            .post("/api/v1/unseal", &json!({ "share": share }))
            .await
            .is(200);
        let st = r.json();
        c = s.client().with("cookie", &crate::people::cookie(&r));
        assert_eq!(st["sealed"], n < 2);
        if n == 0 {
            assert_eq!(st["shares_given"], 1);
            c.post("/api/v1/unseal", &json!({ "share": share }))
                .await
                .fails(400, "bad_share");
        }
    }
    // Once more is no fault, and the caller learns nothing about the share.
    let st = c
        .post("/api/v1/unseal", &json!({ "share": "x" }))
        .await
        .is(200);
    assert_eq!(st.json()["sealed"], false);
    // To seal is for signed-in people.
    c.post("/api/v1/seal", &json!({}))
        .await
        .fails(401, "unauthenticated");
}

#[tokio::test]
async fn body_rules() {
    let s = Server::start().await;
    let c = s.client();
    let path = "/api/v1/unseal";
    c.send(Method::POST, path, "{}")
        .await
        .fails(415, "wrong_type");
    c.with("content-type", "text/plain")
        .send(Method::POST, path, "{}")
        .await
        .fails(415, "wrong_type");
    let json = c.with("content-type", "application/json; charset=utf-8");
    json.send(Method::POST, path, "")
        .await
        .fails(400, "invalid");
    json.send(Method::POST, path, "{")
        .await
        .fails(400, "invalid");
    json.send(Method::POST, path, vec![b' '; 17 * 1024])
        .await
        .fails(413, "too_large");
}

#[tokio::test]
async fn a_new_certificate_is_used_without_a_restart() {
    let s = Server::start().await;
    let old = s.client();
    old.get("/api/v1/health").await.is(200);
    // A certificate of another CA, made by another installation.
    let other = Server::start().await;
    let pem = fs::read_to_string(other.dir.path().join("data/tls/server.pem")).unwrap();
    s.app().tls.install(&pem).unwrap();
    // A client that starts afresh; an old one may go on with its session ticket.
    assert!(s.client().tls(false).await.is_err());
    let new = Client::new(s.running.address, &other.app().tls.ca_pem().unwrap(), None);
    new.get("/api/v1/health").await.is(200);
}

#[tokio::test]
async fn forwarded_addresses_count_only_from_a_known_proxy() {
    let sent = |s: &Server| {
        s.client()
            .with("x-forwarded-for", "192.0.2.9, 198.51.100.7")
    };
    let bad = json!({ "setup_code": "wrong", "shares": 5, "threshold": 3, "auto_unseal": false,
        "owner_username": OWNER, "owner_password": PASSWORD });
    for (proxy, seen) in [(None, "127.0.0.1"), (Some("127.0.0.0/8"), "198.51.100.7")] {
        let s =
            Server::with(|c| c.trusted_proxies = proxy.map(str::to_owned).into_iter().collect())
                .await;
        sent(&s)
            .post("/api/v1/init", &bad)
            .await
            .fails(403, "bad_setup_code");
        s.set_up().await;
        sv_server::background::minute(s.app());
        let found = s
            .app()
            .vault
            .audit_query(
                &sv_core::Context::system("test"),
                &sv_core::AuditFilter {
                    action: Some("vault.init".into()),
                    outcome: Some(sv_types::Outcome::Denied),
                    ..Default::default()
                },
                None,
                10,
            )
            .unwrap();
        assert_eq!(found.items.len(), 1);
        assert_eq!(found.items[0].source_ip.as_deref(), Some(seen));
    }
}
