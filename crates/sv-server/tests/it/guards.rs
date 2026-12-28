//! Guards that could be taken away without a red test before (docs/tests/sv-server.md, G1 to G4 and R7).
use crate::people::Person;
use crate::samples::{World, input};
use crate::support::{Client, OWNER, PASSWORD, Server};
use hyper::Method;
use serde_json::json;
use sv_core::{Context, KvOp, SecretBytes};
use sv_types::Outcome;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const ALL: &str = "/api/v1/secrets";
/// Longer than a second factor counts as fresh.
const LATER: i64 = 6 * 60_000;

async fn deleted(p: &Person, name: &str, sensitivity: &str) -> String {
    let mut new = input(name);
    new["sensitivity"] = json!(sensitivity);
    let made = p.post(ALL, &new).await.is(200).json();
    let path = format!("{ALL}/{}", made["id"].as_str().unwrap());
    p.delete(&path).await.is(204);
    path
}

/// G1. A restored secret opens again, so it asks for what a change of it asks for.
#[tokio::test(flavor = "multi_thread")]
async fn a_critical_secret_comes_back_only_with_a_fresh_second_factor() {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let critical = deleted(&w.owner, "erp/critical", "critical").await;
    let normal = deleted(&w.owner, "erp/normal", "normal").await;
    w.s.clock.advance(LATER);
    let restore = async |path: &str| w.owner.post(&format!("{path}/restore"), &json!({})).await;
    restore(&critical).await.fails(403, "step_up_required");
    let records = w.s.audit("secret.restore");
    assert!(records.iter().any(|r| r.outcome == Outcome::Denied
        && r.details.get("why").is_some_and(|why| why == "step_up")));
    assert!(records.iter().all(|r| r.outcome != Outcome::Success));
    let still = w.owner.get(&critical).await.is(200).json();
    assert!(!still["deleted_at"].is_null());
    restore(&normal).await.is(200);
    w.owner.step_up(&w.s).await;
    restore(&critical).await.is(200);
}

/// G2. Sealing protects: in an emergency it must not wait for a second factor (SPEC, section 5).
#[tokio::test(flavor = "multi_thread")]
async fn sealing_does_not_wait_for_a_second_factor() {
    let w = World::new().await;
    w.s.clock.advance(LATER);
    let me = w.owner.get("/api/v1/auth/me").await.is(200).json();
    assert!(me["step_up_until"].as_i64().is_none_or(|t| t <= w.s.now()));
    w.owner.post("/api/v1/seal", &json!({})).await.is(200);
}

/// Sends a body in pieces, without saying how long it is, until the server answers. The answer and what was sent.
async fn in_pieces(
    c: &Client,
    method: &str,
    path: &str,
    kind: &str,
    most: usize,
) -> (String, usize) {
    let (mut from, mut to) = tokio::io::split(c.tls(false).await.unwrap());
    let head = format!(
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\ncontent-type: {kind}\r\ncookie: {}\r\n\
         x-csrf-token: {}\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n",
        c.header("cookie"),
        c.header("x-csrf-token"),
    );
    to.write_all(head.as_bytes()).await.unwrap();
    let answer = tokio::spawn(async move {
        let mut out = Vec::new();
        let mut buffer = [0; 4096];
        // The server may close the connection hard, because the body goes on.
        while let Ok(n @ 1..) = from.read(&mut buffer).await {
            out.extend_from_slice(&buffer[..n]);
        }
        String::from_utf8_lossy(&out).into_owned()
    });
    let piece = format!("1000\r\n{}\r\n", " ".repeat(4096));
    let mut sent = 0;
    while sent < most && !answer.is_finished() {
        if to.write_all(piece.as_bytes()).await.is_err() || to.flush().await.is_err() {
            break;
        }
        sent += 4096;
        tokio::task::yield_now().await;
    }
    let _ = to.write_all(b"0\r\n\r\n").await;
    let _ = to.flush().await;
    (answer.await.unwrap(), sent)
}

/// G3. Without a length nothing is known before, so the limit holds for what has arrived.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_without_a_length_ends_at_the_limit() {
    let w = World::new().await;
    let c = &w.owner.client;
    let json = "application/json";
    // Small enough: the body is read to its end and then refused, because it holds nothing.
    let (r, _) = in_pieces(c, "POST", ALL, json, 8192).await;
    assert!(r.starts_with("HTTP/1.1 400"), "{r}");
    let (r, sent) = in_pieces(c, "POST", ALL, json, 3 << 20).await;
    assert!(r.starts_with("HTTP/1.1 413"), "{sent} {r}");
    let logo = "/api/v1/settings/brand/assets/logo-light";
    let most = 64 << 20;
    let (r, sent) = in_pieces(c, "PUT", logo, "image/svg+xml", most).await;
    assert!(r.starts_with("HTTP/1.1 413"), "{sent} {r}");
    // The look at the finished file comes too late: the disk would be full by then.
    assert!(sent < most, "all of it was taken");
}

/// G4. A step after the opening of the session fails: the person gets no session, and none stays behind.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_that_fails_at_its_end_leaves_no_session() {
    let s = Server::start().await;
    let code = s.setup_code();
    s.set_up().await;
    let sessions = || {
        s.app()
            .vault
            .kv_list("auth/Session", None, 10)
            .unwrap()
            .len()
    };
    // What the server knows of the owner as a person. The sign-in writes it with its own time in it, after it has opened
    // the session. Here the row is as long as a row can be, so that nothing more has room.
    let owner = s.app().auth().unwrap().local.list().unwrap()[0].id.clone();
    let owner = sv_server::identity::local_id(&owner);
    let row = |value: &[u8]| {
        let op = KvOp::Put {
            collection: "people".into(),
            key: sv_auth::crypto::sha256_hex(owner.as_bytes()),
            value: SecretBytes::new(value.to_vec()),
            expires_at: None,
            expected: None,
        };
        let vault = &s.app().vault;
        vault
            .kv_write(&Context::system("test"), vec![op], vec![])
            .unwrap();
    };
    let c = s.client();
    let first = s.password("local", OWNER, PASSWORD).await.is(200).json();
    let code = s.code_for(OWNER, &code);
    let body = json!({ "ticket": first["ticket"], "enrol_code": code });
    let r = c.post("/api/v1/auth/totp/enrol", &body).await;
    let begun = r.is(200).json();
    let secret = begun["secret_base32"].as_str().unwrap();
    let known = |display: &str| {
        let known = json!({ "id": owner, "login": OWNER, "display": display, "method": "break_glass",
            "last_seen": null, "groups": [] });
        serde_json::to_vec(&known).unwrap()
    };
    let room = (1 << 20) - known("").len();
    row(&known(&"x".repeat(room)));
    let typed = sv_auth::totp::code_for_tests(secret, s.now()).unwrap();
    let body = json!({ "ticket": begun["ticket"], "code": typed });
    let r = c.post("/api/v1/auth/totp", &body).await;
    assert_ne!(r.status, 200);
    assert_eq!(r.header("set-cookie"), "");
    assert_eq!(sessions(), 0);
    // It was this step and nothing before it.
    row(&known("Made Up"));
    s.clock.advance(60_000);
    let first = s.password("local", OWNER, PASSWORD).await.is(200).json();
    let typed = sv_auth::totp::code_for_tests(secret, s.now()).unwrap();
    let body = json!({ "ticket": first["ticket"], "code": typed });
    c.post("/api/v1/auth/totp", &body).await.is(200);
    assert_eq!(sessions(), 1);
}

/// R7. The enrolment from a session is on an open route, so it has to look for the token of the page itself.
#[tokio::test(flavor = "multi_thread")]
async fn an_enrolment_from_a_session_needs_the_token_of_the_page() {
    let w = World::new().await;
    let saml = w.saml_session().await;
    let body = json!({ "ticket": "", "enrol_code": null });
    let foreign = [
        saml.client.without("x-csrf-token"),
        saml.client.with("x-csrf-token", "made-up"),
    ];
    for c in foreign {
        let r = c.send(Method::POST, "/api/v1/auth/totp/enrol", "").await;
        assert_ne!(r.status, 200);
        let r = c.post("/api/v1/auth/totp/enrol", &body).await;
        r.fails(403, "csrf");
    }
    let records = w.s.audit("auth.enrol");
    let csrf = |r: &&sv_types::AuditRecord| {
        r.outcome == Outcome::Denied && r.details.get("why").is_some_and(|why| why == "csrf")
    };
    assert_eq!(records.iter().filter(csrf).count(), 2);
}

/// G4. A failing audit alone cannot be brought about for a machine from outside: a disk that fails stops the whole
/// vault. So this looks at the code: whatever opens or raises a session closes it when its record is missing. How the
/// closing works is tested in `opened.rs`.
#[test]
fn every_new_or_raised_session_ends_without_its_record() {
    let routes = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/routes");
    let read = |file: &str| std::fs::read_to_string(routes.join(file)).unwrap();
    let (code, microsoft) = (read("auth.rs"), read("microsoft.rs"));
    let function = |code: &str, name: &str| {
        let head = format!("fn {name}(");
        let start = |line: &str| {
            line.strip_prefix("pub(super) ")
                .unwrap_or(line)
                .starts_with(&head)
        };
        let lines: Vec<&str> = code.lines().skip_while(|line| !start(line)).collect();
        let end = lines.iter().position(|line| *line == "}").expect(name);
        lines[..end].join("\n")
    };
    let body = |name: &str| function(&code, name);
    assert!(body("opened").contains("or_closed(sessions, new.token.expose(), finish)"));
    for name in ["step_up", "machine"] {
        let of = body(name);
        let (before, after) = of.split_once("or_closed(").expect(name);
        assert!(!before.contains("vault.record("), "{name}");
        assert!(after.contains("vault.record("), "{name}");
    }
    assert!(body("saml_finish").contains(".close_all(&session.principal.id)"));
    // Microsoft opens a session at one place, and that place leaves the record and the closing to `opened`.
    let finish = function(&microsoft, "finish");
    let (_, arm) = finish.split_once("OidcOutcome::SignedIn {").unwrap();
    let (arm, _) = arm.split_once("OidcOutcome::LinkNeeded {").unwrap();
    assert!(arm.contains("opened(app, &auth, req, &session, event,"));
    assert!(!microsoft.contains("session_cookie("));
    assert_eq!(microsoft.matches("OidcOutcome::SignedIn").count(), 1);
}
