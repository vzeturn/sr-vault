//! A person ends a rotation that stands still. Cases: twice, two at once, an unknown body, no right, not an
//! administrator, tries used up, a server that still refuses, a server that is good again, a new password by force.
//! The cases with `RESULT` need the containers of `docs/rotation.md`.
use crate::rotation_open;
use crate::signer::{Key, sign};
use crate::sql_bench::*;
use serde_json::{Value, json};
use sv_rotate::signin::{Limit, Outcome, SignInStep};
use sv_rotate::store::{RotationStore, StageChange};
use sv_server::services::{COUNT, put, work};
use sv_types::{Capability, SubjectKind, SystemRole};

const HOUR: i64 = 3_600_000;
const MINUTE: i64 = 60_000;
/// How the store names the account at the made-up server.
const HERE: &str = "db.example.test:1433/app_one";

/// One refused sign-in, as the engine records it.
async fn refused(b: &rotation_open::Bench, account: &str, id: &str) {
    let store = &b.s.app().services.store;
    let steps = [
        SignInStep::Reserve {
            id: id.into(),
            hold: false,
            limit: Limit::ACCOUNT,
            value: Some("old".into()),
            remembers_ms: HOUR,
            in_flight_ms: MINUTE,
        },
        SignInStep::Settle {
            id: id.into(),
            outcome: Outcome::Refused,
            in_flight_ms: MINUTE,
        },
    ];
    for step in &steps {
        store.sign_in(account, step, b.s.now()).await.unwrap();
    }
}
async fn count(b: &rotation_open::Bench) -> u32 {
    let store = &b.s.app().services.store;
    store.sign_ins(HERE).await.unwrap().unaccepted()
}
async fn stopped(b: &rotation_open::Bench, id: &str, code: &str) {
    let mut run = b.unanswered(id).await;
    run.run.last_error = Some(code.into());
    b.commit(id, &mut run, StageChange::Keep).await;
}

/// The page is told that the run waits for a person, and why. A server that is only away needs nobody.
#[tokio::test]
async fn the_page_is_told_why_it_waits() {
    let b = rotation_open::Bench::new().await;
    b.ready();
    let id = b.bound("app_one", 30);
    let path = format!("/api/v1/secrets/{id}/rotation");
    for code in ["sign_in_limit", "rotation_account_stopped", "unreachable"] {
        stopped(&b, &id, code).await;
        let view = b.owner.get(&path).await.is(200).json();
        let want = if code == "unreachable" {
            Value::Null
        } else {
            json!(code)
        };
        assert_eq!(view["waiting"], want, "{view}");
        let _work = b.s.app().services.alone(&format!("secret:{id}")).unwrap();
        let view = b.owner.get(&path).await.is(200).json();
        assert_eq!(view["waiting"], Value::Null, "somebody has begun: {view}");
    }
}

/// No right to rotate: nothing starts and no count is touched. A new password by force is for administrators.
#[tokio::test]
async fn who_may_start_it_again() {
    let b = rotation_open::Bench::new().await;
    b.ready();
    let id = b.bound("app_one", 30);
    stopped(&b, &id, "sign_in_limit").await;
    refused(&b, HERE, "a").await;
    refused(&b, HERE, "b").await;
    let path = format!("/api/v1/secrets/{id}/rotate");

    let bob = b.s.person("bob").await;
    bob.post(&path, &json!({})).await.is(404);
    b.s.give(&bob, "sql", &[Capability::List, Capability::Reveal]);
    for body in [json!({}), json!({"repair": true})] {
        bob.post(&path, &body).await.is(403);
    }
    b.s.give(&bob, "sql", &[Capability::List, Capability::Rotate]);
    bob.post(&path, &json!({"repair": true})).await.is(403);
    for body in [json!({"repair": "yes"}), json!([1]), json!("now")] {
        b.owner.post(&path, &body).await.is(400);
    }
    assert_eq!(count(&b).await, 2, "nothing is cleared");
    assert_eq!(b.s.audit("rotation.run").len(), 0, "nothing has run");

    // With the right, and with the role.
    bob.post(&path, &json!({})).await.is(204);
    ran(&b.s, 0).await;
    assert_eq!(count(&b).await, 0, "the server was not reached");
    b.s.give_role(&bob, SystemRole::Admin);
    // It cuts off whoever signs in with another password: only with a fresh second factor.
    b.s.clock.advance(10 * MINUTE);
    let asked = bob.post(&path, &json!({"repair": true})).await;
    asked.fails(403, "step_up_required");
    assert_eq!(b.s.audit("rotation.run").len(), 1, "nothing has run");
    bob.step_up(&b.s).await;
    bob.post(&path, &json!({"repair": true})).await.is(204);
    let run = ran(&b.s, 1).await;
    assert!(!run.success, "{}", run.line);
    let kept = b.load(&id).await;
    assert!(kept.pending.is_some() || !kept.retained.is_empty());
}

/// The last run was good, or there was none: nothing is there to repair.
#[tokio::test]
async fn nothing_to_repair() {
    let b = rotation_open::Bench::new().await;
    b.ready();
    let id = b.bound("app_one", 30);
    let path = format!("/api/v1/secrets/{id}/rotate");
    let asked = b.owner.post(&path, &json!({"repair": true})).await;
    asked.fails(409, "nothing_to_repair");
    assert_eq!(b.s.audit("rotation.run").len(), 0, "nothing has run");
    assert_eq!(b.s.audit("rotation.request").len(), 0);
}

/// An application asks with its AWS key: that is in the audit once, with the name of the secret.
#[tokio::test]
async fn a_request_by_an_aws_key_is_recorded_once() {
    let b = rotation_open::Bench::new().await;
    b.ready();
    let id = b.bound("app_one", 30);
    stopped(&b, &id, "sign_in_limit").await;
    let machine = json!({ "name": "ops", "allowed_cidrs": ["127.0.0.0/8"], "cert_fingerprints": [],
        "token_ttl_secs": 3600, "enabled": true });
    let made = b.owner.post("/api/v1/machines", &machine).await;
    let made = made.is(200).json();
    let who = made["machine"]["id"].as_str().unwrap();
    let may = [Capability::List, Capability::Rotate];
    b.s.put_grant((SubjectKind::Machine, who), "sql", &may, None);
    b.s.clock.advance(MINUTE);
    let body = json!({ "SecretId": "sql/app_one" }).to_string();
    let key = Key::of(&made["credentials"]);
    let target = "secretsmanager.RotateSecret";
    let c = sign(&b.s.client(), &key, b.s.now(), target, &body);
    let r = c.send(hyper::Method::POST, "/", body).await;
    assert_eq!(r.status, 200, "{}", r.text());
    ran(&b.s, 0).await;
    let asked = b.s.audit("rotation.request");
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].target_name.as_deref(), Some("sql/app_one"));
}

/// Two at once: the second is refused. Tries that this person has used up: nothing starts, nothing is cleared.
#[tokio::test]
async fn it_keeps_to_the_limits() {
    let b = rotation_open::Bench::new().await;
    b.ready();
    let id = b.bound("app_one", 30);
    stopped(&b, &id, "sign_in_limit").await;
    refused(&b, HERE, "a").await;
    let path = format!("/api/v1/secrets/{id}/rotate");
    let work = b.s.app().services.alone(&format!("secret:{id}"));
    let second = b.owner.post(&path, &json!({})).await;
    second.fails(409, "rotation_running");
    drop(work);

    let parts = [b.service.as_bytes(), b"app_one"];
    let key = format!("tried:{}", sv_server::services::hash(&parts));
    let now = b.s.now();
    let used = |at: i64| vec![(at, b.owner.id.clone()), (at, b.owner.id.clone())];
    let write = |at: i64| {
        let vault = &b.s.app().vault;
        let op = put(COUNT, &key, &used(at), None).unwrap();
        let ctx = sv_core::Context::system("test");
        vault.kv_write(&ctx, vec![op], Vec::new()).unwrap();
    };
    write(now);
    let limited = b.owner.post(&path, &json!({})).await;
    limited.fails(429, "check_limited");
    assert_eq!((count(&b).await, b.s.audit("rotation.run").len()), (1, 0));
    assert!(b.load(&id).await.pending.is_some(), "the value is kept");

    write(now - 16 * MINUTE);
    b.owner.post(&path, &json!({})).await.is(204);
    ran(&b.s, 0).await;
    // No sign-in was sent, so none is counted.
    b.owner.post(&path, &json!({})).await.is(204);
    ran(&b.s, 1).await;
}

async fn waits(b: &Bench, id: &str) -> Value {
    let path = format!("/api/v1/secrets/{id}/rotation");
    b.owner.get(&path).await.is(200).json()["waiting"].clone()
}
/// The timer, after every back-off, until it stands still with this reason.
async fn until(b: &mut Bench, id: &str, reason: &str) {
    for _ in 0..6 {
        b.s.clock.advance(25 * HOUR);
        b.sign_in_again().await;
        let app = std::sync::Arc::clone(b.s.app());
        let looked = tokio::task::spawn_blocking(move || work::look(&app).is_ok());
        assert!(looked.await.unwrap());
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        if waits(b, id).await == reason {
            return;
        }
    }
    panic!("it waits for {}, not {reason}", waits(b, id).await);
}
fn set(login: &str, password: &str) {
    sql(&format!(
        "ALTER LOGIN [{login}] WITH PASSWORD = '{password}'"
    ));
}

/// The answer to a change is lost and somebody else changes the login: the vault stops at its limit. While the
/// server refuses, a person gets nowhere and loses nothing; when it is good again, one press ends the run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the SQL Server container, see docs/rotation.md"]
async fn again_after_the_limit() {
    let mut b = Bench::new().await;
    let id = b.rotating("app_one", None, Value::Null).await;
    slow_changes(8);
    let before = runs(&b.s);
    b.ask(&id).await;
    change_is_under_way().await;
    b.proxy.cut();
    assert!(!ran(&b.s, before).await.success);
    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    b.proxy.restore();
    clear_triggers();
    let (_, new) = held(&b.s, &id).pending.expect("the new value is kept");
    set("app_one", &password());
    until(&mut b, &id, "sign_in_limit").await;

    let run = b.rotate(&id).await;
    assert!(!run.success, "{}", run.line);
    let now = held(&b.s, &id);
    assert_eq!(now.pending.map(|p| p.1).as_ref(), Some(&new), "kept");
    assert_ne!(waits(&b, &id).await, Value::Null, "still open");
    let path = format!("/api/v1/secrets/{id}/rotate");
    let before = runs(&b.s);
    let limited = b.owner.post(&path, &json!({})).await;
    limited.fails(429, "check_limited");
    assert_eq!(runs(&b.s), before);

    set("app_one", &new);
    b.s.clock.advance(16 * MINUTE);
    b.sign_in_again().await;
    let run = b.rotate(&id).await;
    assert!(run.success, "{}", run.line);
    let now = held(&b.s, &id);
    assert!(now.pending.is_none() && accepts("app_one", &now.password));
    assert_eq!(waits(&b, &id).await, Value::Null);
    println!("RESULT h.limit refused=kept limited=429 repaired=done");
}

/// The rotation account was refused at one secret: every other one stands still too, until the account is
/// right again and a person says so. Two presses at once make one run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the SQL Server container, see docs/rotation.md"]
async fn again_after_the_rotation_account() {
    let b = Bench::new().await;
    let first = b.rotating("app_one", None, Value::Null).await;
    let id = b.rotating("app_two_a", None, Value::Null).await;
    let ctx = sv_core::Context::system("test");
    let filter = sv_core::SecretFilter::default();
    let all = b.s.app().vault.list_secrets(&ctx, &filter, None, 100);
    let mut all = all.unwrap().items.into_iter();
    let admin = held(&b.s, &all.find(|x| x.name == "sql/admin").unwrap().id);
    set(ADMIN, &password());
    for (id, why) in [
        (&first, "rotation_account_refused"),
        (&id, "rotation_account_stopped"),
    ] {
        let run = b.rotate(id).await;
        assert!(!run.success, "{}", run.line);
        assert_eq!(waits(&b, id).await, why);
    }

    set(ADMIN, &admin.password);
    slow_changes(3);
    let path = format!("/api/v1/secrets/{id}/rotate");
    let before = runs(&b.s);
    let body = json!({});
    let (one, two) = tokio::join!(b.owner.post(&path, &body), b.owner.post(&path, &body));
    let mut both = [one.status.as_u16(), two.status.as_u16()];
    both.sort_unstable();
    assert_eq!(both, [204, 409]);
    let run = ran(&b.s, before).await;
    clear_triggers();
    assert!(run.success, "{}", run.line);
    assert!(accepts("app_two_a", &held(&b.s, &id).password));
    let run = b.rotate(&first).await;
    assert!(run.success, "{}", run.line);
    assert!(accepts("app_one", &held(&b.s, &first).password));
    println!("RESULT i.rotation_account again=done two_at_once=1");
}

/// Somebody changed the login and nobody knows the password: an administrator has the vault set a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the SQL Server container, see docs/rotation.md"]
async fn an_administrator_sets_a_new_password() {
    let b = Bench::new().await;
    let id = b.rotating("app_one", None, Value::Null).await;
    set("app_one", &password());
    let run = b.rotate(&id).await;
    assert!(!run.success, "{}", run.line);
    assert_eq!(waits(&b, &id).await, "password_rejected");
    let before = runs(&b.s);
    let path = format!("/api/v1/secrets/{id}/rotate");
    let asked = b.owner.post(&path, &json!({"repair": true})).await;
    asked.is(204);
    let run = ran(&b.s, before).await;
    assert!(run.success, "{}", run.line);
    let now = held(&b.s, &id);
    assert!(now.pending.is_none() && accepts("app_one", &now.password));
    println!("RESULT j.repair done");
}
