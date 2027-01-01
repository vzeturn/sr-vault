//! The watch over secrets (docs/tests/watch.md): not rotated (NR), deleted secrets (DR) and unusual reading
//! (UR). No server is reached.
use crate::aws::{call, done, world};
use crate::people::Person;
use crate::rotation::login;
use crate::rotation_open::Bench;
use crate::support::{OWNER, PASSWORD, Reply};
use serde_json::{Value, json};
use sv_core::Context;
use sv_types::{AuditRecord, Capability, Outcome, SystemRole};

const DAY: i64 = 86_400_000;

fn names(page: &Value) -> Vec<&str> {
    let items = page["items"].as_array().unwrap();
    items.iter().map(|s| s["name"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn not_rotated_is_filtered_and_counted_over_what_one_may_list() {
    let b = Bench::new().await;
    b.ready();
    b.bound("app_month", 30);
    b.bound("app_never", 0);
    login(&b.s, "erp/by_hand", "made_up");
    let list = |what: &str| format!("/api/v1/secrets?rotation={what}&folder=sql");

    let auto = b.owner.get(&list("auto")).await.is(200).json();
    assert_eq!(names(&auto), ["sql/app_month"]);
    let manual = b.owner.get(&list("manual")).await.is(200).json();
    assert!(names(&manual).contains(&"sql/app_never"), "{manual}");
    assert!(!names(&manual).contains(&"sql/app_month"), "{manual}");
    for none in ["overdue", "failed"] {
        let page = b.owner.get(&list(none)).await.is(200).json();
        assert!(names(&page).is_empty(), "{none}: {page}");
    }
    b.owner.get(&list("other")).await.is(400);

    // The person may list "erp" only: nothing of "sql" is counted or shown.
    let viewer = b.s.person("viewer").await;
    b.s.give(&viewer, "erp", &[Capability::List]);
    let seen = viewer.get("/api/v1/dashboard").await.is(200).json();
    let one = json!({"automatic": 0, "manual": 1, "overdue": 0, "failed": 0});
    assert_eq!(seen["rotation"], one);
    let all = viewer
        .get("/api/v1/secrets?rotation=auto")
        .await
        .is(200)
        .json();
    assert!(names(&all).is_empty(), "{all}");

    // A month and a day of grace later.
    b.s.clock.advance(32 * DAY);
    let again =
        b.s.sign_in("local", OWNER, PASSWORD, &b.owner)
            .await
            .is(200);
    let owner = Person::from(&b.s.client(), &again, b.owner.totp.clone());
    let late = owner.get(&list("overdue")).await.is(200).json();
    assert_eq!(names(&late), ["sql/app_month"]);
    let seen = owner.get("/api/v1/dashboard").await.is(200).json();
    assert_eq!(seen["rotation"]["overdue"], 1, "{seen}");
    assert_eq!(seen["rotation"]["automatic"], 1, "{seen}");
}

/// The answer without the id of the request.
fn answered(r: &Reply) -> (u16, Value) {
    let mut body = r.json();
    if let Some(error) = body.get_mut("error").and_then(Value::as_object_mut) {
        error.remove("request_id");
    }
    body.as_object_mut().map(|o| o.remove("request_id"));
    (r.status.as_u16(), body)
}

#[tokio::test]
async fn notices_are_for_those_who_may_see_them() {
    let (w, ops, app) = world().await;
    let all =
        w.s.app()
            .vault
            .list_secrets(&Context::system("test"), &Default::default(), None, 100);
    let secret = all.unwrap().items.into_iter().find(|s| s.name == "erp/db");
    let id = secret.unwrap().id;
    let by_name = |name: &str| format!("/api/v1/app/secrets/{name}");
    let aws_id = |name: &str| json!({ "SecretId": name });
    let never = answered(&app.token.get(&by_name("erp/never")).await);
    done(&w, &ops.key, "DeleteSecret", &aws_id("erp/db")).await;

    // An application, on both ways, and twice: refused the same way each time.
    let first = answered(&app.token.get(&by_name("erp/db")).await);
    let again = answered(&app.token.get(&by_name("erp/db")).await);
    assert!(first.0 >= 400, "{first:?}");
    assert_eq!(first, again);
    let refused = call(&w, &app.key, "GetSecretValue", &aws_id("erp/db")).await;
    assert!(refused.status.as_u16() >= 400, "{}", refused.text());
    // A name that never existed answers as before and leaves nothing of this kind.
    assert_eq!(never, answered(&app.token.get(&by_name("erp/never")).await));
    call(&w, &app.key, "GetSecretValue", &aws_id("erp/never")).await;
    assert_eq!(w.s.audit("secret.deleted_read").len(), 1);
    // A person.
    w.owner.step_up(&w.s).await;
    let reveal = format!("/api/v1/secrets/{id}/reveal");
    let ask = json!({"fields": ["value"], "reason": "made up", "version": null});
    w.owner.post(&reveal, &ask).await.is(409);
    assert_eq!(w.s.audit("secret.deleted_read").len(), 2);

    let seen = w.owner.get("/api/v1/notices").await.is(200).json();
    // One notice per caller: the application three times, the person once.
    let list = seen.as_array().unwrap();
    assert_eq!(list.len(), 2, "{seen}");
    for n in list {
        assert_eq!(n["kind"], "deleted_read", "{seen}");
        assert_eq!(n["secret_name"], "erp/db", "{seen}");
    }
    let mut counts: Vec<_> = list.iter().filter_map(|n| n["count"].as_u64()).collect();
    counts.sort_unstable();
    assert_eq!(counts, [1, 3], "{seen}");
    let by_admin = w.admin.get("/api/v1/notices").await.is(200).json();
    assert_eq!(by_admin.as_array().map(Vec::len), Some(2), "{by_admin}");
    // Bob may read in erp but administers nothing there.
    let by_bob = w.bob.get("/api/v1/notices").await.is(200);
    assert_eq!(by_bob.json(), json!([]));

    // Written by the minute, and gone from the page when the secret is back.
    w.s.app().vault.watch_save().unwrap();
    assert!(
        !w.s.app()
            .vault
            .kv_list("watch", None, 10)
            .unwrap()
            .is_empty()
    );
    done(&w, &ops.key, "RestoreSecret", &aws_id("erp/db")).await;
    let after = w.owner.get("/api/v1/notices").await.is(200);
    assert_eq!(after.json(), json!([]));
}

#[tokio::test]
async fn a_notice_is_marked_by_those_who_may() {
    let (w, ops, app) = world().await;
    for n in 0..20 {
        let made = json!({ "Name": format!("erp/s{n:02}"), "SecretString": "made up" });
        done(&w, &ops.key, "CreateSecret", &made).await;
    }
    let read = |name: String| json!({ "SecretId": name });
    done(&w, &app.key, "GetSecretValue", &read("erp/db".into())).await;
    // The learning time is over.
    w.s.clock.advance(8 * DAY);
    for n in 0..19 {
        done(
            &w,
            &app.key,
            "GetSecretValue",
            &read(format!("erp/s{n:02}")),
        )
        .await;
    }
    done(&w, &app.key, "GetSecretValue", &read("erp/db".into())).await;
    assert!(w.s.audit("secret.unusual_read").is_empty(), "20 are usual");
    done(&w, &app.key, "GetSecretValue", &read("erp/s19".into())).await;
    done(&w, &app.key, "GetSecretValue", &read("erp/s19".into())).await;
    assert_eq!(w.s.audit("secret.unusual_read").len(), 1);

    let bob = w.s.new_session("bob", &w.bob).await;
    assert_eq!(bob.get("/api/v1/notices").await.is(200).json(), json!([]));
    let auditor = w.s.person("viewer").await;
    w.s.give_role(&auditor, SystemRole::Auditor);
    let seen = auditor.get("/api/v1/notices").await.is(200).json();
    assert_eq!(seen[0]["kind"], "many_secrets", "{seen}");
    assert_eq!(seen[0]["count"], 21, "{seen}");
    assert_eq!(seen[0]["who"], "app", "{seen}");
    let mark = format!("/api/v1/notices/{}/seen", seen[0]["id"].as_str().unwrap());
    let note = json!({"note": "the made-up batch of the month"});
    bob.post(&mark, &note).await.is(403);
    w.s.give_role(&bob, SystemRole::Operator);
    bob.post(&mark, &note).await.is(403);
    auditor.post(&mark, &json!({"note": "  "})).await.is(400);
    let long = json!({"note": "x".repeat(201)});
    auditor.post(&mark, &long).await.is(400);
    let none = "/api/v1/notices/none/seen";
    auditor.post(none, &note).await.is(404);
    let marked = || {
        let records = w.s.audit("notice.seen");
        let good = |r: &&AuditRecord| r.outcome == Outcome::Success;
        records.iter().filter(good).count()
    };
    assert_eq!(marked(), 0, "refusals are recorded, but nothing is marked");
    auditor.post(&mark, &note).await.is(204);
    assert_eq!(marked(), 1);
    let after = auditor.get("/api/v1/notices").await.is(200).json();
    assert_eq!(after[0]["note"], note["note"], "{after}");
}

const METRICS: &str = "/api/v1/metrics";
const METRICS_SETTINGS: &str = "/api/v1/settings/metrics";

#[tokio::test]
async fn the_numbers_are_off_until_an_owner_lets_them_out() {
    let (w, _, _) = world().await;
    let anyone = w.s.client();
    let with = |token: &str| anyone.with("authorization", &format!("Bearer {token}"));
    anyone.get(METRICS).await.is(404);
    with("anything").get(METRICS).await.is(404);

    // Settings and token: an owner who has just confirmed, and nobody else.
    let on = json!({"enabled": true, "networks": ["127.0.0.1"]});
    let auditor = w.s.person("viewer").await;
    w.s.give_role(&auditor, SystemRole::Auditor);
    auditor.put(METRICS_SETTINGS, &on).await.is(403);
    // The sign-in counts as a confirmation for five minutes.
    w.s.clock.advance(6 * 60_000);
    w.owner.put(METRICS_SETTINGS, &on).await.is(403);
    let token_of = "/api/v1/settings/metrics/token";
    w.owner.post(token_of, &json!({})).await.is(403);
    w.owner.step_up(&w.s).await;
    let nine: Vec<String> = (1..10).map(|n| format!("192.0.2.{n}")).collect();
    for networks in [json!(nine), json!(["not a network"]), json!([])] {
        let wrong = json!({"enabled": true, "networks": networks});
        w.owner.put(METRICS_SETTINGS, &wrong).await.is(400);
    }
    anyone.get(METRICS).await.is(404);
    w.owner.put(METRICS_SETTINGS, &on).await.is(200);
    anyone.get(METRICS).await.is(401);
    let made = w.owner.post(token_of, &json!({})).await.is(200).json();
    let old = made["token"].as_str().unwrap().to_owned();
    assert_eq!(old.len(), 64);
    let made = w.owner.post(token_of, &json!({})).await.is(200).json();
    let token = made["token"].as_str().unwrap().to_owned();
    assert_ne!(token, old);
    let seen = auditor.get(METRICS_SETTINGS).await.is(200).json();
    assert_eq!(seen["has_token"], true, "{seen}");
    assert!(!seen.to_string().contains(&token), "{seen}");
    let file = w.s.app().config.data_dir.join("metrics.json");
    let kept = std::fs::read_to_string(&file).unwrap();
    assert!(!kept.contains(&token), "only the hash is stored");
    let records = format!(
        "{:?}{:?}",
        w.s.audit("metrics.token"),
        w.s.audit("metrics.settings")
    );
    assert!(!records.contains(&token) && !records.contains(&old));

    // The header alone counts, and only the token in force.
    anyone.get(METRICS).await.is(401);
    with(&old).get(METRICS).await.is(401);
    with("0000").get(METRICS).await.is(401);
    let query = format!("{METRICS}?token={token}");
    anyone.get(&query).await.is(401);
    with(&token).get(&query).await.is(401);
    let reply = with(&token).get(METRICS).await.is(200);
    let kind = reply.headers["content-type"].to_str().unwrap();
    assert!(kind.starts_with("text/plain; version=0.0.4"), "{kind}");
    let text = String::from_utf8(reply.body.to_vec()).unwrap();
    for part in [
        "sv_sealed 0",
        "sv_build_info{version=",
        "sv_requests_total{",
        "sv_secrets ",
        "sv_secrets_by_rotation{",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    for name in ["erp", "bob", "ops", OWNER, &token] {
        assert!(!text.contains(name), "{name}: {text}");
    }

    // The address is that of the connection, whatever a header says.
    let far = json!({"enabled": true, "networks": ["192.0.2.0/24"]});
    w.owner.put(METRICS_SETTINGS, &far).await.is(200);
    let named = with(&token).with("x-forwarded-for", "192.0.2.5");
    named.get(METRICS).await.is(404);
    w.owner.put(METRICS_SETTINGS, &on).await.is(200);

    w.owner.post("/api/v1/seal", &json!({})).await.is(200);
    let reply = with(&token).get(METRICS).await.is(200);
    let text = String::from_utf8(reply.body.to_vec()).unwrap();
    let values: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(values.len(), 2, "{text}");
    assert_eq!(values[0], "sv_sealed 1");
    assert!(values[1].starts_with("sv_build_info{"), "{text}");

    std::fs::write(&file, "{").unwrap();
    with(&token).get(METRICS).await.is(404);
}
