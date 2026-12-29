//! "Use in code" (docs/tests/sv-samples.md, U and H2).
use crate::samples::{VALUE, World, input};
use serde_json::{Value, json};
use sv_core::Context;
use sv_samples::{Lang, Way};
use sv_types::{Capability, RotationDriver, RotationState, RotationSummary, SubjectKind};

const ALL: &str = "/api/v1/secrets";

fn sample(id: &str, query: &str) -> String {
    format!("{ALL}/{id}/sample?{query}")
}
async fn made(w: &World, name: &str) -> String {
    let r = w.owner.post(ALL, &input(name)).await.is(200);
    r.json()["id"].as_str().unwrap().to_owned()
}
fn code(r: &Value) -> &str {
    r["code"].as_str().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn ten_languages_hold_the_name_and_the_address_and_no_value() {
    let w = World::new().await;
    assert_eq!(Lang::ALL.len(), 10);
    for lang in Lang::ALL {
        for way in Way::ALL {
            let query = format!("lang={}&way={}&engine=postgres", lang.key(), way.key());
            let r = w.owner.get(&sample(&w.secret, &query)).await.is(200);
            assert!(
                !r.text().contains(VALUE) && !r.text().contains("sql-app"),
                "{query}"
            );
            let body = r.json();
            assert!(code(&body).contains("erp/db"), "{query}");
            assert!(code(&body).contains("https://localhost"), "{query}");
            assert!(
                body["file"].as_str().is_some_and(|f| !f.is_empty()),
                "{query}"
            );
        }
    }
    // The name the caller gives the server does not reach the code.
    let forged = w.owner.client.with("host", "evil.example");
    let r = forged.get(&sample(&w.secret, "lang=python&way=rest")).await;
    assert!(!r.text().contains("evil.example"), "{}", r.text());
}

#[tokio::test(flavor = "multi_thread")]
async fn only_who_may_see_the_secret_gets_it() {
    let w = World::new().await;
    let id = made(&w, "crm/prod/db").await;
    let path = sample(&id, "lang=go&way=rest");
    let seen = w.bob.get(&format!("{ALL}/{id}")).await;
    let refused = w.bob.get(&path).await;
    assert!(
        matches!(refused.status.as_u16(), 403 | 404),
        "{}",
        refused.text()
    );
    assert_eq!(refused.status, seen.status);
    assert!(!refused.text().contains("crm/prod"), "{}", refused.text());
    w.machine.get(&path).await.fails(401, "unauthenticated");
    w.s.client().get(&path).await.fails(401, "unauthenticated");

    // The smallest right is enough, and no value counts as read.
    w.s.give(&w.bob, "crm", &[Capability::List]);
    let reads = w.s.audit("secret.reveal").len();
    let r = w.bob.get(&path).await.is(200);
    assert!(!r.text().contains(VALUE));
    assert_eq!(w.s.audit("secret.reveal").len(), reads);
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_not_known_or_not_there_is_refused() {
    let w = World::new().await;
    for query in [
        "",
        "way=rest",
        "lang=python",
        "lang=cobol&way=rest",
        "lang=python&way=soap",
        "lang=python&way=rest&engine=oracle",
        "lang=Python&way=rest",
    ] {
        w.owner
            .get(&sample(&w.secret, query))
            .await
            .fails(400, "invalid");
    }
    let gone = "00000000-0000-4000-8000-000000000000";
    let r = w.owner.get(&sample(gone, "lang=python&way=rest")).await;
    assert_eq!(r.status.as_u16(), 404, "{}", r.text());
    let id = made(&w, "erp/old").await;
    w.owner.delete(&format!("{ALL}/{id}")).await.is(204);
    let path = sample(&id, "lang=python&way=rest");
    w.owner.get(&path).await.fails(404, "not_found");
}

#[tokio::test(flavor = "multi_thread")]
async fn rotation_decides_the_engine_and_the_second_read() {
    let w = World::new().await;
    let path = sample(&w.secret, "lang=python&way=rest&engine=mysql");
    let before = w.owner.get(&path).await.is(200).json();
    assert!(
        !before["notes"]
            .as_array()
            .unwrap()
            .contains(&json!("note_rotation"))
    );
    let rotation = RotationSummary {
        driver: RotationDriver::Postgres,
        state: RotationState::Idle,
        last_success: None,
        next_run: None,
        last_error: None,
    };
    let ctx = Context::system("test");
    let vault = &w.s.app().vault;
    vault.set_rotation(&ctx, &w.secret, Some(rotation)).unwrap();
    let after = w.owner.get(&path).await.is(200).json();
    assert!(
        after["notes"]
            .as_array()
            .unwrap()
            .contains(&json!("note_rotation"))
    );
    // The rotation knows the database, so the choice of the caller does not count.
    assert!(code(&after).contains("psycopg"), "{}", code(&after));
}

#[tokio::test(flavor = "multi_thread")]
async fn what_cannot_be_written_has_a_reason() {
    let w = World::new().await;
    let mut new = input("erp/key");
    new["kind"] = json!("api_key");
    new["values"] = json!({ "api_key": VALUE });
    let r = w.owner.post(ALL, &new).await.is(200).json();
    let id = r["id"].as_str().unwrap();
    let query = "lang=python&way=rest&engine=postgres";
    w.owner
        .get(&sample(id, query))
        .await
        .fails(409, "no_sample_engine");
    // A login without the field that its type needs.
    new = input("erp/half");
    new["values"] = json!({ "password": VALUE });
    let r = w.owner.post(ALL, &new).await.is(200).json();
    let id = r["id"].as_str().unwrap();
    let path = sample(id, query);
    w.owner
        .get(&path)
        .await
        .fails(409, "no_sample_missing_field");
}

/// The test server of the harness stands in for this one: the same paths, the same names.
#[tokio::test(flavor = "multi_thread")]
async fn the_code_calls_what_this_server_has() {
    let w = World::new().await;
    let query = "lang=python&way=rest";
    let body = w.owner.get(&sample(&w.secret, query)).await.is(200).json();
    for path in ["/api/v1/auth/machine", "/api/v1/app/secrets/"] {
        assert!(code(&body).contains(path), "{}", code(&body));
    }
    let client = w.s.client();
    let signed = client.post("/api/v1/auth/machine", &w.machine_sign_in);
    let token = signed.await.is(200).json()["token"]
        .as_str()
        .unwrap()
        .to_owned();
    w.s.put_grant(
        (SubjectKind::Machine, &w.machine_id),
        "erp",
        &[Capability::Use],
        None,
    );
    let bearer =
        w.s.client()
            .with("authorization", &format!("Bearer {token}"));
    let read = bearer
        .get("/api/v1/app/secrets/erp/db")
        .await
        .is(200)
        .json();
    assert_eq!(read["values"]["password"], VALUE);
}
