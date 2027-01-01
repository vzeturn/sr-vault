//! Description and tags, version labels and deletion in the console (docs/tests/sv-server.md, SL).
use crate::people::Person;
use crate::samples::World;
use crate::support::{Client, Reply};
use hyper::Method;
use serde_json::{Value, json};
use sv_core::Context;
use sv_types::{Capability, RotationDriver, RotationState, RotationSummary};

const ALL: &str = "/api/v1/secrets";

fn input(name: &str, description: &str, tags: Value) -> Value {
    json!({ "name": name, "kind": "login", "sensitivity": "normal", "description": description, "tags": tags,
        "expires_at": null, "require_reason": false, "require_approval": false,
        "values": { "password": "made up value 1" } })
}

/// A secret with two versions. The second one is current.
async fn made(w: &World, name: &str) -> String {
    let r = w.owner.post(ALL, &input(name, "", json!({}))).await.is(200);
    let id = r.json()["id"].as_str().unwrap().to_owned();
    let next = json!({ "values": { "password": "made up value 2" } });
    w.owner
        .post(&format!("{ALL}/{id}/versions"), &next)
        .await
        .is(200);
    id
}

/// The revision of now, as a screen that was just opened shows it.
async fn revision(w: &World, id: &str) -> String {
    let meta = w.owner.get(&format!("{ALL}/{id}")).await;
    format!("\"{}\"", meta.json()["revision"])
}

/// A change as the console sends it: on top of the revision it was shown.
async fn change(w: &World, by: &Client, id: &str, path: &str, body: &Value) -> Reply {
    let shown = by.with("if-match", &revision(w, id).await);
    shown.post(path, body).await
}

async fn stages(w: &World, id: &str, version: u64) -> Vec<String> {
    let all = w.owner.get(&format!("{ALL}/{id}/versions")).await.is(200);
    let all = all.json();
    let one = all
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["version"] == version);
    serde_json::from_value(one.unwrap()["stages"].clone()).unwrap()
}

fn current(id: &str, version: u64) -> String {
    format!("{ALL}/{id}/versions/{version}/current")
}
fn labels(id: &str, version: u64) -> String {
    format!("{ALL}/{id}/versions/{version}/labels")
}
fn label(name: &str, on: bool) -> Value {
    json!({ "label": name, "on": on })
}

async fn names(p: &Person, query: &str) -> Vec<String> {
    let page = p.get(&format!("{ALL}?{query}")).await.is(200).json();
    let items = page["items"].as_array().unwrap();
    items
        .iter()
        .map(|s| s["name"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn sl1_the_list_is_narrowed_by_tag_and_by_words_of_the_description() {
    let w = World::new().await;
    for (name, text, tags) in [
        (
            "erp/a",
            "Payroll database of the office",
            json!({ "env": "prod" }),
        ),
        ("erp/b", "Test database", json!({ "env": "test" })),
        ("hr/c", "Payroll file share", json!({ "owner": "hr" })),
    ] {
        w.owner.post(ALL, &input(name, text, tags)).await.is(200);
    }
    assert_eq!(names(&w.owner, "tag=env").await, ["erp/a", "erp/b"]);
    assert_eq!(names(&w.owner, "tag=ENV%3Dprod").await, ["erp/a"]);
    assert_eq!(names(&w.owner, "words=office+payroll").await, ["erp/a"]);
    assert_eq!(names(&w.owner, "words=payroll").await, ["erp/a", "hr/c"]);
    // The name is not the description.
    assert!(names(&w.owner, "words=erp").await.is_empty());
    assert_eq!(names(&w.bob, "words=payroll").await, ["erp/a"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn sl2_an_old_version_is_used_again_only_with_a_fresh_code() {
    let w = World::new().await;
    let id = made(&w, "erp/db").await;
    // The code of the sign-in is not fresh any more.
    w.s.clock.advance(11 * 60_000);
    change(&w, &w.owner.client, &id, &current(&id, 1), &json!(null))
        .await
        .fails(403, "step_up_required");
    assert_eq!(stages(&w, &id, 2).await, ["AWSCURRENT"]);
    w.owner.step_up(&w.s).await;
    change(&w, &w.owner.client, &id, &current(&id, 1), &json!(null))
        .await
        .is(200);
    assert_eq!(stages(&w, &id, 1).await, ["AWSCURRENT"]);
    assert_eq!(stages(&w, &id, 2).await, ["AWSPREVIOUS"]);
    change(&w, &w.owner.client, &id, &current(&id, 9), &json!(null))
        .await
        .fails(404, "not_found");
}

#[tokio::test(flavor = "multi_thread")]
async fn sl3_own_labels_are_put_and_taken_and_nothing_else() {
    let w = World::new().await;
    let id = made(&w, "erp/db").await;
    change(
        &w,
        &w.owner.client,
        &id,
        &labels(&id, 1),
        &label("blue", true),
    )
    .await
    .is(200);
    assert!(stages(&w, &id, 1).await.contains(&"blue".to_owned()));
    for bad in [
        "AWSCURRENT",
        "AWSPENDING",
        "awsprevious",
        "<img src=x>",
        "",
        "a b",
    ] {
        for on in [true, false] {
            let r = change(&w, &w.owner.client, &id, &labels(&id, 1), &label(bad, on)).await;
            r.fails(400, "invalid");
        }
    }
    let unknown = json!({ "label": "x", "on": true, "force": true });
    change(&w, &w.owner.client, &id, &labels(&id, 1), &unknown)
        .await
        .fails(400, "invalid");
    change(
        &w,
        &w.owner.client,
        &id,
        &labels(&id, 2),
        &label("blue", false),
    )
    .await
    .fails(409, "conflict");
    change(
        &w,
        &w.owner.client,
        &id,
        &labels(&id, 1),
        &label("blue", false),
    )
    .await
    .is(200);
    assert_eq!(stages(&w, &id, 1).await, ["AWSPREVIOUS"]);
    let tags = json!({ "<b>": "<script>x</script>" });
    let r = w
        .owner
        .post(ALL, &input("erp/h", "<i>", tags.clone()))
        .await;
    assert_eq!(r.is(200).json()["tags"], tags);
}

#[tokio::test(flavor = "multi_thread")]
async fn sl4_a_wrong_role_changes_no_label() {
    let w = World::new().await;
    let id = made(&w, "erp/db").await;
    let crm = made(&w, "crm/db").await;
    let tries = |id: &str| {
        [
            (current(id, 1), json!(null)),
            (labels(id, 1), label("blue", true)),
            (labels(id, 1), label("blue", false)),
        ]
    };
    for (path, body) in tries(&id) {
        w.s.client()
            .post(&path, &body)
            .await
            .fails(401, "unauthenticated");
        // "reveal" and no "write".
        change(&w, &w.bob.client, &id, &path, &body)
            .await
            .fails(403, "forbidden");
    }
    // No right at all: the same answer as for reading.
    let seen = w.bob.get(&format!("{ALL}/{crm}")).await.status;
    for (path, body) in tries(&crm) {
        let r = change(&w, &w.bob.client, &crm, &path, &body).await;
        assert_eq!(r.status, seen, "{path}");
        assert!(!r.text().contains("crm/db"));
    }
    w.s.give(&w.bob, "crm", &[Capability::List]);
    for (path, body) in tries(&crm) {
        change(&w, &w.bob.client, &id, &path, &body)
            .await
            .fails(403, "forbidden");
    }
    assert_eq!(stages(&w, &id, 2).await, ["AWSCURRENT"]);
    assert_eq!(stages(&w, &id, 1).await, ["AWSPREVIOUS"]);
}

fn rotating(w: &World, id: &str, state: RotationState) {
    let summary = RotationSummary {
        driver: RotationDriver::Webhook,
        state,
        last_success: None,
        next_run: None,
        last_error: None,
        rules: None,
        paused: false,
    };
    tokio::task::block_in_place(|| {
        w.s.app()
            .vault
            .set_rotation(&Context::system("test"), id, Some(summary))
    })
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn sl5_a_rotation_keeps_its_versions_to_itself() {
    let w = World::new().await;
    let id = made(&w, "erp/db").await;
    let next = json!({ "values": { "password": "made up value 3" }, "stages": ["AWSPENDING"] });
    w.owner
        .post(&format!("{ALL}/{id}/versions"), &next)
        .await
        .is(200);
    rotating(&w, &id, RotationState::Set);
    w.owner.step_up(&w.s).await;
    for (path, body) in [
        (current(&id, 1), json!(null)),
        (current(&id, 3), json!(null)),
        (labels(&id, 3), label("blue", true)),
    ] {
        let r = change(&w, &w.owner.client, &id, &path, &body).await;
        assert!(r.text().contains("rotation"), "{}", r.text());
        r.fails(409, "conflict");
    }
    assert_eq!(stages(&w, &id, 2).await, ["AWSCURRENT"]);
    assert_eq!(stages(&w, &id, 3).await, ["AWSPENDING"]);
    // A version that the run does not use stays free.
    change(
        &w,
        &w.owner.client,
        &id,
        &labels(&id, 1),
        &label("blue", true),
    )
    .await
    .is(200);
}

#[tokio::test(flavor = "multi_thread")]
async fn sl6_deletion_waits_7_to_30_days() {
    let w = World::new().await;
    let id = made(&w, "erp/db").await;
    let delete = |days: &str| format!("{ALL}/{id}?days={days}");
    for days in ["6", "31", "ten", "-7"] {
        let r = w.owner.client.send(Method::DELETE, &delete(days), "").await;
        r.fails(400, "invalid");
    }
    w.s.give(&w.bob, "erp", &[Capability::Write]);
    let r = w.bob.client.send(Method::DELETE, &delete("7"), "").await;
    r.fails(403, "forbidden");
    w.owner
        .client
        .send(Method::DELETE, &delete("7"), "")
        .await
        .is(204);
    let gone = w.owner.get(&format!("{ALL}/{id}")).await.is(200).json();
    let (at, until) = (&gone["deleted_at"], &gone["purge_at"]);
    assert_eq!(
        until.as_i64().unwrap() - at.as_i64().unwrap(),
        7 * 86_400_000
    );
    assert_eq!(names(&w.owner, "deleted=true").await, ["erp/db"]);
    let back = w
        .owner
        .post(&format!("{ALL}/{id}/restore"), &json!(null))
        .await
        .is(200)
        .json();
    assert!(back["deleted_at"].is_null() && back["purge_at"].is_null());
}

#[tokio::test(flavor = "multi_thread")]
async fn sl7_a_change_on_top_of_another_persons_change_is_refused() {
    let w = World::new().await;
    let id = made(&w, "erp/db").await;
    w.owner.step_up(&w.s).await;
    let one = format!("{ALL}/{id}");
    let tries = || {
        [
            (current(&id, 1), json!(null)),
            (labels(&id, 1), label("blue", true)),
        ]
    };
    // Without the revision that was shown: nothing.
    for (path, body) in tries() {
        w.owner.post(&path, &body).await.fails(400, "invalid");
    }
    let old = w.owner.client.with("if-match", &revision(&w, &id).await);
    let path = labels(&id, 1);
    let body = label("green", true);
    change(&w, &w.owner.client, &id, &path, &body).await.is(200);
    for (path, body) in tries() {
        let r = old.post(&path, &body).await;
        assert!(r.text().contains("Somebody else changed"), "{}", r.text());
        r.fails(409, "conflict");
    }
    for path in [one.clone(), format!("{one}?days=7")] {
        let r = old.send(Method::DELETE, &path, "").await;
        assert!(r.text().contains("Somebody else changed"), "{}", r.text());
        r.fails(409, "conflict");
    }
    assert!(w.owner.get(&one).await.is(200).json()["deleted_at"].is_null());
    assert_eq!(stages(&w, &id, 2).await, ["AWSCURRENT"]);
    assert_eq!(stages(&w, &id, 1).await, ["AWSPREVIOUS", "green"]);
    // A caller that names no revision removes as before.
    w.owner.client.send(Method::DELETE, &one, "").await.is(204);
}
