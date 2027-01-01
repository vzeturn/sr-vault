//! Rules for machines and who has rights, in the console (docs/tests/pages.md, RU4 to RU6 and WH6).
use crate::aws::machine;
use crate::people::Person;
use crate::samples::World;
use serde_json::{Value, json};
use sv_types::{Capability, SubjectKind, SystemRole};

const ALL: &str = "/api/v1/secrets";
const VALUE: &str = "made up value for the rules";

async fn made(w: &World, name: &str) -> String {
    let input = json!({ "name": name, "kind": "login", "sensitivity": "normal", "description": "", "tags": {},
        "expires_at": null, "require_reason": false, "require_approval": false,
        "values": { "password": VALUE } });
    let r = w.owner.post(ALL, &input).await.is(200);
    r.json()["id"].as_str().unwrap().to_owned()
}

fn rules(id: &str) -> String {
    format!("{ALL}/{id}/rules")
}
fn check(id: &str) -> String {
    format!("{ALL}/{id}/rules/check")
}
fn who(id: &str) -> String {
    format!("{ALL}/{id}/who")
}
fn policy(statement: Value) -> Value {
    let text = json!({ "Version": "2012-10-17", "Statement": [statement] }).to_string();
    json!({ "policy": text })
}
fn only_from(net: &str) -> Value {
    policy(
        json!({ "Effect": "Deny", "Principal": "*", "Action": "secretsmanager:GetSecretValue",
        "Resource": "*", "Condition": { "NotIpAddress": { "aws:SourceIp": net } } }),
    )
}

/// The revision that a screen opened now would name.
async fn seen(p: &Person, id: &str) -> u64 {
    let read = p.get(&rules(id)).await.is(200).json();
    read["revision"].as_u64().expect("a revision")
}

fn on(input: &Value, revision: u64) -> Value {
    let mut input = input.clone();
    input["expected"] = json!(revision);
    input
}

fn removal(id: &str, revision: u64) -> String {
    format!("{}?revision={revision}", rules(id))
}

async fn finding(p: &Person, id: &str, input: &Value) -> Value {
    let r = p.post(&check(id), input).await.is(200).json();
    r["findings"][0].clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn ru4_a_rule_is_checked_saved_used_and_removed() {
    let w = World::new().await;
    let id = made(&w, "erp/db").await;
    let app = machine(&w, "app", &[Capability::List, Capability::Use]).await;
    let read = "/api/v1/app/secrets/erp/db";
    app.token.get(read).await.is(200);

    let none = w.owner.get(&rules(&id)).await.is(200).json();
    assert_eq!(none["policy"], Value::Null);
    assert_eq!(none["readable"], true);
    assert_eq!(none["machines"], json!(["app"]));

    let input = only_from("192.0.2.0/24");
    let told = w.owner.post(&check(&id), &input).await.is(200).json();
    assert_eq!(told["findings"], json!([]));
    assert_eq!(told["statements"][0]["conditions"][0]["kind"], "network");
    // A check stores nothing.
    app.token.get(read).await.is(200);

    w.owner.step_up(&w.s).await;
    let now = none["revision"].as_u64().expect("a revision");
    let saved = w.owner.put(&rules(&id), &on(&input, now)).await;
    let saved = saved.is(200).json();
    assert_eq!(saved["policy"], input["policy"]);
    assert_eq!(saved["statements"][0]["deny"], true);
    assert_ne!(app.token.get(read).await.status, 200);

    let now = saved["revision"].as_u64().expect("a revision");
    let removed = w.owner.delete(&removal(&id, now)).await.is(200).json();
    assert_eq!(removed["policy"], Value::Null);
    app.token.get(read).await.is(200);
    assert!(!w.s.audit("secret.policy_check").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn ru4_the_rules_are_for_managers_with_a_fresh_code() {
    let w = World::new().await;
    let id = made(&w, "erp/db").await;
    machine(&w, "hidden-machine", &[Capability::List]).await;
    let input = only_from("192.0.2.0/24");
    // Rights on the folder, but not "manage".
    w.bob.step_up(&w.s).await;
    let path = rules(&id);
    let r = w.bob.get(&path).await.fails(403, "forbidden");
    assert!(!r.text().contains("hidden-machine"));
    w.bob.put(&path, &input).await.fails(403, "forbidden");
    w.bob.delete(&path).await.fails(403, "forbidden");
    w.bob
        .post(&check(&id), &input)
        .await
        .fails(403, "forbidden");
    // A role gives nothing on a secret: the administrator and the auditor without a right.
    for (login, role) in [("eve", SystemRole::Admin), ("amy", SystemRole::Auditor)] {
        let p = w.s.person(login).await;
        w.s.give_role(&p, role);
        p.step_up(&w.s).await;
        p.get(&path).await.fails(404, "not_found");
        p.put(&path, &input).await.fails(404, "not_found");
        p.delete(&path).await.fails(404, "not_found");
        p.post(&check(&id), &input).await.fails(404, "not_found");
    }
    // Without a session.
    assert_eq!(w.s.client().get(&path).await.status, 401);

    w.s.clock.advance(11 * 60_000);
    w.owner
        .put(&path, &input)
        .await
        .fails(403, "step_up_required");
    w.owner.delete(&path).await.fails(403, "step_up_required");
    let held = w.owner.get(&path).await.is(200).json();
    assert_eq!(held["policy"], Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn ru5_saved_twice_and_removed_twice() {
    let w = World::new().await;
    let id = made(&w, "erp/db").await;
    let input = only_from("192.0.2.0/24");
    w.owner.step_up(&w.s).await;
    let now = seen(&w.owner, &id).await;
    w.owner.put(&rules(&id), &on(&input, now)).await.is(200);
    // Sent a second time, the same request is one on top of an old number.
    let again = w.owner.put(&rules(&id), &on(&input, now)).await;
    again.fails(409, "conflict");
    for _ in 0..2 {
        let now = seen(&w.owner, &id).await;
        let gone = w.owner.delete(&removal(&id, now)).await.is(200).json();
        assert_eq!(gone["policy"], Value::Null);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn ru8_a_change_on_top_of_another_persons_is_refused() {
    let w = World::new().await;
    let id = made(&w, "erp/db").await;
    let path = rules(&id);
    w.owner.step_up(&w.s).await;
    // Two screens are opened, one saves, then the other.
    let old = seen(&w.owner, &id).await;
    let first = only_from("192.0.2.0/24");
    w.owner.put(&path, &on(&first, old)).await.is(200);
    let second = only_from("198.51.100.0/24");
    let late = w.owner.put(&path, &on(&second, old)).await;
    let late = late.fails(409, "conflict");
    assert!(late.text().contains("Somebody else changed this secret."));
    let late = w.owner.delete(&removal(&id, old)).await;
    late.fails(409, "conflict");
    // A change that names no revision is not taken either.
    w.owner.put(&path, &second).await.fails(400, "invalid");
    w.owner.delete(&path).await.fails(400, "invalid");
    let not_a_number = format!("{path}?revision=last");
    let r = w.owner.delete(&not_a_number).await;
    r.fails(400, "invalid");
    let held = w.owner.get(&path).await.is(200).json();
    assert_eq!(held["policy"], first["policy"]);
    // With what is there now, it goes through.
    let now = seen(&w.owner, &id).await;
    w.owner.put(&path, &on(&second, now)).await.is(200);
}

#[tokio::test(flavor = "multi_thread")]
async fn ru6_a_text_that_does_not_pass_is_not_stored() {
    let w = World::new().await;
    let id = made(&w, "erp/db").await;
    let path = rules(&id);
    let unknown = policy(json!({ "Effect": "Deny", "Action": "*", "Resource": "*",
        "Principal": { "AWS": "arn:aws:iam::000000000000:user/nobody-here" } }));
    let other = policy(json!({ "Effect": "Deny", "Action": "*", "Principal": "*",
        "Resource": "arn:aws:secretsmanager:us-east-1:000000000000:secret:hr/other-abcdef" }));
    let long = json!({ "policy": " ".repeat(20 * 1024 + 1) });
    let deep = json!({ "policy": "[".repeat(10_000) });
    let strange = policy(
        json!({ "Effect": "Deny", "Action": "*", "Principal": "*", "Resource": "*",
        "Sometimes": true }),
    );
    let broken = json!({ "policy": "{\n  \"Statement\": [,]\n}" });
    w.owner.step_up(&w.s).await;
    let now = seen(&w.owner, &id).await;
    for input in [&unknown, &other, &long, &deep, &strange, &broken] {
        let found = finding(&w.owner, &id, input).await;
        assert!(found["message"].is_string(), "{input}");
        let r = w.owner.put(&path, &on(input, now)).await;
        r.fails(400, "invalid");
    }
    assert_eq!(finding(&w.owner, &id, &broken).await["line"], 2);
    assert_eq!(finding(&w.owner, &id, &strange).await["statement"], 1);
    // Another key beside the text.
    let more = json!({ "policy": "{}", "expected": now, "force": true });
    w.owner.put(&path, &more).await.fails(400, "invalid");
    let held = w.owner.get(&path).await.is(200).json();
    assert_eq!(held["policy"], Value::Null);

    // A secret that waits for its deletion takes no rule.
    w.owner.delete(&format!("{ALL}/{id}")).await.is(204);
    let input = on(&only_from("192.0.2.0/24"), now);
    let r = w.owner.put(&path, &input).await;
    assert_ne!(r.status, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn wh6_who_has_rights_is_told_to_managers_and_the_auditor() {
    let w = World::new().await;
    let id = made(&w, "erp/db").await;
    machine(&w, "app", &[Capability::List, Capability::Use]).await;
    // A name that a spreadsheet would run.
    w.s.put_grant(
        (SubjectKind::LdapGroup, "=cmd|calc"),
        "erp",
        &[Capability::List],
        None,
    );
    let (path, file) = (who(&id), format!("{}/export", who(&id)));

    // "reveal" is not "manage".
    for p in [&path, &file] {
        let r = w.bob.get(p).await.fails(403, "forbidden");
        assert!(!r.text().contains("cmd"));
    }
    let eve = w.s.person("eve").await;
    w.s.give_role(&eve, SystemRole::Admin);
    for p in [&path, &file] {
        eve.get(p).await.fails(404, "not_found");
        assert_eq!(w.s.client().get(p).await.status, 401);
    }
    assert!(!w.s.audit("secret.who").is_empty());

    let amy = w.s.person("amy").await;
    w.s.give_role(&amy, SystemRole::Auditor);
    let answer = amy.get(&path).await.is(200).json();
    assert_eq!(answer, w.owner.get(&path).await.is(200).json());
    let rows = answer["rows"].as_array().unwrap();
    let row = |subject: &str| rows.iter().find(|r| r["subject"] == subject);
    let bob = row(&w.bob.id).unwrap();
    assert_eq!(bob["capabilities"], json!(["list", "reveal"]));
    assert_eq!(bob["grants"][0]["folder"], "erp");
    assert!(row("=cmd|calc").is_some());
    assert!(row(&eve.id).is_none());
    assert!(rows.iter().any(|r| r["display"] == "app"));
    assert!(!answer.to_string().contains(VALUE));

    let csv = amy.get(&file).await.is(200).text();
    assert!(csv.starts_with("\u{feff}kind,name,identity,"), "{csv}");
    assert!(csv.contains("\"'=cmd|calc\""), "{csv}");
    assert!(!csv.contains("\"=cmd"), "{csv}");
    let lines: usize = rows
        .iter()
        .map(|r| r["grants"].as_array().unwrap().len())
        .sum();
    assert_eq!(csv.lines().count(), lines + 1);
}
