//! Secrets, approvals and the call of the applications.
use crate::people::Person;
use crate::samples::{VALUE, World, input};
use serde_json::{Value, json};
use sv_types::{Capability, Outcome, SubjectKind};

const ALL: &str = "/api/v1/secrets";
fn show() -> Value {
    json!({ "fields": [], "reason": null, "version": null })
}
async fn made(p: &Person, body: &Value) -> String {
    let r = p.post(ALL, body).await.is(200);
    r.json()["id"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_secret_from_first_to_last_day() {
    let w = World::new().await;
    let o = &w.owner;
    let mut new = input("crm/prod/api");
    let r = o.post(ALL, &new).await.is(200);
    assert!(!r.text().contains(VALUE));
    assert_eq!(r.json()["fields"], json!(["password", "username"]));
    let path = format!("{ALL}/{}", r.json()["id"].as_str().unwrap());
    let first = r.header("etag").to_owned();
    o.post(ALL, &new).await.fails(409, "conflict");
    for bad in ["", "/a", "a//b", "a b", "a/"] {
        o.post(ALL, &input(bad)).await.fails(400, "invalid");
    }
    // An edit without values keeps them. An edit from an old page is refused.
    new["values"] = Value::Null;
    new["description"] = json!("for the shop");
    let r = o.put(&path, &new).await.is(200);
    assert_ne!(r.header("etag"), first);
    let late = o.client.with("if-match", &first);
    late.json(hyper::Method::PUT, &path, &new)
        .await
        .fails(409, "conflict");
    let rubbish = o.client.with("if-match", "W/abc");
    rubbish
        .json(hyper::Method::PUT, &path, &new)
        .await
        .fails(400, "invalid");
    let r = o.post(&format!("{path}/reveal"), &show()).await.is(200);
    assert_eq!(r.json()["values"]["password"], VALUE);

    // A second version, once for the same token.
    let next = json!({ "values": { "password": "second" }, "token": "11111111-2222-3333-4444-555555555555" });
    for _ in 0..2 {
        let r = o.post(&format!("{path}/versions"), &next).await.is(200);
        assert_eq!(r.json()["version"], 2);
    }
    let r = o.get(&format!("{path}/versions")).await.is(200).json();
    assert_eq!(r.as_array().unwrap().len(), 2);
    assert_eq!(r[0]["stages"], json!(["AWSCURRENT"]));
    let old = json!({ "fields": ["password"], "reason": null, "version": 1 });
    let r = o.post(&format!("{path}/reveal"), &old).await.is(200).json();
    assert_eq!(r, json!({ "version": 1, "values": { "password": VALUE } }));

    // Lists and folders.
    let names = |v: &Value| -> Vec<String> {
        let all = v["items"].as_array().unwrap().iter();
        all.map(|s| s["name"].as_str().unwrap().to_owned())
            .collect()
    };
    let r = o.get(&format!("{ALL}?folder=crm")).await.is(200).json();
    assert_eq!(names(&r), ["crm/prod/api"]);
    let r = o
        .get(&format!("{ALL}?q=SHOP&kind=login"))
        .await
        .is(200)
        .json();
    assert_eq!(names(&r), ["crm/prod/api"]);
    let r = o.get(&format!("{ALL}?rotating=true")).await.is(200).json();
    assert!(names(&r).is_empty() && r["next_cursor"].is_null());
    let r = o.get(&format!("{ALL}?limit=1")).await.is(200).json();
    let next = r["next_cursor"].as_str().unwrap().replace('/', "%2F");
    let r = o.get(&format!("{ALL}?limit=1&cursor={next}")).await.is(200);
    assert_eq!(names(&r.json()), ["erp/db"]);
    o.get(&format!("{ALL}?kind=nothing"))
        .await
        .fails(400, "invalid");
    let folders = o.get("/api/v1/folders").await.is(200).json();
    assert_eq!(
        folders,
        json!([{ "path": "crm", "secrets": 1 }, { "path": "crm/prod", "secrets": 1 }, { "path": "erp", "secrets": 1 }])
    );
    // Bob sees his folder only, and the rest does not exist for him.
    let r = w.bob.get(ALL).await.is(200).json();
    assert_eq!(names(&r), ["erp/db"]);
    w.bob.get(&path).await.fails(404, "not_found");
    w.bob
        .post(&format!("{path}/reveal"), &show())
        .await
        .fails(404, "not_found");
    w.bob
        .post(ALL, &input("erp/x"))
        .await
        .fails(403, "forbidden");

    o.delete(&path).await.is(204);
    o.post(&format!("{path}/reveal"), &show())
        .await
        .fails(409, "conflict");
    let r = o
        .get(&format!("{ALL}?deleted=true&folder=crm"))
        .await
        .json();
    assert_eq!(names(&r), ["crm/prod/api"]);
    o.post(&format!("{path}/restore"), &json!({})).await.is(200);
    o.post(&format!("{path}/restore"), &json!({}))
        .await
        .fails(409, "conflict");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_value_after_reason_approval_and_second_factor() {
    let w = World::new().await;
    let mut new = input("erp/critical");
    new["sensitivity"] = json!("critical");
    new["require_reason"] = json!(true);
    new["require_approval"] = json!(true);
    let id = made(&w.owner, &new).await;
    let path = format!("{ALL}/{id}/reveal");
    let ask = json!({ "secret_id": id, "reason": "night work" });
    let show = json!({ "fields": [], "reason": "night work", "version": null });

    w.s.clock.advance(6 * 60_000);
    w.bob
        .post(&path, &show)
        .await
        .fails(403, "step_up_required");
    assert!(w.s.audit("secret.reveal").iter().any(|r| {
        r.outcome == Outcome::Denied && r.details.get("why").is_some_and(|w| w == "step_up")
    }));
    // Somebody without the right is not asked for a code first.
    w.admin.post(&path, &show).await.fails(403, "forbidden");
    w.bob.step_up(&w.s).await;
    w.bob
        .post(
            &path,
            &json!({ "fields": [], "reason": " ", "version": null }),
        )
        .await
        .fails(400, "reason_required");
    w.bob
        .post(&path, &show)
        .await
        .fails(403, "approval_required");
    w.bob
        .post(
            "/api/v1/approvals",
            &json!({ "secret_id": id, "reason": "" }),
        )
        .await
        .fails(400, "reason_required");
    let a = w.bob.post("/api/v1/approvals", &ask).await.is(200).json();
    w.bob
        .post("/api/v1/approvals", &ask)
        .await
        .fails(409, "conflict");
    let decide = format!("/api/v1/approvals/{}/decide", a["id"].as_str().unwrap());
    let yes = json!({ "approve": true, "minutes": 5, "note": "called him" });

    w.bob.post(&decide, &yes).await.fails(403, "own_request");
    w.auditor.post(&decide, &yes).await.fails(404, "not_found");
    // Nobody can say whether the break-glass account and Bob are two people.
    w.owner
        .post(&decide, &yes)
        .await
        .fails(403, "persons_not_linked");
    w.s.clock.advance(6 * 60_000);
    w.admin
        .post(&decide, &yes)
        .await
        .fails(403, "step_up_required");
    w.admin.step_up(&w.s).await;
    let waiting = w
        .admin
        .get("/api/v1/approvals?state=waiting")
        .await
        .is(200)
        .json();
    assert_eq!(waiting["items"].as_array().unwrap().len(), 2);
    let r = w.admin.post(&decide, &yes).await.is(200).json();
    assert_eq!(
        (&r["state"], &r["requester"]),
        (&json!("approved"), &json!("Person bob"))
    );
    w.admin.post(&decide, &yes).await.fails(409, "conflict");
    assert_eq!(
        w.s.audit("approval.note")[0].reason.as_deref(),
        Some("called him")
    );

    w.bob.step_up(&w.s).await;
    let r = w.bob.post(&path, &show).await.is(200).json();
    assert_eq!(r["values"]["password"], VALUE);
    let shown = &w.s.audit("secret.reveal")[0];
    assert_eq!(
        (shown.reason.as_deref(), shown.outcome),
        (Some("night work"), Outcome::Success)
    );
    // The release ends.
    w.s.clock.advance(5 * 60_000);
    w.bob.step_up(&w.s).await;
    w.bob
        .post(&path, &show)
        .await
        .fails(403, "approval_required");
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_approves_for_themself_through_a_second_account() {
    let w = World::new().await;
    // Bob also comes in through the identity provider and has "manage" there.
    let call = w.sample(&hyper::Method::POST, "/api/v1/people/link").await;
    let link: Value = serde_json::from_slice(&call.unwrap().body).unwrap();
    let saml = link["saml"].as_str().unwrap();
    w.s.put_grant(
        (SubjectKind::User, saml),
        "erp",
        &[Capability::Manage],
        None,
    );
    let ask = json!({ "secret_id": w.secret, "reason": "x" });
    let all = w.bob.get("/api/v1/approvals").await.is(200).json();
    let decide = format!(
        "/api/v1/approvals/{}/decide",
        all["items"][0]["id"].as_str().unwrap()
    );
    let other = w.saml_session().await;
    let yes = json!({ "approve": true, "minutes": 5, "note": null });
    other
        .post(&decide, &yes)
        .await
        .fails(403, "persons_not_linked");
    w.owner.post("/api/v1/people/link", &link).await.is(200);
    // The link ended the sessions of both.
    other
        .get("/api/v1/auth/me")
        .await
        .fails(401, "unauthenticated");
    let other = w.saml_session().await;
    other.post(&decide, &yes).await.fails(403, "own_request");
    // To refuse is always allowed.
    let no = json!({ "approve": false, "minutes": 0, "note": null });
    other.post(&decide, &no).await.is(200);
    other
        .post("/api/v1/approvals", &ask)
        .await
        .fails(403, "forbidden");
}

#[tokio::test(flavor = "multi_thread")]
async fn less_protection_asks_for_the_second_factor() {
    let w = World::new().await;
    let mut now = input("erp/guarded");
    now["require_reason"] = json!(true);
    now["require_approval"] = json!(true);
    now["sensitivity"] = json!("high");
    let id = made(&w.owner, &now).await;
    let path = format!("{ALL}/{id}");
    now["values"] = Value::Null;
    w.s.clock.advance(6 * 60_000);
    // The same or more is a normal edit.
    now["description"] = json!("new text");
    w.owner.put(&path, &now).await.is(200);
    for (key, value) in [
        ("require_reason", json!(false)),
        ("require_approval", json!(false)),
        ("sensitivity", json!("normal")),
        ("name", json!("crm/guarded")),
    ] {
        let mut less = now.clone();
        less[key] = value;
        w.owner
            .put(&path, &less)
            .await
            .fails(403, "step_up_required");
    }
    let same = w.owner.get(&path).await.is(200).json();
    assert_eq!(
        (&same["require_reason"], &same["name"]),
        (&json!(true), &json!("erp/guarded"))
    );
}

/// Less protection, end to end: ask, another person looks and decides, the same edit goes through once.
#[tokio::test(flavor = "multi_thread")]
async fn less_protection_needs_a_second_person() {
    const CHANGES: &str = "/api/v1/changes";
    let w = World::new().await;
    let ask = w.less_protection().await;
    let (id, edit) = (ask["secret_id"].as_str().unwrap(), &ask["change"]);
    let path = format!("{ALL}/{id}");
    w.operator
        .put(&path, edit)
        .await
        .fails(403, "second_person_required");
    let mut silent = ask.clone();
    silent["reason"] = json!(" ");
    w.operator
        .post(CHANGES, &silent)
        .await
        .fails(400, "reason_required");
    let asked = w.operator.post(CHANGES, &ask).await.is(200).json();
    assert_eq!(asked["weakens"], json!(["reason_off"]));
    let decide = format!("{CHANGES}/{}/decide", asked["id"].as_str().unwrap());
    let yes = json!({ "approve": true, "note": null });
    w.operator
        .post(&decide, &yes)
        .await
        .fails(403, "own_request");
    w.admin.step_up(&w.s).await;
    // The release of a value and a change are decided at their own places.
    let other = decide.replace("changes", "approvals");
    let wrong = json!({ "approve": true, "minutes": 5, "note": null });
    assert!(w.admin.post(&other, &wrong).await.status.is_client_error());
    w.admin.post(&decide, &yes).await.is(200);
    w.operator.step_up(&w.s).await;
    // The approval is for this change only, and for one time.
    let mut more = edit.clone();
    more["name"] = json!("erp/moved/guarded");
    let r = w.operator.put(&path, &more).await;
    assert!(r.status.is_client_error());
    let r = w.operator.put(&path, edit).await.is(200);
    assert_eq!(r.json()["require_reason"], false);
    let mut again = edit.clone();
    again["require_reason"] = json!(true);
    w.operator.put(&path, &again).await.is(200);
    w.operator
        .put(&path, edit)
        .await
        .fails(403, "second_person_required");
}

/// The vault does not take its own time back, or what has ended would live again. A token of now must not be measured on
/// that time: every program would stand outside for the hours that the clock went back.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_reads_its_secret_after_the_clock_was_put_right() {
    const PATH: &str = "/api/v1/app/secrets/erp/db";
    const HOUR: i64 = 3_600_000;
    let w = World::new().await;
    let token = async || {
        let c = w.s.client();
        let r = c.post("/api/v1/auth/machine", &w.machine_sign_in).await;
        let r = r.is(200).json();
        let ends = r["expires_in"].as_i64().unwrap() * 1000;
        let head = format!("Bearer {}", r["token"].as_str().unwrap());
        (w.s.client().with("authorization", &head), ends)
    };
    w.s.clock.advance(12 * HOUR);
    let (wrong, _) = token().await;
    wrong.get(PATH).await.is(200);
    w.s.clock.advance(-12 * HOUR);
    let (right, ends) = token().await;
    right.get(PATH).await.is(200);
    w.s.clock.advance(ends - 1000);
    right.get(PATH).await.is(200);
    w.s.clock.advance(1000);
    right.get(PATH).await.fails(401, "unauthenticated");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_application_reads_its_secret() {
    const PATH: &str = "/api/v1/app/secrets/erp/db";
    let w = World::new().await;
    let r = w.machine.get(PATH).await.is(200);
    assert_eq!(
        r.json(),
        json!({ "name": "erp/db", "version": 1, "values": { "username": "sql-app", "password": VALUE } })
    );
    let tag = r.header("etag").to_owned();
    let used = w.s.audit("secret.use").len();
    // Unchanged: no value, no record.
    let again = w.machine.with("if-none-match", &tag);
    let r = again.get(PATH).await.is(304);
    assert!(r.body.is_empty() && r.header("etag") == tag);
    assert_eq!(w.s.audit("secret.use").len(), used);
    let path = format!("{ALL}/{}/versions", w.secret);
    let next = json!({ "values": { "password": "second" } });
    w.owner.post(&path, &next).await.is(200);
    let r = again.get(PATH).await.is(200).json();
    assert_eq!(
        (&r["version"], &r["values"]["password"]),
        (&json!(2), &json!("second"))
    );
    let r = w
        .machine
        .get(&format!("{PATH}?stage=AWSPREVIOUS"))
        .await
        .is(200);
    assert_eq!(r.json()["version"], 1);
    for path in [
        &format!("{PATH}?stage=NOTHING")[..],
        "/api/v1/app/secrets/erp/none",
        "/api/v1/app/secrets/erp/old2",
    ] {
        w.machine.get(path).await.fails(404, "not_found");
    }
    // Outside its folder: "not found", also with a tag. And a tag opens nothing without the right.
    let mut far = input("crm/db");
    far["values"] = json!({ "password": "other" });
    let id = made(&w.owner, &far).await;
    let guess = w.machine.with("if-none-match", &format!("\"{id}-1\""));
    guess
        .get("/api/v1/app/secrets/crm/db")
        .await
        .fails(404, "not_found");
    let list = (SubjectKind::Machine, w.machine_id.as_str());
    w.s.put_grant(list, "crm", &[Capability::List], None);
    guess
        .get("/api/v1/app/secrets/crm/db")
        .await
        .fails(403, "forbidden");
    // Deleted: also the unchanged one is gone.
    w.owner.delete(&format!("{ALL}/{}", w.secret)).await.is(204);
    let tag = format!("\"{}-2\"", w.secret);
    w.machine
        .with("if-none-match", &tag)
        .get(PATH)
        .await
        .fails(409, "conflict");
}
