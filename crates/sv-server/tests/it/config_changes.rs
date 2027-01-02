//! Changes of the settings. Cases CC1 to CC4 and SP1 to SP5 of docs/tests/sv-server.md.
use crate::people::Person;
use crate::samples::{World, ldap};
use serde_json::{Value, json};
use sv_core::{AuditEvent, Context};
use sv_types::{Outcome, SystemRole};

pub const CHANGES: &str = "/api/v1/config-changes";
pub const WAITING: &str = "/api/v1/config-changes/waiting";
pub const SESSION: &str = "/api/v1/settings/session";
pub const SECOND: &str = "/api/v1/settings/second-person";
pub const BRAND: &str = "/api/v1/settings/brand";
/// A made-up word that must be found nowhere.
const WORD: &str = "zitronenfalter-erfunden";

pub fn session(idle: u16) -> Value {
    json!({ "idle_minutes": idle, "absolute_hours": 10, "step_up_minutes": 30 })
}

pub async fn items(p: &Person, path: &str) -> Vec<Value> {
    let r = p.get(path).await.is(200).json();
    r["items"].as_array().unwrap().clone()
}

pub async fn idle(p: &Person) -> Value {
    p.get(SESSION).await.is(200).json()["idle_minutes"].clone()
}

pub fn restore(change: &Value) -> String {
    format!("{CHANGES}/{}/restore", change["id"].as_str().unwrap())
}

pub fn decide(change: &Value) -> String {
    format!("{WAITING}/{}/decide", change["id"].as_str().unwrap())
}

/// CC1, CC3, CC4.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_is_kept_and_put_back() {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    // A ticket that is too long changes nothing.
    let long = format!("{SESSION}?ticket={}", "9".repeat(61));
    w.owner.put(&long, &session(20)).await.fails(400, "invalid");
    let why = format!("{SESSION}?ticket=CHG-7&reason=longer-breaks");
    w.owner.put(&why, &session(20)).await.is(200);
    w.owner.put(SESSION, &session(25)).await.is(200);
    // The same again is no change.
    w.owner.put(SESSION, &session(25)).await.is(200);

    let all = items(&w.owner, CHANGES).await;
    assert_eq!(all.len(), 2);
    assert_eq!(all[0]["what"], "session");
    assert_eq!(all[0]["before"]["idle_minutes"], "20");
    assert_eq!(all[0]["after"]["idle_minutes"], "25");
    assert_eq!(all[1]["ticket"], "CHG-7");
    assert_eq!(all[1]["reason"], "longer-breaks");
    let audit = serde_json::to_string(&w.s.audit("settings.change")).unwrap();
    assert!(audit.contains(all[0]["id"].as_str().unwrap()), "{audit}");
    w.bob.get(CHANGES).await.fails(403, "forbidden");

    w.owner
        .post(&restore(&all[1]), &json!({}))
        .await
        .fails(409, "conflict");
    assert_eq!(idle(&w.owner).await, 25);
    w.owner.post(&restore(&all[0]), &json!({})).await.is(200);
    assert_eq!(idle(&w.owner).await, 20);
    assert_eq!(items(&w.owner, CHANGES).await.len(), 3);
    // Twice: the setting has changed since.
    w.owner
        .post(&restore(&all[0]), &json!({}))
        .await
        .fails(409, "conflict");
    w.owner
        .post(&format!("{CHANGES}/none/restore"), &json!({}))
        .await
        .fails(404, "not_found");

    // What only an owner saves only an owner puts back.
    let reviews = json!({ "every_days": 30 });
    w.owner
        .put("/api/v1/settings/reviews", &reviews)
        .await
        .is(200);
    let newest = items(&w.owner, CHANGES).await;
    assert_eq!(newest[0]["what"], "reviews");
    w.admin.step_up(&w.s).await;
    w.admin
        .post(&restore(&newest[0]), &json!({}))
        .await
        .fails(403, "forbidden");
}

/// CC1: the look, also back from the delivered one.
#[tokio::test(flavor = "multi_thread")]
async fn the_name_of_the_product_comes_back() {
    let w = World::new().await;
    w.admin.step_up(&w.s).await;
    let now = w.admin.get("/api/v1/brand").await.is(200).json();
    let look =
        json!({ "product_name": "Tresor", "organisation": "Probe", "colours": now["colours"] });
    w.admin.put(BRAND, &look).await.is(200);
    w.admin.delete(BRAND).await.is(200);
    let all = items(&w.admin, CHANGES).await;
    assert_eq!(all.len(), 2);
    assert_eq!(all[0]["what"], "brand");
    w.admin.post(&restore(&all[0]), &json!({})).await.is(200);
    let back = w.admin.get("/api/v1/brand").await.is(200).json();
    assert_eq!(back["product_name"], "Tresor");
}

/// CC2.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_is_in_no_record() {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let mut body = ldap();
    body["bind_password"] = json!(WORD);
    w.owner.put("/api/v1/settings/ldap", &body).await.is(200);
    let all = items(&w.owner, CHANGES).await;
    assert_eq!(all[0]["what"], "ldap");
    assert_eq!(all[0]["after"]["bind_password"], "changed");
    assert!(!serde_json::to_string(&all).unwrap().contains(WORD));
    let rows = w.s.app().vault.kv_list("config_changes", None, 10).unwrap();
    assert_eq!(rows.len(), 1);
    for row in rows {
        let stored = String::from_utf8_lossy(row.value.expose()).into_owned();
        assert!(!stored.contains(WORD));
    }
    let audit = serde_json::to_string(&w.s.audit("settings.change")).unwrap();
    assert!(!audit.contains(WORD));

    // CC3: a password that was replaced is not known any more, so the old setting is not put back.
    body["bind_password"] = json!("nachtigall-erfunden");
    w.owner.put("/api/v1/settings/ldap", &body).await.is(200);
    let all = items(&w.owner, CHANGES).await;
    w.owner
        .post(&restore(&all[0]), &json!({}))
        .await
        .fails(409, "conflict");
}

/// CC10
#[tokio::test(flavor = "multi_thread")]
async fn the_server_for_the_copies_outside_waits_too() {
    const OUTSIDE: &str = "/api/v1/outside";
    const CHECK: &str = "/api/v1/directory-check";
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let mut body = crate::outside::target("files.example.test", "in");
    body["password"] = json!(WORD);
    w.owner.put(OUTSIDE, &body).await.is(200);
    let all = items(&w.owner, CHANGES).await;
    assert_eq!(all[0]["what"], "outside");
    assert_eq!(all[0]["after"]["host"], "\"files.example.test\"");
    assert_eq!(all[0]["after"]["password"], "changed");
    assert!(!serde_json::to_string(&all).unwrap().contains(WORD));

    let eve = w.s.person("eve").await;
    w.s.give_role(&eve, SystemRole::Owner);
    w.admin.step_up(&w.s).await;
    let on = json!({ "required": true });
    w.owner.put(SECOND, &on).await.is(200);
    eve.step_up(&w.s).await;
    body["host"] = json!("other.example.test");
    let held = eve.put(OUTSIDE, &body).await.is(202);
    assert!(!held.text().contains(WORD));
    let held = held.json();
    let host = async || {
        let now = eve.get(OUTSIDE).await.is(200).json();
        now["settings"]["host"].clone()
    };
    assert_eq!(host().await, "files.example.test");
    let yes = json!({ "approve": true });
    w.admin.post(&decide(&held), &yes).await.is(200);
    assert_eq!(host().await, "other.example.test");

    let hours = async || eve.get(CHECK).await.is(200).json()["settings"]["hours"].clone();
    let held = eve.put(CHECK, &json!({ "hours": 0 })).await.is(202).json();
    assert_eq!(hours().await, 4);
    w.admin.post(&decide(&held), &yes).await.is(200);
    assert_eq!(hours().await, 0);
}

/// SP1 to SP5.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_person_approves_a_change() {
    let w = World::new().await;
    let on = json!({ "required": true });
    let off = json!({ "required": false });
    let yes = json!({ "approve": true });
    w.owner.step_up(&w.s).await;
    // The two accounts of the world are not known to be of two people.
    w.owner.put(SECOND, &on).await.fails(409, "conflict");
    let eve = w.s.person("eve").await;
    w.s.give_role(&eve, SystemRole::Owner);
    w.admin.step_up(&w.s).await;
    w.admin.put(SECOND, &on).await.fails(403, "forbidden");
    w.owner.put(SECOND, &on).await.is(200);
    eve.step_up(&w.s).await;
    let before = idle(&eve).await;

    // The owner is not excepted; nothing is changed before the decision.
    let held = eve.put(SESSION, &session(21)).await.is(202).json();
    assert_eq!(idle(&eve).await, before);
    assert_eq!(items(&w.admin, WAITING).await.len(), 1);
    // The number in the menu counts it for the one who may decide, not for the one who asked.
    for (who, number) in [(&w.admin, 1), (&eve, 0)] {
        let seen = who.get("/api/v1/dashboard").await.is(200).json();
        assert_eq!(seen["approvals_waiting"], number);
    }
    eve.post(&decide(&held), &yes)
        .await
        .fails(403, "own_request");
    w.owner
        .post(&decide(&held), &yes)
        .await
        .fails(403, "persons_not_linked");
    w.bob.post(&decide(&held), &yes).await.is(403);
    let path = decide(&held);
    let (a, b) = tokio::join!(w.admin.post(&path, &yes), w.admin.post(&path, &yes));
    let mut states = [a.status.as_u16(), b.status.as_u16()];
    states.sort_unstable();
    assert_eq!(states, [200, 409]);
    assert_eq!(idle(&eve).await, 21);
    let all = items(&eve, CHANGES).await;
    assert_eq!(all[0]["who_id"], eve.id);
    assert!(all[0]["approved_by"].is_string());

    // Asked before another change was applied: refused.
    let old = eve.put(SESSION, &session(22)).await.is(202).json();
    let newer = eve.put(SESSION, &session(23)).await.is(202).json();
    w.admin.post(&decide(&newer), &yes).await.is(200);
    w.admin
        .post(&decide(&old), &yes)
        .await
        .fails(409, "conflict");
    assert_eq!(idle(&eve).await, 23);
    w.admin
        .post(&decide(&old), &json!({ "approve": false }))
        .await
        .is(200);

    // Putting back waits too.
    let all = items(&eve, CHANGES).await;
    let back = eve.post(&restore(&all[0]), &json!({})).await.is(202).json();
    assert_eq!(idle(&eve).await, 23);
    w.admin.post(&decide(&back), &yes).await.is(200);
    assert_eq!(idle(&eve).await, 21);

    // SP4: a change nobody decided ends after 7 days.
    let late = eve.put(SESSION, &session(24)).await.is(202).json();
    w.s.clock.advance(7 * 24 * 3_600_000);
    let eve = w.s.new_session("eve", &eve).await;
    let admin = w.s.new_session("admin", &w.admin).await;
    eve.step_up(&w.s).await;
    admin.step_up(&w.s).await;
    assert!(items(&admin, WAITING).await.is_empty());
    admin
        .post(&decide(&late), &yes)
        .await
        .fails(409, "conflict");

    // The switch does not go off by one person.
    let held = eve.put(SECOND, &off).await.is(202).json();
    assert_eq!(eve.get(SECOND).await.is(200).json()["required"], true);
    admin.post(&decide(&held), &yes).await.is(200);
    assert_eq!(eve.get(SECOND).await.is(200).json()["required"], false);
    assert!(items(&eve, WAITING).await.is_empty());
}

/// CC9: the restore drill, the time the audit is kept and the numbers for a monitoring system.
#[tokio::test(flavor = "multi_thread")]
async fn no_setting_goes_past_the_second_person() {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let eve = w.s.person("eve").await;
    w.s.give_role(&eve, SystemRole::Owner);
    w.owner
        .put(SECOND, &json!({ "required": true }))
        .await
        .is(200);
    eve.step_up(&w.s).await;
    w.admin.step_up(&w.s).await;
    for (what, path, body) in [
        (
            "drill",
            "/api/v1/settings/drill",
            json!({ "every_days": 180 }),
        ),
        (
            "retention",
            "/api/v1/settings/audit",
            json!({ "days": 900 }),
        ),
        (
            "metrics",
            "/api/v1/settings/metrics",
            json!({ "enabled": true, "networks": ["192.0.2.0/24"] }),
        ),
    ] {
        let field = body.as_object().unwrap().keys().next().unwrap().clone();
        let held = eve.put(path, &body).await.is(202).json();
        assert!(items(&eve, CHANGES).await.iter().all(|c| c["what"] != what));
        w.admin
            .post(&decide(&held), &json!({ "approve": true }))
            .await
            .is(200);
        let all = items(&eve, CHANGES).await;
        assert_eq!(all[0]["what"], what);
        let (before, after) = (&all[0]["before"][&field], &all[0]["after"][&field]);
        assert_ne!(before, after, "{what}");
        assert_eq!(after.as_str().unwrap(), body[&field].to_string(), "{what}");
    }
}

/// SP5, AR7: when nobody can read what was set, the strict choice counts.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_switch_counts_as_on() {
    let w = World::new().await;
    for name in ["second_person", "access_requests"] {
        let broken = json!({ "required": 7, "ticket_required": 7 });
        let event = AuditEvent::new("settings.change", Outcome::Success);
        let ctx = Context::system("test");
        sv_server::settings::put(&w.s.app().vault, &ctx, name, &broken, event).unwrap();
    }
    w.admin.step_up(&w.s).await;
    w.admin.put(SESSION, &session(40)).await.is(202);
    let without = json!({ "folder": "erp", "capabilities": ["list"], "hours": 1,
        "reason": "made-up work" });
    w.bob
        .post("/api/v1/access-requests", &without)
        .await
        .fails(400, "invalid");
}
