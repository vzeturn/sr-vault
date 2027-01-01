//! Requests for access. Cases AR1 to AR8 of docs/tests/sv-server.md.
use crate::people::Person;
use crate::samples::World;
use serde_json::{Value, json};
use sv_core::{Context, KvOp, SecretBytes};

const ASKS: &str = "/api/v1/access-requests";
const GRANTS: &str = "/api/v1/grants";
const SETTING: &str = "/api/v1/settings/access-requests";
const HOUR: i64 = 3_600_000;

fn wanted(folder: &str, hours: u32) -> Value {
    json!({ "folder": folder, "capabilities": ["list", "reveal"], "hours": hours,
        "reason": "month end closing", "ticket": "INC-1042" })
}

async fn asked(p: &Person, folder: &str, hours: u32) -> String {
    let r = p.post(ASKS, &wanted(folder, hours)).await.is(200).json();
    assert_eq!(r["state"], "open");
    r["id"].as_str().unwrap().to_owned()
}

fn decide(id: &str) -> String {
    format!("{ASKS}/{id}/decide")
}

async fn items(p: &Person, path: &str) -> Vec<Value> {
    let r = p.get(path).await.is(200).json();
    r["items"].as_array().unwrap().clone()
}

async fn grants_of(w: &World, login: &str) -> usize {
    let all = items(&w.owner, GRANTS).await;
    all.iter()
        .filter(|g| g["subject_display"].as_str().unwrap().contains(login))
        .count()
}

/// AR1, AR2, AR3, AR4.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_person_gives_the_right_for_a_time() {
    let w = World::new().await;
    let eve = w.s.person("eve").await;
    let id = asked(&eve, "erp", 8).await;
    let yes = json!({ "approve": true, "hours": 4, "note": "agreed" });

    // Nobody without a role, nobody without a fresh code, never longer, never more than asked.
    eve.step_up(&w.s).await;
    eve.post(&decide(&id), &yes).await.fails(403, "forbidden");
    w.admin.step_up(&w.s).await;
    let longer = json!({ "approve": true, "hours": 9 });
    w.admin
        .post(&decide(&id), &longer)
        .await
        .fails(400, "invalid");
    let role = json!({ "approve": true, "system_role": "owner" });
    w.admin
        .post(&decide(&id), &role)
        .await
        .fails(400, "invalid");
    let mut with_role = wanted("erp", 1);
    with_role["system_role"] = json!("owner");
    eve.post(ASKS, &with_role).await.fails(400, "invalid");
    assert_eq!(grants_of(&w, "eve").await, 0);

    // Twice at once: one grant.
    let path = decide(&id);
    let (a, b) = tokio::join!(w.admin.post(&path, &yes), w.admin.post(&path, &yes));
    let mut states = [a.status.as_u16(), b.status.as_u16()];
    states.sort_unstable();
    assert_eq!(states, [200, 409]);
    assert_eq!(grants_of(&w, "eve").await, 1);
    w.admin.post(&path, &yes).await.fails(409, "conflict");
    eve.post(&format!("{ASKS}/{id}/withdraw"), &json!({}))
        .await
        .fails(409, "conflict");

    let mine = items(&eve, ASKS).await;
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0]["state"], "approved");
    assert_eq!(mine[0]["ticket"], "INC-1042");
    let ends = mine[0]["ends_at"].as_i64().unwrap();
    assert_eq!(ends, w.s.now() + 4 * HOUR);
    let all = items(&w.owner, GRANTS).await;
    let grant = all.iter().find(|g| g["id"] == mine[0]["grant_id"]).unwrap();
    assert_eq!(grant["expires_at"], ends);
    assert_eq!(grant["system_role"], Value::Null);
    let audit = serde_json::to_string(&w.s.audit("access.grant")).unwrap();
    assert!(audit.contains("INC-1042") && audit.contains(&id), "{audit}");
}

/// AR2, AR3: own request, a second identity, a machine.
#[tokio::test(flavor = "multi_thread")]
async fn nobody_gives_a_right_to_themselves() {
    let w = World::new().await;
    let yes = json!({ "approve": true });
    let own = asked(&w.admin, "erp", 1).await;
    w.admin.step_up(&w.s).await;
    w.admin
        .post(&decide(&own), &yes)
        .await
        .fails(403, "own_request");
    // The local account and the directory account are not proved to be two people.
    let second = asked(&w.owner, "erp", 1).await;
    w.admin
        .post(&decide(&second), &yes)
        .await
        .fails(403, "persons_not_linked");

    w.owner.step_up(&w.s).await;
    let machine = json!({ "name": "ci", "allowed_cidrs": ["127.0.0.0/8"], "cert_fingerprints": [],
        "token_ttl_secs": 900, "enabled": true });
    let made = w.owner.post("/api/v1/machines", &machine).await;
    let made = made.is(200).json();
    let names = json!({ "role_id": made["credentials"]["role_id"],
        "secret_id": made["credentials"]["secret_id"] });
    let session = w.s.client().post("/api/v1/auth/machine", &names).await;
    let token = session.is(200).json()["token"].as_str().unwrap().to_owned();
    let bearer = format!("Bearer {token}");
    let machine = w.s.client().with("authorization", &bearer);
    let refused = machine.post(ASKS, &wanted("erp", 1)).await.status.as_u16();
    assert!(refused == 401 || refused == 403, "{refused}");
    assert_eq!(items(&w.owner, ASKS).await.len(), 2);
}

/// AR5, AR6, AR7.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_is_checked_and_ends() {
    let w = World::new().await;
    let eve = w.s.person("eve").await;
    let bad = [
        ("hours", json!(0)),
        ("hours", json!(721)),
        ("reason", json!("abc")),
        ("reason", json!("x".repeat(501))),
        ("ticket", json!("t".repeat(61))),
        ("capabilities", json!([])),
        ("folder", json!("../x")),
    ];
    for (field, value) in bad {
        let mut ask = wanted("erp", 1);
        ask[field] = value;
        eve.post(ASKS, &ask).await.fails(400, "invalid");
    }
    // A folder that does not exist answers like one that does.
    let first = asked(&eve, "no-such-folder", 1).await;
    for _ in 1..10 {
        asked(&eve, "erp", 1).await;
    }
    eve.post(ASKS, &wanted("erp", 1))
        .await
        .fails(409, "conflict");

    // Others see only their own; only the requester withdraws.
    assert!(items(&w.bob, ASKS).await.is_empty());
    assert_eq!(items(&w.admin, ASKS).await.len(), 10);
    let withdraw = format!("{ASKS}/{first}/withdraw");
    w.bob
        .post(&withdraw, &json!({}))
        .await
        .fails(404, "not_found");
    eve.post(&withdraw, &json!({})).await.is(200);

    // The ticket: off at first, set by an owner only.
    let on = json!({ "ticket_required": true });
    w.admin.step_up(&w.s).await;
    w.admin.put(SETTING, &on).await.fails(403, "forbidden");
    w.owner.step_up(&w.s).await;
    w.owner.put(SETTING, &on).await.is(200);
    let mut without = wanted("erp", 1);
    without["ticket"] = json!("  ");
    eve.post(ASKS, &without).await.fails(400, "invalid");
    asked(&eve, "erp", 1).await;

    w.s.clock.advance(7 * 24 * HOUR);
    let eve = w.s.new_session("eve", &eve).await;
    assert!(items(&eve, ASKS).await.iter().all(|r| r["state"] != "open"));
    let late = items(&eve, ASKS).await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let admin = w.s.new_session("admin", &w.admin).await;
    admin.step_up(&w.s).await;
    let r = admin
        .post(&decide(&late), &json!({ "approve": true }))
        .await;
    r.fails(409, "conflict");
}

/// AR8: who asks and withdraws again and again does not push what was decided out of the list.
#[tokio::test(flavor = "multi_thread")]
async fn decided_requests_stay_in_the_list() {
    let w = World::new().await;
    for _ in 0..20 {
        let id = asked(&w.bob, "erp", 1).await;
        let path = format!("{ASKS}/{id}/withdraw");
        w.bob.post(&path, &json!({})).await.is(200);
    }
    let more = wanted("erp", 1);
    w.bob.post(ASKS, &more).await.fails(409, "conflict");

    // A full list: the withdrawn ones go first, although they are newer than the decided ones.
    let vault = &w.s.app().vault;
    let rows = vault.kv_list("access_requests", None, 1_000).unwrap();
    let mut old: Value = serde_json::from_slice(rows[0].value.expose()).unwrap();
    old["state"] = json!("refused");
    old["requested_at"] = json!(1);
    let mut ops: Vec<KvOp> = (0..980)
        .map(|n| {
            old["id"] = json!(format!("{n:015}-old"));
            KvOp::Put {
                collection: "access_requests".into(),
                key: format!("{n:015}-old"),
                value: SecretBytes::new(old.to_string().into_bytes()),
                expires_at: None,
                expected: None,
            }
        })
        .collect();
    while !ops.is_empty() {
        let some = ops.split_off(ops.len().saturating_sub(50));
        let ctx = Context::system("test");
        vault.kv_write(&ctx, some, Vec::new()).unwrap();
    }
    w.s.clock.advance(24 * HOUR);
    let bob = w.s.new_session("bob", &w.bob).await;
    asked(&bob, "erp", 1).await;
    let all = vault.kv_list("access_requests", None, 1_001).unwrap();
    assert_eq!(all.len(), 1_000);
    assert_eq!(all.iter().filter(|r| r.key.ends_with("-old")).count(), 980);
}
