//! The periodic review of the access rights. Cases RV1 to RV6 of docs/tests/sv-server.md.
use crate::samples::World;
use serde_json::{Value, json};
use sv_types::{Capability, SystemRole};

const REVIEWS: &str = "/api/v1/reviews";
const GRANTS: &str = "/api/v1/grants";

fn line<'a>(r: &'a Value, grant: &str) -> &'a Value {
    let lines = r["lines"].as_array().unwrap();
    lines.iter().find(|l| l["grant"]["id"] == grant).unwrap()
}

async fn begun(w: &World) -> (Value, String) {
    w.owner.step_up(&w.s).await;
    let body = json!({ "title": "Q1", "days": 14 });
    let r = w.owner.post(REVIEWS, &body).await.is(200).json();
    let path = format!("{REVIEWS}/{}", r["id"].as_str().unwrap());
    (r, path)
}

fn answer(grant: &str, keep: bool) -> Value {
    json!({ "grant_id": grant, "answer": if keep { "keep" } else { "remove" }, "note": "=1+1" })
}

/// RV1, RV2, RV5, RV6.
#[tokio::test(flavor = "multi_thread")]
async fn a_review_of_every_right() {
    let w = World::new().await;
    let eve = w.s.person("eve").await;
    let old = w.s.give(&eve, "erp", &[Capability::List]);
    let bob_reads = format!("{GRANTS}/{}", old.id);

    w.admin.step_up(&w.s).await;
    let start = json!({ "title": "Q1", "days": 14 });
    w.admin.post(REVIEWS, &start).await.fails(403, "forbidden");
    w.owner.step_up(&w.s).await;
    let every = json!({ "every_days": 90 });
    let set = "/api/v1/settings/reviews";
    w.admin.put(set, &every).await.fails(403, "forbidden");
    w.owner
        .put(set, &json!({ "every_days": 3 }))
        .await
        .fails(400, "invalid");
    w.owner.put(set, &every).await.is(200);
    // Never reviewed: due now, and the first page says it.
    let codes = async || {
        let d = w.owner.get("/api/v1/dashboard").await.is(200).json();
        d["warnings"].to_string().contains("review_due")
    };
    assert!(codes().await);

    let (r, path) = begun(&w).await;
    let grants = w.owner.get(GRANTS).await.is(200).json();
    let grants = grants["items"].as_array().unwrap().clone();
    assert_eq!(r["lines"].as_array().unwrap().len(), grants.len());
    assert!(!codes().await, "one is under way");
    w.owner.post(REVIEWS, &start).await.fails(409, "conflict");

    let decide = format!("{path}/decide");
    let finish = format!("{path}/finish");
    w.admin
        .post(&decide, &answer(&old.id, false))
        .await
        .fails(403, "forbidden");
    w.owner
        .post(&finish, &json!({}))
        .await
        .fails(409, "conflict");
    let r = w
        .owner
        .post(&decide, &answer(&old.id, false))
        .await
        .is(200)
        .json();
    assert_eq!(line(&r, &old.id)["answer"], "remove");
    w.owner.delete(&bob_reads).await.fails(404, "not_found");
    w.owner
        .post(&decide, &answer(&old.id, true))
        .await
        .fails(409, "conflict");
    for g in &grants {
        let id = g["id"].as_str().unwrap();
        if id != old.id {
            w.owner.post(&decide, &answer(id, true)).await.is(200);
        }
    }
    let r = w.owner.post(&finish, &json!({})).await.is(200).json();
    assert!(r["finished_at"].is_number());
    w.owner
        .post(&decide, &answer(&old.id, true))
        .await
        .fails(409, "conflict");

    let all = w.admin.get(REVIEWS).await.is(200).json();
    assert_eq!(all["items"][0]["removed"], 1);
    assert_eq!(all["items"][0]["open"], 0);
    let end = r["finished_at"].as_i64().unwrap();
    assert_eq!(all["next_due"], end + 90 * 86_400_000);
    let table = w.admin.get(&format!("{path}/file")).await.is(200).text();
    assert_eq!(table.lines().count(), grants.len() + 1);
    assert!(table.contains("\"'=1+1\""), "no formula in the table");
    assert!(!table.contains(",\"=1+1"));
    for action in ["review.start", "review.decide", "review.finish"] {
        assert!(!w.s.audit(action).is_empty(), "{action}");
    }
}

/// RV3. With another owner nobody decides about a right of their own; alone it works and is marked.
#[tokio::test(flavor = "multi_thread")]
async fn nobody_reviews_a_right_of_their_own() {
    let w = World::new().await;
    let (r, path) = begun(&w).await;
    let decide = format!("{path}/decide");
    let lines = r["lines"].as_array().unwrap();
    let mine: Vec<&str> = lines
        .iter()
        .filter(|l| l["grant"]["subject"] == w.owner.id)
        .map(|l| l["grant"]["id"].as_str().unwrap())
        .collect();
    assert!(mine.len() >= 2);
    let r = w
        .owner
        .post(&decide, &answer(mine[0], true))
        .await
        .is(200)
        .json();
    assert_eq!(line(&r, mine[0])["own"], true);
    let eve = w.s.person("eve").await;
    w.s.give_role(&eve, SystemRole::Owner);
    w.owner.step_up(&w.s).await;
    for keep in [true, false] {
        let reply = w.owner.post(&decide, &answer(mine[1], keep)).await;
        reply.fails(409, "conflict");
    }
    let r = w.owner.get(&path).await.is(200).json();
    assert!(line(&r, mine[1])["answer"].is_null());
}

/// RV4. A right that became another one since the page was read is asked again, also after "keep".
#[tokio::test(flavor = "multi_thread")]
async fn a_changed_right_is_asked_again() {
    let w = World::new().await;
    let eve = w.s.person("eve").await;
    let g = w.s.give(&eve, "erp", &[Capability::List]);
    let (r, path) = begun(&w).await;
    let decide = format!("{path}/decide");
    let more = json!({ "subject_kind": "user", "subject": eve.id, "subject_display": "", "folder": "erp",
        "capabilities": ["list", "reveal"], "system_role": null, "expires_at": null });
    let grant = format!("{GRANTS}/{}", g.id);
    w.owner.put(&grant, &more).await.is(200);
    w.owner
        .post(&decide, &answer(&g.id, true))
        .await
        .fails(409, "conflict");
    let now = w.owner.get(&path).await.is(200).json();
    let shown = &line(&now, &g.id)["grant"]["capabilities"];
    assert_eq!(*shown, json!(["list", "reveal"]));
    for l in r["lines"].as_array().unwrap() {
        let id = l["grant"]["id"].as_str().unwrap();
        w.owner.post(&decide, &answer(id, true)).await.is(200);
    }
    let less = json!({ "subject_kind": "user", "subject": eve.id, "subject_display": "", "folder": "erp",
        "capabilities": ["reveal"], "system_role": null, "expires_at": null });
    w.owner.put(&grant, &less).await.is(200);
    let finish = format!("{path}/finish");
    w.owner
        .post(&finish, &json!({}))
        .await
        .fails(409, "conflict");
    w.owner.delete(&grant).await;
    w.owner.post(&finish, &json!({})).await.is(200);
}
