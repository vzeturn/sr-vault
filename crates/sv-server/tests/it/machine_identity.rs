//! Cases MI1 to MI3 of docs/tests/sv-server.md, over real TLS.
use super::support::Server;
use crate::samples::World;
use serde_json::{Value, json};

const MACHINES: &str = "/api/v1/machines";
const SIGN_IN: &str = "/api/v1/auth/machine";

fn machine(name: &str, more: Value) -> Value {
    let mut new = json!({ "name": name, "allowed_cidrs": ["127.0.0.0/8"], "cert_fingerprints": [],
        "token_ttl_secs": 900, "enabled": true });
    for (k, v) in more.as_object().unwrap() {
        new[k] = v.clone();
    }
    new
}

async fn made(w: &World, name: &str, more: Value) -> (String, Value) {
    let new = w.owner.post(MACHINES, &machine(name, more)).await;
    let new = new.is(200).json();
    let id = new["machine"]["id"].as_str().unwrap().to_owned();
    (id, new["credentials"].clone())
}

fn names(role: &Value, secret: &Value) -> Value {
    json!({ "role_id": role, "secret_id": secret })
}

async fn sign_in(s: &Server, role: &Value, secret: &Value) -> super::support::Reply {
    s.client().post(SIGN_IN, &names(role, secret)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_new_secret_of_a_machine_is_guarded() {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let (id, c) = made(&w, "ci", json!({ "secret_max_uses": 3 })).await;
    let path = format!("{MACHINES}/{id}/secret");
    let body = json!({ "overlap_hours": 1 });
    w.bob.post(&path, &body).await.fails(403, "forbidden");
    w.s.client()
        .post(&path, &body)
        .await
        .fails(401, "unauthenticated");
    let no_token = w.owner.client.without("x-csrf-token");
    no_token.post(&path, &body).await.fails(403, "csrf");
    w.s.clock.advance(11 * 60_000);
    w.owner
        .post(&path, &body)
        .await
        .fails(403, "step_up_required");
    w.owner.step_up(&w.s).await;
    let too_long = json!({ "overlap_hours": 25 });
    w.owner.post(&path, &too_long).await.fails(400, "invalid");
    sign_in(&w.s, &c["role_id"], &c["secret_id"]).await.is(200);

    let new = w.owner.post(&path, &body).await.is(200).json();
    assert_eq!(new["role_id"], c["role_id"]);
    assert!(new["previous_until"].as_i64().is_some());
    sign_in(&w.s, &c["role_id"], &c["secret_id"]).await.is(200);
    for _ in 0..3 {
        sign_in(&w.s, &c["role_id"], &new["secret_id"])
            .await
            .is(200);
    }
    let list = w.owner.get(MACHINES).await.is(200).json();
    let seen = &list["items"][0];
    assert_eq!(seen["secret_max_uses"], 3);
    assert_eq!(seen["secret_uses"], 3);
    assert_eq!(seen["secret_days"], 90);
    assert!(seen["secret_expires_at"].as_i64().is_some());
    // Past the limit: the same answer as a wrong secret, the reason only in the audit.
    sign_in(&w.s, &c["role_id"], &new["secret_id"])
        .await
        .fails(401, "bad_credentials");
    let audit = serde_json::to_string(&w.s.audit("auth.machine")).unwrap();
    assert!(audit.contains("secret_used_up"), "{audit}");
    assert!(!audit.contains(new["secret_id"].as_str().unwrap()));
}
