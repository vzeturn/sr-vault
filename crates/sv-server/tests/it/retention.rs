//! How long audit records are kept online. Case V11 of docs/tests/sv-server.md.
use crate::samples::World;
use serde_json::json;
use sv_core::Context;

const SETTING: &str = "/api/v1/settings/audit";
const DASHBOARD: &str = "/api/v1/dashboard";

fn records(w: &World) -> usize {
    let all =
        w.s.app()
            .vault
            .audit_since(&Context::system("test"), 0, 10_000);
    all.unwrap().len()
}

async fn warned(w: &World) -> bool {
    let seen = w.owner.get(DASHBOARD).await.is(200).json();
    let all = seen["warnings"].as_array().unwrap();
    all.iter().any(|x| x["code"] == "retention_disk")
}

#[tokio::test]
async fn records_are_kept_seven_years_unless_an_owner_says_otherwise_and_none_is_removed() {
    let w = World::new().await;
    assert_eq!(w.owner.get(SETTING).await.is(200).json()["days"], 2555);
    // Later than the second factor of the sign-in counts for.
    w.s.clock.advance(6 * 60_000);
    w.owner
        .put(SETTING, &json!({ "days": 400 }))
        .await
        .fails(403, "step_up_required");
    w.admin.step_up(&w.s).await;
    w.admin.get(SETTING).await.fails(403, "forbidden");
    w.admin
        .put(SETTING, &json!({ "days": 400 }))
        .await
        .fails(403, "forbidden");
    w.bob.get(SETTING).await.fails(403, "forbidden");
    let anonymous = w.s.client().get(SETTING).await;
    assert!(anonymous.status == 401 || anonymous.status == 403);
    w.owner.step_up(&w.s).await;
    for days in [0, 399, 3651, u32::MAX] {
        w.owner
            .put(SETTING, &json!({ "days": days }))
            .await
            .fails(400, "invalid");
    }
    assert!(w.owner.put(SETTING, &json!({ "days": -1 })).await.status == 400);
    assert!(w.owner.put(SETTING, &json!({})).await.status == 400);
    let before = records(&w);
    for days in [3650, 400, 400] {
        w.owner.put(SETTING, &json!({ "days": days })).await.is(200);
        assert_eq!(w.owner.get(SETTING).await.is(200).json()["days"], days);
    }
    assert!(records(&w) >= before + 3);
    assert!(!warned(&w).await);
}

#[tokio::test]
async fn a_disk_that_will_not_hold_the_records_is_a_warning() {
    // A reserve larger than any disk: nothing is left for the records.
    let w = World::with(|c| c.disk_reserve_mib = 1 << 40).await;
    let before = records(&w);
    assert!(warned(&w).await);
    assert!(records(&w) >= before);
}
