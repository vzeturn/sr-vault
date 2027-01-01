//! The watch over secrets (docs/tests/watch.md): not rotated (NR). No server is reached.
use crate::rotation::login;
use crate::rotation_open::Bench;
use serde_json::{Value, json};
use sv_types::Capability;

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
    let owner = b.s.owner().await;
    let late = owner.get(&list("overdue")).await.is(200).json();
    assert_eq!(names(&late), ["sql/app_month"]);
    let seen = owner.get("/api/v1/dashboard").await.is(200).json();
    assert_eq!(seen["rotation"]["overdue"], 1, "{seen}");
    assert_eq!(seen["rotation"]["automatic"], 1, "{seen}");
}
