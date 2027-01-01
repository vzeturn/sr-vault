//! Tags, version labels and deletion on the secret page.
use sv_ui::api::Verb;
use sv_ui::calls::allowed;
use sv_ui::secret_logic::{WAIT_DAYS, list_query, own_label, purge_day, wait_days};

#[test]
fn only_own_labels_can_be_removed() {
    assert!(own_label("blue"));
    assert!(own_label("release-1"));
    for stage in ["AWSCURRENT", "AWSPENDING", "AWSPREVIOUS", "AWSother"] {
        assert!(!own_label(stage), "{stage}");
    }
}

#[test]
fn the_waiting_time_is_seven_to_thirty_days() {
    assert_eq!(WAIT_DAYS, 7..=30);
    assert_eq!(wait_days("7"), 7);
    assert_eq!(wait_days("30"), 30);
    for odd in ["", "6", "31", "-1", "many"] {
        assert_eq!(wait_days(odd), 30, "{odd}");
    }
    assert_eq!(purge_day(1_000, 7), 1_000 + 7 * 86_400_000);
    assert_eq!(purge_day(i64::MAX, 30), i64::MAX);
}

#[test]
fn the_filters_reach_the_list_call() {
    assert_eq!(list_query(&[], "", "", false), "");
    assert_eq!(
        list_query(&[("q", "a")], " env=prod ", "old mail", true),
        "?q=a&tag=env%3Dprod&words=old%20mail&deleted=true"
    );
}

#[test]
fn the_new_calls_are_allowed() {
    for path in [
        "/secrets/s1/versions/2/current",
        "/secrets/s1/versions/2/labels",
        "/secrets/s1/restore",
    ] {
        assert!(allowed(Verb::Post, path), "{path}");
        assert!(!allowed(Verb::Put, path), "{path}");
    }
}
