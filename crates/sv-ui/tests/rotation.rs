//! The rotation screens: a sentence per reason code, and only calls that the server has.
#![allow(clippy::unwrap_used)]
use std::collections::BTreeSet;
use std::path::PathBuf;
use sv_types::RotationState;
use sv_ui::i18n::{EN, VI};
use sv_ui::logic::{hour_offset, rotation_again, rotation_reason, shift_hour};
use sv_ui::parts::{Part, released};

#[test]
fn a_reason_code_is_a_sentence() {
    let general = rotation_reason("?");
    let codes = "account_blocked account_disabled account_locked account_not_found account_taken \
        changed_meanwhile clock_differs config denied denied_account interrupted missing_right \
        no_account no_answer no_working_password not_checked not_proven not_ready not_supported \
        password_policy password_rejected privileged_account read_only refused \
        rotation_account_refused rotation_account_stopped rotation_off sign_in_limit store \
        tls_not_offered tls_not_trusted too_recent unreachable busy";
    for code in codes.split_whitespace() {
        let said = rotation_reason(code);
        assert_ne!(said(&VI), general(&VI), "{code}");
        assert_ne!(said(&EN), general(&EN), "{code}");
    }
    // Text kept by an older server, and nothing: the general sentence, never the text itself.
    for other in [
        "",
        "0000052D: password does not meet the policy of 192.0.2.1",
    ] {
        assert_eq!(rotation_reason(other)(&VI), general(&VI));
    }
}

/// "METHOD /path" of every route of the server, each changing part written as "{}".
fn routes() -> BTreeSet<String> {
    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../sv-server/src/routes");
    let mut found = BTreeSet::new();
    for entry in std::fs::read_dir(folder).unwrap() {
        let source = std::fs::read_to_string(entry.unwrap().path()).unwrap_or_default();
        for piece in source.split("Route::").skip(1) {
            let Some((verb, rest)) = piece.split_once('(') else {
                continue;
            };
            let Some(path) = rest.split('"').nth(1) else {
                continue;
            };
            let Some(path) = path.strip_prefix("/api/v1") else {
                continue;
            };
            let parts: Vec<&str> = path
                .split('/')
                .map(|p| if p.starts_with('{') { "{}" } else { p })
                .collect();
            found.insert(format!("{} {}", verb.to_uppercase(), parts.join("/")));
        }
    }
    found
}

#[test]
fn every_rotation_call_has_a_route() {
    assert!(released(Part::Rotation));
    let routes = routes();
    let missing: Vec<String> = sv_ui::calls::CALLS
        .iter()
        .filter(|c| c.part == Some(Part::Rotation))
        .map(|c| format!("{} {}", format!("{:?}", c.verb).to_uppercase(), c.path))
        .filter(|c| !routes.contains(c))
        .collect();
    assert!(missing.is_empty(), "no route for {missing:#?}");
    for path in ["/secrets/{}/rotate", "/services/{}/trial"] {
        let here = sv_ui::calls::CALLS.iter().any(|c| c.path == path);
        assert!(here && routes.contains(&format!("POST {path}")), "{path}");
    }
}

#[test]
fn a_run_that_stands_still_can_be_started_again() {
    use RotationState::{Failed, Idle, Pending, Set, Tested};
    let refused = ["password_rejected", "no_working_password", "sign_in_limit"];
    let others = "account_blocked rotation_account_refused rotation_account_stopped";
    for code in refused {
        assert_eq!(rotation_again(Failed, Some(code), true), (true, true));
        assert_eq!(rotation_again(Failed, Some(code), false), (true, false));
    }
    // A new password does not help here, and nobody is offered one for a code that is not known.
    for code in others.split(' ').chain(["", "?"]) {
        assert_eq!(rotation_again(Failed, Some(code), true), (true, false));
    }
    // The vault goes on alone, but a person need not wait for it. After a good run nothing is offered.
    assert_eq!(rotation_again(Failed, None, true), (true, false));
    assert_eq!(rotation_again(Idle, None, true), (false, false));
    // Never while it runs: a second click would only be refused.
    for state in [Pending, Set, Tested] {
        let shown = rotation_again(state, Some("sign_in_limit"), true);
        assert_eq!(shown, (false, false));
    }
}

#[test]
fn allowed_hours_are_shown_here_and_kept_in_utc() {
    let at = |h, m| [2027, 1, 1, h, m, 0];
    let east = hour_offset(at(9, 0), at(2, 0));
    assert_eq!(
        (east, shift_hour(9, -east), shift_hour(20, east)),
        (7, 2, 3)
    );
    // Another day on the other side of midnight: the same hour of the day.
    let west = hour_offset(at(22, 0), at(3, 0));
    assert_eq!((shift_hour(22, -west), shift_hour(3, west)), (3, 22));
}
