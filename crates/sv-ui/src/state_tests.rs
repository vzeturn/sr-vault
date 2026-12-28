//! What was typed in the first steps is not kept longer than the steps (docs/tests/sv-ui.md, 133 to 136).
use super::*;
use any_spawner::{CustomExecutor, Executor, PinnedFuture, PinnedLocalFuture};
use std::path::Path;

/// The calls to the server are not made: only what the page does at once is looked at.
struct Nothing;
impl CustomExecutor for Nothing {
    fn spawn(&self, _: PinnedFuture<()>) {}
    fn spawn_local(&self, _: PinnedLocalFuture<()>) {}
    fn poll_local(&self) {}
}

fn status(initialised: bool, sealed: bool, setup_open: bool, recovery: Option<&str>) -> Status {
    Status {
        initialised,
        sealed,
        version: "1.0.0".into(),
        shares_needed: 3,
        shares_given: 0,
        auto_unseal: false,
        time: 0,
        recovery: recovery.map(Into::into),
        setup_open,
    }
}

/// A page in the middle of the first steps that holds the setup code and the password.
fn page() -> App {
    let _ = Executor::init_custom_executor(Nothing);
    let app = App::new();
    app.learned(status(true, false, true, None));
    guide::hold_code("MADE-UP-SETUP-CODE");
    guide::hold_owner("owner", "made-up password 1");
    assert!(holds());
    app
}

/// The code or the password: one of the two is enough.
fn holds() -> bool {
    !guide::held_code().is_empty() || guide::held_owner().is_some()
}

#[test]
fn what_was_typed_goes_as_soon_as_the_first_steps_are_over() {
    for (what, now, kept) in [
        ("a step later", status(true, false, true, None), true),
        (
            "the restart of step 4",
            status(true, true, true, None),
            true,
        ),
        (
            "finished elsewhere",
            status(true, false, false, None),
            false,
        ),
        (
            "finished and sealed",
            status(true, true, false, None),
            false,
        ),
        (
            "restored elsewhere, waits for its recovery",
            status(true, false, true, Some("restored")),
            false,
        ),
        (
            "started again elsewhere",
            status(false, false, true, None),
            false,
        ),
    ] {
        let page = page();
        page.learned(now);
        assert_eq!(holds(), kept, "{what}");
        guide::forget();
    }
}

#[test]
fn before_the_vault_is_made_what_was_typed_stays() {
    let app = App::new();
    for before in [false, true] {
        if before {
            app.learned(status(false, false, true, None));
        }
        guide::hold_code("MADE-UP-SETUP-CODE");
        app.learned(status(false, false, true, None));
        assert!(holds());
        app.learned(status(true, false, true, None));
        assert!(holds());
        app.status.set(None);
    }
}

#[test]
fn what_was_typed_goes_when_another_vault_comes() {
    for why in [Away::StartAgain, Away::Restore] {
        page().server_leaves(why);
        assert!(!holds(), "{why:?}");
    }
    for (code, kept) in [
        ("restarting", false),
        ("sealed", true),
        ("offline", true),
        ("bad_setup_code", true),
    ] {
        page().saw_failure(&Fail::new(code));
        assert_eq!(holds(), kept, "{code}");
        guide::forget();
    }
}

/// A new place that takes the status past `learned` would keep the password.
#[test]
fn the_status_is_taken_in_one_place_only() {
    fn look(dir: &Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                look(&path, found);
            } else if path.file_name().is_some_and(|n| n != "state_tests.rs") {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                let sets = text.matches(".status.set(Some").count()
                    + text.matches(".status.update(").count();
                found.extend(vec![path.display().to_string(); sets]);
            }
        }
    }
    let mut found = vec![];
    look(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut found,
    );
    assert!(
        found.len() == 1 && found[0].ends_with("state.rs"),
        "{found:?}"
    );
}
