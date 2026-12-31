//! The rows of the secret editor. An effect fills them in when the kind changes, and that effect runs again and again.
use leptos::prelude::*;
use sv_ui::rows::Rows;

fn names(rows: Rows) -> Vec<String> {
    rows.list
        .with_untracked(|l| l.iter().map(|r| r.name.get_untracked()).collect())
}

/// Runs like the body of an effect: what the run before made is disposed first.
fn run(effect: &Owner, body: impl FnOnce()) {
    effect.with_cleanup(body);
}

#[test]
fn rows_made_by_an_effect_are_there_when_it_runs_again() {
    let page = Owner::new();
    page.with(|| {
        let rows = Rows::new(["username", "password"]);
        let effect = Owner::new();
        run(&effect, || rows.replace(["connection_string"]));
        run(&effect, || {
            assert!(rows.untouched());
            rows.replace(["api_key"]);
        });
        assert_eq!(names(rows), ["api_key"]);
        run(&effect, || {});
        assert!(!rows.complete());
        rows.list
            .with_untracked(|l| l.iter().for_each(|r| r.value.set("made up".into())));
        assert!(rows.complete());
        assert!(!rows.untouched());
    });
}

#[test]
fn values_are_wiped_when_a_row_goes_and_when_the_editor_closes() {
    let page = Owner::new();
    let (first, second) = page.with(|| {
        let rows = Rows::new(["a"]);
        rows.add("b");
        let all = rows.list.get_untracked();
        all.iter().for_each(|r| r.value.set("made up".into()));
        rows.remove(all[0].n);
        assert_eq!(names(rows), ["b"]);
        (all[0].clone(), all[1].clone())
    });
    assert_eq!(first.value.get_untracked(), "");
    assert_eq!(second.value.get_untracked(), "made up");
    page.cleanup();
    assert_eq!(second.value.get_untracked(), "");
}
