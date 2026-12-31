//! `app().now()` ticks twice a second for everything that reads it. Read inside a closure that builds a dialog or a
//! form, it builds that form again with each tick, and what the person typed or ticked is gone.
#![allow(clippy::unwrap_used)]
use std::path::Path;

/// Where the time runs on the screen, looked at one by one: a countdown, an age, a state that ends. How often per file.
/// Anywhere else the clock is read once, with `untrack(|| app().now())`.
const RUNNING: &[(&str, usize)] = &[
    ("pages/backup.rs", 1),
    ("pages/microsoft.rs", 3),
    ("pages/network.rs", 1),
    ("pages/readiness.rs", 1),
    ("shell.rs", 1),
    ("signin.rs", 1),
    ("ui.rs", 1),
];

fn count(folder: &Path, root: &Path, out: &mut Vec<(String, usize)>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            count(&path, root, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let source = std::fs::read_to_string(&path).unwrap();
            let n = source
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .filter(|l| l.contains("app().now()") && !l.contains("untrack(|| app().now())"))
                .count();
            if n > 0 {
                let name = path.strip_prefix(root).unwrap().to_str().unwrap();
                out.push((name.replace('\\', "/"), n));
            }
        }
    }
}

#[test]
fn the_ticking_clock_is_read_only_where_time_runs_on_the_screen() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = vec![];
    count(&root, &root, &mut found);
    found.sort();
    let known: Vec<(String, usize)> = RUNNING.iter().map(|(f, n)| ((*f).to_owned(), *n)).collect();
    assert_eq!(found, known);
}
