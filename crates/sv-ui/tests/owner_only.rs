//! The list of what only an owner saves, held against the rights of the server.
use std::collections::BTreeSet;
use sv_ui::owner_only::OWNER_ONLY;

const RIGHTS: &str = include_str!("../../../docs/tests/rights.md");

/// Who may send a PUT to this path, as the table says.
fn who(path: &str) -> Option<&'static str> {
    let row = format!("| `PUT /api/v1{path}` | ");
    let rest = RIGHTS.lines().find_map(|l| l.strip_prefix(&row))?;
    rest.split(" | ").next()
}

#[test]
fn what_is_closed_to_an_administrator_is_the_owners_alone() {
    for path in OWNER_ONLY {
        assert_eq!(who(path), Some("owner"), "{path}");
    }
}

/// A form that is missing in the list shows an administrator a button that the server refuses.
#[test]
fn every_form_that_only_an_owner_saves_is_in_the_list() {
    let pages = concat!(env!("CARGO_MANIFEST_DIR"), "/src/pages");
    let mut saved = BTreeSet::new();
    for entry in std::fs::read_dir(pages).into_iter().flatten().flatten() {
        let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
        // The path is the third argument, on a line of its own.
        for line in text.lines() {
            let path = line
                .trim()
                .strip_prefix('"')
                .and_then(|l| l.strip_suffix("\","));
            if let Some(path) = path.filter(|p| p.starts_with('/')) {
                saved.insert(path.to_owned());
            }
        }
    }
    assert!(saved.len() >= OWNER_ONLY.len(), "{saved:?}");
    for path in saved {
        if who(&path) == Some("owner") {
            assert!(OWNER_ONLY.contains(&path.as_str()), "{path}");
        }
    }
}
