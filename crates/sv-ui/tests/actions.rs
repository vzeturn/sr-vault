//! Every action that the server can write into the audit log has words of its own, in both languages.
#![allow(clippy::unwrap_used)]
use std::collections::BTreeSet;
use std::path::Path;
use sv_ui::actions::words;

/// The first part of every action.
const AREAS: [&str; 30] = [
    "access",
    "account",
    "appliance",
    "approval",
    "audit",
    "auth",
    "aws",
    "backup",
    "collection",
    "credential",
    "directory",
    "grant",
    "http",
    "machine",
    "metrics",
    "notice",
    "outside",
    "person",
    "recovery",
    "review",
    "rotation",
    "secret",
    "service",
    "sessions",
    "settings",
    "setup",
    "store",
    "tls",
    "vault",
    "watch",
];
/// Looks like an action and is none: files, and names that the evidence package compares with.
const NO_ACTION: [&str; 4] = ["json", "csv", "db", "redb"];

fn read(folder: &Path, out: &mut BTreeSet<String>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if path.is_dir() {
            read(&path, out);
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            let text = std::fs::read_to_string(&path).unwrap();
            let code: String = text
                .split("#[cfg(test)]")
                .next()
                .unwrap()
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .flat_map(|l| [l, "\n"])
                .collect();
            out.extend(code.split('"').filter(|s| action(s)).map(str::to_owned));
        }
    }
}

fn action(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() > 1
        && AREAS.contains(&parts[0])
        && !parts.iter().any(|p| NO_ACTION.contains(p))
        && parts.iter().all(|p| {
            !p.is_empty()
                && !p.ends_with('_')
                && p.chars().all(|c| c.is_ascii_lowercase() || c == '_')
        })
}

#[test]
fn every_action_of_the_server_has_words() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut all = BTreeSet::new();
    for part in ["sv-server", "sv-core"] {
        read(&crates.join(part).join("src"), &mut all);
    }
    assert!(all.len() > 120, "only {} actions found", all.len());
    let dumb: Vec<&String> = all.iter().filter(|a| words(a).is_none()).collect();
    assert!(dumb.is_empty(), "no words for {dumb:?}");
}
