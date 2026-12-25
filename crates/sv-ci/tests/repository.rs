//! Rules for the workflows of this repository that are easy to forget.
#![allow(clippy::unwrap_used, clippy::panic)]
use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn workflows() -> Vec<(String, String)> {
    let list: Vec<_> = fs::read_dir(root().join(".github/workflows"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .map(|p| (p.display().to_string(), fs::read_to_string(&p).unwrap()))
        .collect();
    assert!(!list.is_empty());
    list
}

#[test]
fn actions_are_pinned_by_commit() {
    for (file, text) in workflows() {
        for l in text.lines() {
            let Some((_, action)) = l.split_once("uses: ") else {
                continue;
            };
            let commit = action
                .split_once('@')
                .map(|(_, c)| c.split(' ').next().unwrap());
            let pinned =
                commit.is_some_and(|c| c.len() == 40 && c.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(pinned || action.starts_with("./"), "{file}: {action}");
        }
    }
}

#[test]
fn workflows_start_without_rights_and_never_run_foreign_code_with_secrets() {
    for (file, text) in workflows() {
        assert!(
            text.contains("\npermissions: {}\n"),
            "{file}: no 'permissions: {{}}' at the top"
        );
        for bad in [
            "pull_request_target",
            "workflow_run:",
            "secrets: inherit",
            "write-all",
        ] {
            assert!(!text.contains(bad), "{file}: {bad}");
        }
        // A title, a branch or a tag name inside a script would run as part of it; they go through env.
        let mut script = None;
        for l in text.lines() {
            let depth = l.len() - l.trim_start().len();
            if script.is_some_and(|d| depth <= d && !l.trim().is_empty()) {
                script = None;
            }
            if l.trim_start().trim_start_matches("- ").starts_with("run: ") {
                script = Some(depth);
            }
            assert!(script.is_none() || !l.contains("${{"), "{file}: {l}");
        }
    }
}

/// A test that needs docker does not run with "cargo test". It would never run anywhere if nobody added it to the workflow.
#[test]
fn every_container_test_has_its_line_in_the_workflow() {
    let ci = fs::read_to_string(root().join(".github/workflows/ci.yml")).unwrap();
    let mut open = vec![root().join("crates"), root().join("xtask")];
    let mut seen = 0;
    while let Some(p) = open.pop() {
        if p.is_dir() {
            open.extend(fs::read_dir(p).unwrap().map(|e| e.unwrap().path()));
            continue;
        }
        if p.extension().is_none_or(|e| e != "rs") || p.ends_with("tests/repository.rs") {
            continue;
        }
        let marked = fs::read_to_string(&p)
            .unwrap()
            .to_lowercase()
            .contains("#[ignore = \"needs docker");
        let name = p.strip_prefix(root()).unwrap().display().to_string();
        assert!(
            !marked || ci.contains(&name),
            "{name}: no line in the job containers of ci.yml"
        );
        seen += usize::from(marked);
    }
    assert!(seen > 0);
}
