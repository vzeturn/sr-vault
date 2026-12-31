//! The part that is left out must never be one that the change touches.
#![allow(clippy::unwrap_used)]
use super::changed::{Member, Part, only_version, part, select};
use std::collections::{BTreeMap, BTreeSet};

fn members() -> BTreeMap<String, Member> {
    let one = |name: &str, needs: &[&str], sources: &str| {
        let member = Member {
            folder: format!("crates/{name}/"),
            needs: needs.iter().map(|n| (*n).to_owned()).collect(),
            sources: sources.to_owned(),
        };
        (name.to_owned(), member)
    };
    BTreeMap::from([
        one("sv-types", &[], ""),
        one("sv-core", &["sv-types"], ""),
        one(
            "sv-server",
            &["sv-core"],
            "include_str!(\"docs/tests/rights.md\")",
        ),
        one("sv-ui", &["sv-types"], "read(\"../sv-server/src\")"),
        one("sv-ci", &[], ""),
    ])
}

fn touched(files: &[&str]) -> Part {
    let files: Vec<String> = files.iter().map(|f| (*f).to_owned()).collect();
    select(&files, &members(), false)
}

fn crates(names: &[&str]) -> Part {
    Part::Crates(names.iter().map(|n| (*n).to_owned()).collect())
}

#[test]
fn a_crate_brings_all_that_build_on_it_or_read_it() {
    assert_eq!(touched(&["crates/sv-ui/src/ui.rs"]), crates(&["sv-ui"]));
    // sv-ui does not depend on the server, its test reads the sources.
    let server = touched(&["crates/sv-server/src/main.rs"]);
    assert_eq!(server, crates(&["sv-server", "sv-ui"]));
    let types = touched(&["crates/sv-types/src/lib.rs"]);
    assert_eq!(
        types,
        crates(&["sv-core", "sv-server", "sv-types", "sv-ui"])
    );
}

#[test]
fn a_page_counts_for_the_crates_that_read_it() {
    let rights = touched(&["docs/tests/rights.md"]);
    assert_eq!(rights, crates(&["sv-server", "sv-ui"]));
    assert_eq!(touched(&["docs/manual/other.md"]), crates(&[]));
    assert_eq!(touched(&[".github/workflows/x.yml"]), crates(&["sv-ci"]));
}

#[test]
fn a_shared_or_unknown_file_means_everything() {
    for f in [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        ".cargo/config.toml",
        ".github/workflows/ci.yml",
        "crates/sv-ci/src/changed.rs",
        "crates/gone/src/lib.rs",
    ] {
        let part = touched(&["docs/a.md", f]);
        assert!(matches!(part, Part::Everything(_)), "{f}: {part:?}");
    }
}

#[test]
fn a_new_version_alone_is_not_a_new_library() {
    let toml = "[workspace.package]\nversion = \"1.2.3\"\n";
    let next = toml.replace("1.2.3", "1.2.4");
    let lock = "name = \"sv-core\"\nversion = \"1.2.3\"\nname = \"tokio\"\nversion = \"1.50.0\"\n";
    let lock_next = lock.replace("1.2.3", "1.2.4");
    assert!(only_version([toml, lock], [&next, &lock_next]));
    let library = lock_next.replace("1.50.0", "1.51.0");
    assert!(!only_version([toml, lock], [&next, &library]));
    assert!(!only_version(["", lock], ["", lock]));
    let both = ["Cargo.toml".to_owned(), "Cargo.lock".to_owned()];
    assert_eq!(
        select(&both, &members(), true),
        Part::Crates(BTreeSet::new())
    );
}

#[test]
fn a_base_that_is_not_there_means_everything() {
    for base in [
        "",
        "0000000000000000000000000000000000000000",
        "--help",
        "everything",
    ] {
        let got = part(&crate::root(), base).unwrap();
        assert!(matches!(got, Part::Everything(_)), "{base:?}: {got:?}");
    }
    // Nothing changed since now; this also reads the real workspace.
    assert_eq!(part(&crate::root(), "HEAD").unwrap(), crates(&[]));
}
