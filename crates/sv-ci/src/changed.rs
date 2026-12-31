//! Which crates a change touches, and the checks of those crates only. Every doubt means the whole workspace.
use crate::run::{git, line, output};
use crate::{Res, root};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::time::Instant;

/// A change here can change the result of any crate.
const SHARED: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/",
    "clippy.toml",
    ".clippy.toml",
    "rustfmt.toml",
    ".rustfmt.toml",
    ".github/workflows/ci.yml",
    "crates/sv-ci/src/changed.rs",
];
/// Its tests search the whole repository, apart from docs/ and .github/, for the drivers that no product may hold.
const READS_ALL: &str = "sv-samples";
const UI: &str = "sv-ui";

#[derive(Debug, PartialEq, Eq)]
pub enum Part {
    /// With the reason.
    Everything(String),
    Crates(BTreeSet<String>),
}

pub struct Member {
    /// Folder from the root, with a slash at the end.
    pub folder: String,
    pub needs: BTreeSet<String>,
    /// All Rust sources in one text: a test may read a file of another crate or of docs/.
    pub sources: String,
}

/// The crates for these files. `version_only`: the shared manifests differ in nothing but the version of the release.
pub fn select(files: &[String], members: &BTreeMap<String, Member>, version_only: bool) -> Part {
    let mut hit = BTreeSet::new();
    for f in files {
        let manifest = f == "Cargo.toml" || f == "Cargo.lock";
        if manifest && version_only {
            continue;
        }
        if SHARED
            .iter()
            .any(|s| f == s || s.ends_with('/') && f.starts_with(s))
        {
            return Part::Everything(format!("{f} is shared"));
        }
        if let Some((name, _)) = members.iter().find(|(_, m)| f.starts_with(&m.folder)) {
            hit.insert(name.clone());
        } else if f.starts_with("crates/") {
            return Part::Everything(format!("{f} belongs to no crate"));
        } else if f.starts_with(".github/") {
            hit.insert("sv-ci".to_owned());
        }
        // The name at the end of a string: paths in sources are put together in many ways.
        let name = format!("{}\"", f.rsplit('/').next().unwrap_or(f));
        let readers = members.iter().filter(|(_, m)| m.sources.contains(&name));
        if !f.ends_with(".rs") {
            hit.extend(readers.map(|(n, _)| n.clone()));
        }
    }
    // Whoever builds on a crate, or reads its folder, is touched with it.
    loop {
        let more: Vec<String> = members
            .iter()
            .filter(|(name, _)| !hit.contains(*name))
            .filter(|(_, m)| {
                hit.iter()
                    .any(|h| m.needs.contains(h) || m.sources.contains(&format!("{h}/")))
            })
            .map(|(name, _)| name.clone())
            .collect();
        if more.is_empty() {
            break;
        }
        hit.extend(more);
    }
    // After the loop: what builds on this crate does not change with the files that its tests search.
    let searched = |f: &String| !f.starts_with("docs/") && !f.starts_with(".github/");
    if files.iter().any(searched) && members.contains_key(READS_ALL) {
        hit.insert(READS_ALL.to_owned());
    }
    Part::Crates(hit)
}

fn sources(folder: &Path, out: &mut String) -> Res<()> {
    for entry in std::fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            sources(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push_str(&std::fs::read_to_string(&path)?);
        }
    }
    Ok(())
}

fn members(root: &Path) -> Res<BTreeMap<String, Member>> {
    let mut c = Command::new("cargo");
    c.current_dir(root)
        .args(["metadata", "--format-version", "1", "--no-deps", "--locked"]);
    let all: serde_json::Value = serde_json::from_slice(&output(c)?)?;
    let mut out = BTreeMap::new();
    let packages = all["packages"]
        .as_array()
        .ok_or("cargo metadata: no packages")?;
    for p in packages {
        let text = |v: &serde_json::Value| v.as_str().map(str::to_owned);
        let name = text(&p["name"]).ok_or("cargo metadata: no name")?;
        let manifest = text(&p["manifest_path"]).ok_or("cargo metadata: no path")?;
        let folder = Path::new(&manifest).parent().ok_or("no folder")?;
        let needs = p["dependencies"].as_array().ok_or("no dependencies")?;
        let mut all = String::new();
        sources(folder, &mut all)?;
        let member = Member {
            folder: format!("{}/", folder.strip_prefix(root)?.display()),
            needs: needs.iter().filter_map(|d| text(&d["name"])).collect(),
            sources: all,
        };
        out.insert(name, member);
    }
    Ok(out)
}

/// The version line of [workspace.package].
fn version(manifest: &str) -> Option<&str> {
    let line = manifest.lines().find(|l| l.starts_with("version = "))?;
    line.split('"').nth(1)
}

/// True when both files are the same apart from the version of the release.
pub fn only_version(old: [&str; 2], new: [&str; 2]) -> bool {
    let (Some(a), Some(b)) = (version(old[0]), version(new[0])) else {
        return false;
    };
    let without = |text: &str, v: &str| text.replace(&format!("version = \"{v}\""), "version");
    old.iter()
        .zip(new)
        .all(|(o, n)| without(o, a) == without(n, b))
}

/// The commit where the change began: the last one that HEAD shares with the given commit.
fn base(root: &Path, given: &str) -> Option<String> {
    let commit = format!("{given}^{{commit}}");
    let known = [
        "rev-parse",
        "--verify",
        "--quiet",
        "--end-of-options",
        &commit,
    ];
    let known = line(git(root, &known).ok()?).ok()?;
    line(git(root, &["merge-base", &known, "HEAD"]).ok()?).ok()
}

fn names(list: Vec<u8>) -> Res<Vec<String>> {
    let list = String::from_utf8(list)?;
    let names = list.split('\0').filter(|f| !f.is_empty());
    Ok(names.map(str::to_owned).collect())
}

pub fn part(root: &Path, given: &str) -> Res<Part> {
    if given == "everything" {
        return Ok(Part::Everything("asked for".into()));
    }
    let Some(base) = base(root, given) else {
        return Ok(Part::Everything(format!("{given:?} is no commit here")));
    };
    // The files as they lie here: a change that is not committed yet counts too.
    let list = git(root, &["diff", "--name-only", "--no-renames", "-z", &base])?;
    let mut files = names(list)?;
    let list = git(root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
    files.extend(names(list)?);
    let old = |file: &str| -> Res<String> {
        let list = git(root, &["show", &format!("{base}:{file}")])?;
        Ok(String::from_utf8(list)?)
    };
    let new = |file: &str| std::fs::read_to_string(root.join(file));
    let old = [old("Cargo.toml")?, old("Cargo.lock")?];
    let new = [new("Cargo.toml")?, new("Cargo.lock")?];
    let same = only_version([&old[0], &old[1]], [&new[0], &new[1]]);
    Ok(select(&files, &members(root)?, same))
}

fn cargo(root: &Path, args: &[&str]) -> Res<()> {
    let start = Instant::now();
    println!("cargo {}", args.join(" "));
    let status = Command::new("cargo")
        .current_dir(root)
        .args(args)
        .status()?;
    println!("{} s", start.elapsed().as_secs());
    if status.success() {
        return Ok(());
    }
    Err(format!("cargo {}: {status}", args.first().unwrap_or(&"")).into())
}

/// Format, clippy, tests and the UI for the browser, for the part that the change since `given` touches.
pub fn check(given: &str) -> Res<()> {
    let root = root();
    let part = part(&root, given)?;
    let names: Vec<&str> = match &part {
        Part::Everything(why) => {
            println!("everything: {why}");
            vec!["--workspace"]
        }
        Part::Crates(c) => {
            println!("changed part: {c:?}");
            c.iter().flat_map(|n| ["-p", n.as_str()]).collect()
        }
    };
    cargo(&root, &["fmt", "--check"])?;
    if names.is_empty() {
        println!("no crate is touched");
        return Ok(());
    }
    let with = |before: &[&'static str], after: &[&'static str]| -> Res<()> {
        let all: Vec<&str> = before.iter().chain(&names).chain(after).copied().collect();
        cargo(&root, &all)
    };
    with(
        &["clippy"],
        &["--all-targets", "--locked", "--", "-D", "warnings"],
    )?;
    with(&["test"], &["--locked"])?;
    if names.contains(&"--workspace") || names.contains(&UI) {
        let target = "wasm32-unknown-unknown";
        cargo(&root, &["check", "-p", UI, "--target", target, "--locked"])?;
    }
    Ok(())
}
