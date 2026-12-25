//! Looks for secrets and internal names in everything that a push would make public: the content of every commit, its message and the
//! people in it. A finding is reported by its place and never with its text, because the report itself is public.
use crate::run::{Scratch, git, line};
use crate::{Res, root};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

/// gitleaks ends with 1 for a finding and for its own faults; an own number tells them apart.
const FOUND: i32 = 9;
const COMMIT: &str = "commit \u{1}";

pub fn check(repository: &Path) -> Res<()> {
    let words = match std::env::var_os("SV_LEAK_WORDS") {
        Some(f) => Some(words(&std::fs::read_to_string(&f).map_err(|e| {
            format!("SV_LEAK_WORDS, {}: {e}", Path::new(&f).display())
        })?)?),
        None => None,
    };
    let found = find(repository, words.as_deref().unwrap_or(&[]))?;
    for f in &found {
        println!("LEAK  {f}");
    }
    match &words {
        Some(w) => println!("{} private words were looked for", w.len()),
        None => println!("SV_LEAK_WORDS is not set: only the public rules were used"),
    }
    if found.is_empty() {
        println!("no leak found");
        return Ok(());
    }
    Err(format!(
        "{} places must not become public. The text is not shown. Rewrite the commits; a later commit does not take it back. \
         A false alarm gets an exception in .gitleaks.toml.",
        found.len()
    )
    .into())
}

/// Lines of the private list. It must not be empty by accident, and very short words would hit everywhere.
fn words(text: &str) -> Res<Vec<String>> {
    let list: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_lowercase)
        .collect();
    if list.is_empty() {
        return Err("the private word list is empty".into());
    }
    if let Some(n) = list.iter().position(|w| w.chars().count() < 3) {
        return Err(format!("private word {} is shorter than 3 characters", n + 1).into());
    }
    Ok(list)
}

pub fn find(repository: &Path, words: &[String]) -> Res<BTreeSet<String>> {
    if line(git(repository, &["rev-parse", "--is-shallow-repository"])?)? != "false" {
        return Err("this is a shallow copy; the search needs all commits".into());
    }
    let mut found = BTreeSet::new();
    // -m: also what a merge commit itself changed.
    let config = OsStr::new("--log-opts=-m HEAD");
    for f in gitleaks(&[OsStr::new("git"), config, repository.as_os_str()], None)? {
        let commit = f.commit.get(..12).unwrap_or("?").to_owned();
        found.insert(format!(
            "{}  {}:{}  commit {commit}",
            f.rule, f.file, f.line
        ));
    }

    let text = messages(repository)?;
    for f in gitleaks(&[OsStr::new("stdin")], Some(&text))? {
        let commit = commit_at(&text, f.line);
        found.insert(format!("{}  message or person  commit {commit}", f.rule));
    }

    if !words.is_empty() {
        for (n, commit) in in_text(&text, words) {
            found.insert(format!(
                "private word {n}  message or person  commit {commit}"
            ));
        }
        let patch = git(
            repository,
            &[
                "log",
                "-m",
                "-p",
                "-U0",
                "--no-color",
                "--no-ext-diff",
                "--format=commit %x01%H",
                "HEAD",
            ],
        )?;
        for (n, file, commit) in in_patch(&String::from_utf8_lossy(&patch), words) {
            found.insert(format!("private word {n}  {file}  commit {commit}"));
        }
    }
    Ok(found)
}

/// Messages of all commits with the people in them. A merge made on the web page carries the address of the account, which no change
/// in this repository can prevent, so merge commits count with their message only.
fn messages(repository: &Path) -> Res<String> {
    let mut all = Vec::new();
    for (kind, format) in [
        (
            "--no-merges",
            "--format=commit %x01%H%n%an <%ae>%n%cn <%ce>%n%B",
        ),
        ("--merges", "--format=commit %x01%H%n%B"),
    ] {
        all.extend(git(repository, &["log", kind, format, "HEAD"])?);
    }
    Ok(String::from_utf8_lossy(&all).into_owned())
}

fn commit_at(text: &str, number: usize) -> String {
    text.lines()
        .take(number)
        .filter_map(|l| l.strip_prefix(COMMIT))
        .last()
        .and_then(|c| c.get(..12))
        .unwrap_or("?")
        .to_owned()
}

/// The word stands alone: "ann" is not in "channel".
fn has(line: &str, word: &str) -> bool {
    let edge = |c: Option<char>| c.is_none_or(|c| !c.is_alphanumeric());
    line.match_indices(word).any(|(i, w)| {
        edge(line[..i].chars().next_back()) && edge(line[i + w.len()..].chars().next())
    })
}

fn in_text(text: &str, words: &[String]) -> BTreeSet<(usize, String)> {
    let mut found = BTreeSet::new();
    let mut commit = "?";
    for l in text.lines() {
        if let Some(c) = l.strip_prefix(COMMIT) {
            commit = c.get(..12).unwrap_or("?");
            continue;
        }
        let l = l.to_lowercase();
        for (n, _) in words.iter().enumerate().filter(|(_, w)| has(&l, w)) {
            found.insert((n + 1, commit.to_owned()));
        }
    }
    found
}

/// Added lines and file names. The name of the file is not shown when the word is in it.
fn in_patch(patch: &str, words: &[String]) -> BTreeSet<(usize, String, String)> {
    let mut found = BTreeSet::new();
    let (mut commit, mut file) = ("?", String::new());
    for l in patch.lines() {
        if let Some(c) = l.strip_prefix(COMMIT) {
            commit = c.get(..12).unwrap_or("?");
        } else if l.starts_with("diff --git ") {
            file = l.rsplit(" b/").next().unwrap_or("?").to_owned();
            let lower = file.to_lowercase();
            for (n, _) in words.iter().enumerate().filter(|(_, w)| has(&lower, w)) {
                file = "a file name".into();
                found.insert((n + 1, file.clone(), commit.to_owned()));
            }
        } else if let Some(added) = l.strip_prefix('+') {
            let lower = added.to_lowercase();
            for (n, _) in words.iter().enumerate().filter(|(_, w)| has(&lower, w)) {
                found.insert((n + 1, file.clone(), commit.to_owned()));
            }
        }
    }
    found
}

struct Hit {
    rule: String,
    file: String,
    line: usize,
    commit: String,
}

fn gitleaks(args: &[&OsStr], input: Option<&str>) -> Res<Vec<Hit>> {
    let scratch = Scratch::new()?;
    let report = scratch.0.join("report.json");
    let mut child = Command::new("gitleaks")
        .args(args)
        .args([
            "--no-banner",
            "--no-color",
            "--log-level=error",
            "--redact=100",
        ])
        .args(["--report-format=json", &format!("--exit-code={FOUND}")])
        .arg("--report-path")
        .arg(&report)
        .arg("--config")
        .arg(root().join(".gitleaks.toml"))
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .spawn()
        .map_err(|e| format!("gitleaks: {e}"))?;
    if let (Some(text), Some(mut to)) = (input, child.stdin.take()) {
        to.write_all(text.as_bytes())?;
    }
    let status = child.wait()?;
    if status.code() != Some(0) && status.code() != Some(FOUND) {
        return Err(format!("gitleaks: {status}").into());
    }
    let list: Vec<serde_json::Value> = serde_json::from_slice(&std::fs::read(&report)?)?;
    let text = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap_or("?").to_owned();
    let hits: Vec<Hit> = list
        .iter()
        .map(|v| Hit {
            rule: text(v, "RuleID"),
            file: text(v, "File"),
            line: v["StartLine"]
                .as_u64()
                .and_then(|n| n.try_into().ok())
                .unwrap_or(0),
            commit: text(v, "Commit"),
        })
        .collect();
    if hits.is_empty() == (status.code() == Some(FOUND)) {
        return Err("gitleaks: the report does not fit its exit code".into());
    }
    Ok(hits)
}

#[cfg(test)]
#[path = "leaks_tests.rs"]
mod tests;
