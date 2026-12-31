//! Checks of the public repository and of a release, for GitHub Actions and for a run by hand. docs/ci.md says what runs where.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)]
mod boot;
mod changed;
#[cfg(test)]
mod changed_tests;
mod leaks;
mod release;
mod run;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub type Res<T> = Result<T, Box<dyn std::error::Error>>;

const HELP: &str = "cargo run -p sv-ci -- <command>

  leaks [repository]        secrets, home paths, mail addresses, tracker codes and other internal names in all commits of HEAD;
                            needs gitleaks. SV_LEAK_WORDS: file outside of git with names to look for, one per line
  check <commit>            format, clippy, tests and the UI for the browser, only for the crates that the change since the
                            commit touches; release: since the release before; everything: the whole workspace
  tag <tag>                 is this tag a release? Prints version= and prerelease=
  key <file>                puts the signing key from SV_SIGNING_KEY_PEM into the file and prints signed=true, or makes a key
                            for this run only and prints signed=false
  collect <dist> <to> <version> <signed>
                            takes exactly the files of a release and checks their sums
  boot <iso> <version> <logs>
                            installs the ISO in a virtual machine without internet, starts it from the disk and asks for its
                            health; needs docker and /dev/kvm
  notes <version> <signed>  prints the release notes from .github/release-notes.md";

pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .map(Path::to_path_buf)
        .unwrap_or_default()
}

fn truth(text: &str) -> Res<bool> {
    // An unknown value must not become "unsigned" or "signed" by accident.
    text.parse()
        .map_err(|_| format!("{text:?} is neither true nor false").into())
}

fn run() -> Res<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["leaks"] => leaks::check(&root()),
        ["leaks", repository] => leaks::check(Path::new(repository)),
        ["check", base] => changed::check(base),
        ["tag", tag] => release::tag(&root(), tag),
        ["key", file] => release::key(&root(), Path::new(file)),
        ["collect", dist, to, version, signed] => release::collect(
            &root(),
            Path::new(dist),
            Path::new(to),
            version,
            truth(signed)?,
        ),
        ["boot", iso, version, logs] => boot::check(Path::new(iso), version, Path::new(logs)),
        ["notes", version, signed] => {
            let text = std::fs::read_to_string(root().join(".github/release-notes.md"))?;
            print!("{}", release::notes(&text, version, truth(signed)?)?);
            Ok(())
        }
        _ => Err(HELP.into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
