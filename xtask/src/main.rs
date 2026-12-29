//! Build tool of the appliance. Everything heavy runs in throw-away containers through the docker command line client, also
//! with a remote DOCKER_HOST: no folder of this machine is mounted.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)]
mod browser;
mod docker;
mod firmware;
mod image;
mod iso;
mod rootfs;
mod sbom;
mod sign;
mod ui;
mod vault;
mod vm;
mod vmtest;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub type Res<T> = Result<T, Box<dyn std::error::Error>>;

const HELP: &str = "cargo xtask <command>

  keygen          makes the Ed25519 key that signs images and updates (SV_SIGNING_KEY, outside git)
  iso             builds dist/sr-vault-<version>-amd64.iso, SHA256SUMS, its signature and the SBOM
  update-bundle   builds dist/sr-vault-<version>.svu for the update page or a medium with the label SVUPDATE
  vm-test         builds the ISO and test updates, installs in QEMU without internet and checks the result
                  (--build-only stops after the files, --reuse takes the files of the last run, --only uefi|vmware|bios|reset|clock|restore|upgrade|next|moved|clicks runs one part, --only short a first start with one secret, --jobs 1..4 groups at once)
  check-image     builds the system image only, with its checks

Settings:
  SV_SIGNING_KEY  file with the key; default: sr-vault/signing.p8 in the user configuration folder
  SV_VERSION      version of the image; default: version of the workspace
  SV_JOBS         processors for the build containers; default 4
  DOCKER_HOST     another docker machine, for example one with /dev/kvm for vm-test
  SV_DOCKER_DIR   folder of the docker host for the build cache and work files; default: volumes of docker
  SV_VM_HOST      docker host for the VM part of vm-test only (for example ssh://builder)";

pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default()
}

pub fn jobs() -> String {
    std::env::var("SV_JOBS")
        .ok()
        .filter(|j| j.parse::<u8>().is_ok_and(|n| n > 0))
        .unwrap_or_else(|| "4".into())
}

pub fn version() -> Res<semver::Version> {
    Ok(std::env::var("SV_VERSION")
        .unwrap_or_else(|_| env!("CARGO_PKG_VERSION").into())
        .parse()?)
}

pub fn say(text: &str) {
    println!("== {text}");
}

/// A release is what a commit says: changed files, and files that git does not know, would be packed too.
fn clean_tree(dir: &Path) -> Res<()> {
    let out = std::process::Command::new("git")
        .current_dir(dir)
        .args(["status", "--porcelain", "--untracked-files=normal"])
        .output()?;
    if !out.status.success() || !out.stdout.is_empty() {
        return Err(
            "the tree is not clean: a release is built only from a commit (see git status)".into(),
        );
    }
    Ok(())
}

fn run() -> Res<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => sign::keygen(),
        Some("iso") => clean_tree(&root()).and_then(|()| iso::build()),
        Some("update-bundle") => clean_tree(&root()).and_then(|()| iso::update_bundle()),
        Some("check-image") => image::Builder::new()
            .and_then(|b| b.image(&version()?, image::Server::Real))
            .map(drop),
        Some("vm-test") => vmtest::run(&args[1..]),
        _ => {
            println!("{HELP}");
            Ok(())
        }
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_release_is_built_only_from_a_clean_tree() {
        let d = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .current_dir(d.path())
                .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
                .args(["-c", "commit.gpgsign=false"])
                .args(args)
                .output()
                .unwrap()
                .status
                .success();
            assert!(ok, "git {args:?}");
        };
        assert!(
            clean_tree(d.path()).is_err(),
            "no repository: unknown is not clean"
        );
        git(&["init", "-q"]);
        std::fs::write(d.path().join("a"), "1").unwrap();
        git(&["add", "a"]);
        git(&["commit", "-q", "-m", "a"]);
        assert!(clean_tree(d.path()).is_ok());
        std::fs::write(d.path().join("new"), "1").unwrap();
        assert!(clean_tree(d.path()).is_err(), "a file git does not know");
        std::fs::remove_file(d.path().join("new")).unwrap();
        std::fs::write(d.path().join("a"), "2").unwrap();
        assert!(clean_tree(d.path()).is_err(), "a changed file");
    }
}
