//! Programs that these checks start: argument lists only, no shell.
use crate::Res;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Output of a program that must end well.
pub fn output(mut c: Command) -> Res<Vec<u8>> {
    let name = c.get_program().to_string_lossy().into_owned();
    let o = c
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{name}: {e}"))?;
    if o.status.success() {
        return Ok(o.stdout);
    }
    let text = String::from_utf8_lossy(&o.stderr);
    let lines: Vec<&str> = text.lines().collect();
    let end = lines[lines.len().saturating_sub(20)..].join("\n");
    Err(format!("{name}: {}\n{end}", o.status).into())
}

pub fn git(repository: &Path, args: &[&str]) -> Res<Vec<u8>> {
    let mut c = Command::new("git");
    c.arg("-C").arg(repository).args(args);
    output(c)
}

pub fn line(bytes: Vec<u8>) -> Res<String> {
    Ok(String::from_utf8(bytes)?.trim().to_owned())
}

/// A folder of this run that goes away with it.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> Res<Self> {
        let d = std::env::temp_dir().join(format!("sv-ci-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&d)?;
        Ok(Self(d))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
