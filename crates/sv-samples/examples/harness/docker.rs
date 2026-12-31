//! The docker command. Only containers, networks and volumes with our prefix are ever touched.
use crate::Result;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

pub const NETWORK: &str = "sv-samples-net";
/// The container that this program runs in, made by the command in the README.
const SELF: &str = "sv-samples-harness";

pub fn name(part: &str) -> String {
    format!("sv-samples-{part}")
}
pub fn volume() -> String {
    "sv-samples-work".to_owned()
}

pub struct Output {
    pub code: i32,
    pub out: String,
    pub err: String,
}

impl Output {
    pub fn good(self) -> Result<Self> {
        match self.code {
            0 => Ok(self),
            _ => Err(self.last_lines().into()),
        }
    }
    pub fn last_lines(&self) -> String {
        let all = format!("{}\n{}", self.out, self.err);
        let lines: Vec<_> = all.lines().filter(|l| !l.trim().is_empty()).collect();
        lines[lines.len().saturating_sub(25)..].join("\n")
    }
}

pub async fn docker(args: &[&str], input: Option<&str>, limit: Duration) -> Result<Output> {
    let mut child = Command::new("docker")
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    if let (Some(text), Some(mut pipe)) = (input, child.stdin.take()) {
        pipe.write_all(text.as_bytes()).await?;
    }
    let Ok(done) = tokio::time::timeout(limit, child.wait_with_output()).await else {
        return Ok(Output {
            code: 124,
            out: String::new(),
            err: format!("no end after {} s", limit.as_secs()),
        });
    };
    let done = done?;
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    Ok(Output {
        code: done.status.code().unwrap_or(-1),
        out: text(&done.stdout),
        err: text(&done.stderr),
    })
}

pub async fn exec(
    container: &str,
    dir: &str,
    env: &[String],
    command: &[&str],
    limit: Duration,
) -> Result<Output> {
    let mut args = vec!["exec", "--workdir", dir];
    for e in env {
        args.extend(["--env", e]);
    }
    args.push(container);
    args.extend(command);
    docker(&args, None, limit).await
}

const SHORT: Duration = Duration::from_secs(60);

/// Removes what a run left behind, but not the container of this program and not its volume.
pub async fn clean() -> Result<()> {
    let found = docker(
        &[
            "ps",
            "--all",
            "--filter",
            "name=^sv-samples-",
            "--format",
            "{{.Names}}",
        ],
        None,
        SHORT,
    )
    .await?
    .good()?;
    for n in found
        .out
        .lines()
        .filter(|n| n.starts_with("sv-samples-") && *n != SELF)
    {
        docker(&["rm", "--force", "--volumes", n], None, SHORT)
            .await?
            .good()?;
    }
    if docker(&["network", "inspect", NETWORK], None, SHORT)
        .await?
        .code
        == 0
    {
        docker(
            &["network", "disconnect", "--force", NETWORK, SELF],
            None,
            SHORT,
        )
        .await?;
        docker(&["network", "rm", NETWORK], None, SHORT)
            .await?
            .good()?;
    }
    Ok(())
}

/// A network without a way out: the samples work where there is no internet.
pub async fn network(_work: &Path) -> Result<()> {
    docker(&["network", "create", "--internal", NETWORK], None, SHORT)
        .await?
        .good()?;
    let mut args = vec!["network", "connect"];
    for alias in crate::server::NAMES {
        args.extend(["--alias", alias]);
    }
    args.extend([NETWORK, SELF]);
    docker(&args, None, SHORT).await?.good()?;
    Ok(())
}
