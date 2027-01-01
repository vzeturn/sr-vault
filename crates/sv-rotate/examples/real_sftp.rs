//! The copies outside against a real OpenSSH server that keeps the account in a chroot (docs/outside-copies.md).
//! One command makes the container `sv-out-sshd`, runs the checks and removes container and image:
//! `cargo run -p sv-rotate --example real_sftp`. Made-up data only.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)]

use std::io::{Cursor, Write};
use std::process::{Command, Stdio};
use std::time::Duration;
use sv_rotate::secret::Secret;
use sv_rotate::sftp::{self, Place, Remote, SignIn};

const NAME: &str = "sv-out-sshd";
const IMAGE: &str = "sv-out-sshd-image";
const LIMIT: Duration = Duration::from_secs(20);

const DOCKERFILE: &str = r"FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssl \
 && ssh-keygen -A && useradd -m sv-out && mkdir -p /run/sshd /srv/sftp/in /srv/sftp/full \
 && chown sv-out /srv/sftp/in \
 && printf 'LogLevel VERBOSE\nMatch User sv-out\n ChrootDirectory /srv/sftp\n ForceCommand internal-sftp\n' >> /etc/ssh/sshd_config
";

fn docker(args: &[&str], input: Option<&str>) -> (bool, String) {
    let mut child = Command::new("docker")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("docker");
    let mut pipe = child.stdin.take().unwrap();
    pipe.write_all(input.unwrap_or_default().as_bytes())
        .unwrap();
    drop(pipe);
    let done = child.wait_with_output().unwrap();
    let mut text = String::from_utf8_lossy(&done.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&done.stderr));
    (done.status.success(), text)
}

fn inside(script: &str) -> String {
    let (ok, text) = docker(&["exec", NAME, "sh", "-c", script], None);
    assert!(ok, "{script}: {text}");
    text
}

/// Removes what this run made, also when a check fails.
struct Ours;

impl Drop for Ours {
    fn drop(&mut self) {
        docker(&["rm", "-f", "-v", NAME], None);
        docker(&["rmi", "-f", IMAGE], None);
    }
}

fn check(name: &str, good: bool) {
    println!("{} {name}", if good { "ok  " } else { "FAIL" });
    assert!(good, "{name}");
}

async fn put(remote: &Remote, name: &str, data: &[u8]) -> Result<bool, sftp::Failed> {
    let sum = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data);
    let sum: String = sum.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let mut data = Cursor::new(data.to_vec());
    let size = data.get_ref().len() as u64;
    remote.put(name, 1, &mut data, size, &sum).await
}

#[tokio::main]
async fn main() {
    let (there, _) = docker(&["inspect", NAME], None);
    assert!(!there, "{NAME} is there already: another run?");
    let _ours = Ours;
    let (built, log) = docker(&["build", "-t", IMAGE, "-"], Some(DOCKERFILE));
    assert!(built, "{log}");
    let run = [
        "run",
        "-d",
        "--name",
        NAME,
        "--tmpfs",
        "/srv/sftp/full:size=64k,mode=1777",
        "-p",
        "127.0.0.1::22",
        IMAGE,
        "/usr/sbin/sshd",
        "-D",
        "-E",
        "/var/log/sshd.log",
    ];
    let (started, log) = docker(&run, None);
    assert!(started, "{log}");
    let password = inside("openssl rand -hex 16").trim().to_owned();
    let (set, _) = docker(
        &["exec", "-i", NAME, "chpasswd"],
        Some(&format!("sv-out:{password}\n")),
    );
    assert!(set, "the password was not set");
    let (_, port) = docker(&["port", NAME, "22"], None);
    let port: u16 = port.trim().rsplit_once(':').unwrap().1.parse().unwrap();
    let mut place = Place {
        host: "127.0.0.1".into(),
        port,
        user: "sv-out".into(),
        directory: "in".into(),
        host_key: String::new(),
        local: true,
    };
    let secret = || SignIn::Password(Secret::new(password.clone()));

    tokio::time::sleep(Duration::from_secs(2)).await;
    let shown = sftp::host_key(&place, LIMIT).await.expect("host key");
    let kind = shown
        .fingerprint
        .split(' ')
        .next()
        .unwrap()
        .trim_start_matches("ssh-");
    let own = inside(&format!(
        "ssh-keygen -lf /etc/ssh/ssh_host_{}_key.pub",
        if kind.starts_with("ecdsa") {
            "ecdsa"
        } else {
            kind
        }
    ));
    let print = shown.fingerprint.split(' ').nth(1).unwrap();
    check(
        "the host key shown is the one of the server",
        own.contains(print),
    );

    place.host_key = format!(
        "{} SHA256:anotherServer",
        shown.fingerprint.split(' ').next().unwrap()
    );
    let refused = Remote::connect(&place, secret(), LIMIT).await.is_err();
    let tried = inside("grep -cE 'password|publickey' /var/log/sshd.log || true");
    check(
        "another host key: refused before any sign-in",
        refused && tried.trim() == "0",
    );
    place.host_key = shown.fingerprint.clone();

    let remote = Remote::connect(&place, secret(), LIMIT)
        .await
        .expect("sign in");
    check(
        "test file written and read back",
        remote.test(1).await == Ok(true),
    );
    check(
        "new file",
        put(&remote, "a.bin", b"first").await == Ok(true),
    );
    check(
        "the same again",
        put(&remote, "a.bin", b"first").await == Ok(true),
    );
    let other = put(&remote, "a.bin", b"second").await;
    check(
        "never over a file with another content",
        other.is_err() && inside("cat /srv/sftp/in/a.bin") == "first",
    );
    inside(
        "echo kept > /srv/sftp/kept && ln -s /kept /srv/sftp/in/link.bin && chown -h sv-out /srv/sftp/in/link.bin",
    );
    let linked = put(&remote, "link.bin", b"evil").await;
    check(
        "a symlink at the target is not followed",
        linked.is_err() && inside("cat /srv/sftp/kept") == "kept\n",
    );
    check("a name with ../", put(&remote, "../x", b"x").await.is_err());
    remote.close().await;

    place.directory = "full".into();
    let remote = Remote::connect(&place, secret(), LIMIT)
        .await
        .expect("sign in");
    let full = put(&remote, "big.bin", &vec![7; 1 << 20]).await;
    println!("     {full:?}");
    check("a full disk is told", full.is_err());
    remote.close().await;

    let (seed, line) = sftp::new_key().expect("key");
    let (set, _) = docker(
        &[
            "exec",
            "-i",
            NAME,
            "sh",
            "-c",
            "cd ~sv-out && mkdir -p .ssh && cat > .ssh/authorized_keys && chown -R sv-out .ssh",
        ],
        Some(&format!("{line}\n")),
    );
    assert!(set, "the key was not set");
    place.directory = "in".into();
    let remote = Remote::connect(&place, SignIn::Key(seed), LIMIT)
        .await
        .expect("key sign in");
    check(
        "sign in with the key of the vault",
        remote.test(2).await == Ok(true),
    );
    remote.close().await;
    let files = inside("ls /srv/sftp/in");
    check(
        "nothing was removed",
        files.contains("a.bin") && files.matches("sr-vault-test-").count() == 2,
    );
}
