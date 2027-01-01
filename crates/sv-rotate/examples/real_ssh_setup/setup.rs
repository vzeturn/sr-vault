//! The server of the real run: a throw-away container with made-up accounts on loopback ports.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::process::{Command, Stdio};
use sv_rotate::driver::{DenyList, Driver};
use sv_rotate::drivers::linux::LinuxDriver;
use sv_rotate::password;

const ACCOUNTS: &str =
    "sv-rotate sv-weak app app_a app_b sv-trial boss ruled payroll locked expired";
/// The main server waits until the setup is done, so that its lines are the container log.
const MAIN: &str =
    "while [ ! -f /run/sv-go ]; do sleep 1; done; exec /usr/sbin/sshd -D -e -f /etc/ssh/sv.conf";
const SUDOERS: &str = r#"Defaults!/usr/sbin/chpasswd !log_input
sv-rotate ALL=(root) NOPASSWD: /usr/sbin/chpasswd "", /usr/bin/passwd -S *, \
    /usr/bin/chage -i -l *, /usr/bin/sudo -n -l -U *
ruled ALL=(root) /usr/bin/true
"#;
const SYSLOG: &str = "module(load=\"imuxsock\")\n*.* /var/log/auth.log\n";

/// Passwords go in on standard input only, never as an argument.
fn docker(args: &[&str], input: &str) -> Result<(), String> {
    let mut child = Command::new("docker")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!(
        "docker {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    ))
}

pub fn setup(image: &str, name: &str, logins_file: &str) -> Result<(), String> {
    if !name.starts_with("sv-rot-ssh-") {
        return Err("the container name starts with sv-rot-ssh-".to_owned());
    }
    let mut run = vec!["run", "-d", "--name", name];
    for port in ["22", "2201", "2202", "2203"] {
        run.push("-p");
        run.push(match port {
            "22" => "127.0.0.1::22",
            "2201" => "127.0.0.1::2201",
            "2202" => "127.0.0.1::2202",
            _ => "127.0.0.1::2203",
        });
    }
    run.extend([image, "sh", "-c", MAIN]);
    docker(&run, "")?;
    let sh = |command: &str| docker(&["exec", name, "sh", "-c", command], "");
    let put = |file: &str, text: &str| docker(&["exec", "-i", name, "tee", file], text);

    let debian = sh("command -v apt-get").is_ok();
    sh(if debian {
        "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
         openssh-server sudo rsyslog procps libpam-pwquality"
    } else {
        "dnf install -y -q openssh-server sudo rsyslog procps-ng passwd libpwquality"
    })?;

    let rules = LinuxDriver::new(DenyList::default()).capabilities().rules;
    let mut logins = String::new();
    for account in ACCOUNTS.split(' ') {
        docker(
            &["exec", name, "useradd", "-m", "-s", "/bin/sh", account],
            "",
        )?;
        let password = password::generate(&rules, 24, account).map_err(|e| e.to_string())?;
        logins.push_str(&format!("{account}:{}\n", password.expose()));
    }
    sh("useradd -r -s /bin/sh svc")?;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(logins_file)
        .and_then(|mut f| f.write_all(logins.as_bytes()))
        .map_err(|e| e.to_string())?;
    docker(&["exec", "-i", name, "chpasswd"], &logins)?;
    let admins = if debian { "sudo" } else { "wheel" };
    sh(&format!("usermod -aG {admins} boss"))?;
    sh("passwd -l locked && chage -E 0 expired")?;

    put("/etc/sudoers.d/sv-rotate", SUDOERS)?;
    sh("chmod 440 /etc/sudoers.d/sv-rotate && visudo -c -q")?;
    put("/etc/rsyslog.sv.conf", SYSLOG)?;
    sh("rsyslogd -f /etc/rsyslog.sv.conf && ssh-keygen -A && mkdir -p /run/sshd")?;

    let penalties = if sh("/usr/sbin/sshd -t -o PerSourcePenalties=no").is_ok() {
        "PerSourcePenalties no\n"
    } else {
        ""
    };
    let conf = |file: &str, port: &str, more: &str| {
        let text = format!(
            "Port {port}\nPidFile /run/sshd/{port}.pid\nUsePAM yes\n\
             HostKey /etc/ssh/ssh_host_ed25519_key\nHostKey /etc/ssh/ssh_host_rsa_key\n\
             {penalties}{more}\n"
        );
        put(&format!("/etc/ssh/{file}"), &text)
    };
    // Keyboard-interactive only.
    conf(
        "asks.conf",
        "2203",
        "PasswordAuthentication no\nKbdInteractiveAuthentication yes",
    )?;
    sh("/usr/sbin/sshd -f /etc/ssh/asks.conf")?;
    // Old servers: only SHA-1 signatures; only SHA-1 key exchange and MAC, with CBC.
    if debian {
        conf("old1.conf", "2201", "HostKeyAlgorithms ssh-rsa")?;
        conf(
            "old2.conf",
            "2202",
            "KexAlgorithms diffie-hellman-group14-sha1\nCiphers aes128-cbc\nMACs hmac-sha1",
        )?;
        sh("/usr/sbin/sshd -f /etc/ssh/old1.conf && /usr/sbin/sshd -f /etc/ssh/old2.conf")?;
    }
    conf("sv.conf", "22", "PasswordAuthentication yes")?;
    sh("touch /run/sv-go && sleep 3")
}
