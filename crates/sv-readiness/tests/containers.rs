#![cfg(feature = "checks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! C1 to C5: real servers in throw-away containers, asked through the real network, the real DNS and
//! the real address rules. All names, passwords and keys are made up and new in every run.
//!
//! `cargo test -p sv-readiness --test containers -- --ignored`, on any machine with Docker. The checks
//! use UDP, fixed port numbers and the neighbour table of Linux, so the test starts itself once more
//! inside a Linux container beside the servers. Everything it makes is named sv-readiness-* and removed
//! at the end, also after a failure.
mod net;
use net::*;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::{Algorithm, LineEnding};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sv_readiness::checks::{
    Caller, Checker, CheckerConfig, Request, RunReport, SftpLogin, SystemWire,
};
use sv_readiness::facts::*;
use zeroize::Zeroizing;

const RUN: &str = "SV_READINESS_RUN";
const TESTS: &str = "FROM docker:cli AS cli
FROM rust:1.100.1-slim
RUN apt-get update && apt-get install -y --no-install-recommends cmake g++ make
COPY --from=cli /usr/local/bin/docker /usr/local/bin/docker
";
const SERVERS: &str = include_str!("servers/Dockerfile");

fn docker(args: &[&str]) -> Result<String, String> {
    docker_with(args, "")
}
fn docker_with(args: &[&str], input: &str) -> Result<String, String> {
    let mut child = Command::new("docker")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if out.status.success() {
        Ok(text)
    } else {
        Err(format!("{text} {}", String::from_utf8_lossy(&out.stderr)))
    }
}

/// Removes everything of this run.
struct Cleaner(String);
impl Drop for Cleaner {
    fn drop(&mut self) {
        let run = &self.0;
        let label = format!("label=sv-readiness={run}");
        let left = docker(&["ps", "-aq", "--filter", &label]).unwrap_or_default();
        for id in left.lines() {
            let _ = docker(&["rm", "-f", id]);
        }
        let _ = docker(&[
            "volume",
            "rm",
            "-f",
            &format!("{run}-target"),
            &format!("{run}-cargo"),
        ]);
        let _ = docker(&[
            "rmi",
            "-f",
            &format!("{run}-tests"),
            &format!("{run}-servers"),
        ]);
    }
}

#[test]
#[ignore = "needs Docker and some minutes"]
fn real_servers() {
    if std::env::var(RUN).is_ok() {
        inside();
        return;
    }
    let run = format!(
        "sv-readiness-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let _cleaner = Cleaner(run.clone());
    let (tests, servers) = (format!("{run}-tests"), format!("{run}-servers"));
    docker_with(&["build", "-q", "-t", &tests, "-"], TESTS).unwrap();
    docker_with(&["build", "-q", "-t", &servers, "-"], SERVERS).unwrap();
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let status = Command::new("docker")
        .args(["run", "--rm", "--memory=5g", "--cpus=4"])
        .args(["-w", "/src", "--name", &tests])
        .args(["--label", &format!("sv-readiness={run}")])
        .args(["-v", "/var/run/docker.sock:/var/run/docker.sock"])
        .args(["-v", &format!("{source}:/src:ro")])
        .args(["-v", &format!("{run}-target:/target")])
        .args(["-v", &format!("{run}-cargo:/usr/local/cargo/registry")])
        .args([
            "-e",
            "CARGO_TARGET_DIR=/target",
            "-e",
            "CARGO_PROFILE_DEV_DEBUG=0",
        ])
        .args(["-e", &format!("{RUN}={run}"), &tests])
        .args([
            "cargo",
            "test",
            "--locked",
            "-p",
            "sv-readiness",
            "--test",
            "containers",
        ])
        .args(["--", "--ignored", "--nocapture"])
        .status()
        .unwrap();
    assert!(
        status.success(),
        "a check against a real server failed, see above"
    );
}

#[tokio::main]
async fn inside() {
    let mut all = tokio::task::JoinSet::new();
    all.spawn(c1_domain_controller());
    all.spawn(c2_time_server());
    all.spawn(c3_syslog_server());
    all.spawn(c4_backup_target());
    all.spawn(c5_machine_and_neighbours());
    let mut failed = 0;
    while let Some(done) = all.join_next().await {
        match done {
            Ok(name) => eprintln!("real server ok: {name}"),
            Err(_) => failed += 1,
        }
    }
    assert_eq!(failed, 0, "cases failed");
}

struct Server(String);
impl Drop for Server {
    fn drop(&mut self) {
        if let Err(e) = docker(&["rm", "-f", &self.0]) {
            eprintln!("{e}");
        }
    }
}
impl Server {
    fn new(kind: &str) -> Self {
        let run = std::env::var(RUN).unwrap();
        let name = format!("{run}-{kind}");
        let (label, image) = (format!("sv-readiness={run}"), format!("{run}-servers"));
        docker(&[
            "run",
            "-d",
            "-m",
            "768m",
            "--name",
            &name,
            "--label",
            &label,
            "--hostname",
            kind,
            &image,
        ])
        .unwrap();
        Self(name)
    }
    fn ip(&self) -> IpAddr {
        let format = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}";
        docker(&["inspect", "-f", format, &self.0])
            .unwrap()
            .parse()
            .unwrap()
    }
    fn sh(&self, script: &str) -> Result<String, String> {
        docker(&["exec", &self.0, "sh", "-ec", script])
    }
    /// A server that keeps running.
    fn start(&self, args: &[&str]) {
        docker(&[&["exec", "-d", &self.0], args].concat()).unwrap();
    }
    fn put(&self, path: &str, text: &str) {
        let script = r#"mkdir -p "$(dirname "$1")"; cat > "$1"; chmod 600 "$1""#;
        docker_with(
            &["exec", "-i", &self.0, "sh", "-ec", script, "sh", path],
            text,
        )
        .unwrap();
    }
}

async fn check(dns: SocketAddr, requests: Vec<Request>) -> RunReport {
    let wall = Arc::new(Wall::default());
    let c = Checker::new(CheckerConfig {
        wire: Arc::new(SystemWire::new(&[dns]).unwrap()),
        outbound: wall.clone(),
        source: Source::Vault,
        own: vec![],
        root: "/".into(),
    });
    let plan = c.plan(Caller::Background, requests).await.unwrap();
    let shown: usize = plan.targets().iter().map(|t| t.addresses.len()).sum();
    let r = c.start(plan).unwrap().finished().await;
    assert!(wall.is_shut() && wall.opened().len() == shown);
    r
}
fn no_dns() -> SocketAddr {
    at("192.0.2.1:53")
}

type Issuer = rcgen::CertifiedIssuer<'static, rcgen::KeyPair>;
/// Certificate and key of a server, as PEM.
fn identity(ca: &Issuer, name: &str) -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
    (
        params.signed_by(&key, ca).unwrap().pem(),
        key.serialize_pem(),
    )
}
fn new_ca() -> Issuer {
    let mut p = rcgen::CertificateParams::default();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    Issuer::self_signed(p, rcgen::KeyPair::generate().unwrap()).unwrap()
}

async fn c1_domain_controller() -> &'static str {
    let s = Server::new("dc1");
    let ip = s.ip();
    let ca = new_ca();
    s.sh(&format!(
        "rm -f /etc/samba/smb.conf; samba-tool domain provision --realm=VAULT.TEST --domain=VAULT \
         --server-role=dc --dns-backend=SAMBA_INTERNAL --host-name=dc1 --host-ip={ip} \
         --adminpass=Aa1-{} --option='vfs objects = dfs_samba4 acl_xattr xattr_tdb' 2>&1",
        uuid::Uuid::new_v4()
    ))
    .unwrap();
    let (cert, key) = identity(&ca, "dc1.vault.test");
    let dir = "/var/lib/samba/private/tls";
    for (name, text) in [("cert", &cert), ("key", &key), ("ca", &ca.pem())] {
        s.put(&format!("{dir}/{name}.pem"), text);
    }
    s.start(&["samba", "-F", "--no-process-group"]);
    let dns = SocketAddr::new(ip, 53);
    let ask = |ca_pem| Request::Directory {
        domain: Some("vault.test".into()),
        hosts: vec!["dc1.vault.test".into()],
        ca_pem,
    };
    let good = |r: &RunReport| {
        r.observations
            .iter()
            .all(|o| matches!(o.seen, Seen::Fact(_)))
    };
    let mut r = check(dns, vec![ask(Some(ca.pem()))]).await;
    for _ in 0..30 {
        if good(&r) {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        r = check(dns, vec![ask(Some(ca.pem()))]).await;
    }
    assert!(
        good(&r),
        "{:#?} {:?}",
        r.observations,
        s.sh("tail -20 /var/log/samba/* 2>&1")
    );
    assert_eq!(
        fact(&r, Check::Controllers),
        &Fact::Controllers { count: 1 }
    );
    assert_eq!(
        find(&r, Check::Ldaps).target.as_deref(),
        Some("dc1.vault.test:636")
    );
    assert_eq!(
        find(&r, Check::StartTls).target.as_deref(),
        Some("dc1.vault.test:389")
    );
    assert_eq!(
        find(&r, Check::Ldaps).cert.as_ref().unwrap().names,
        ["dc1.vault.test"]
    );
    let clocks: Vec<_> = r
        .observations
        .iter()
        .filter(|o| o.check == Check::DirectoryClock)
        .collect();
    assert_eq!(clocks.len(), 2);
    for o in clocks {
        let near = matches!(
            o.seen,
            Seen::Fact(Fact::DirectoryClock {
                offset_ms: -2000..=2000
            })
        );
        assert!(near, "{o:?}");
    }

    for ca in [None, Some(new_ca().pem())] {
        let r = check(dns, vec![ask(ca)]).await;
        for c in [Check::Ldaps, Check::StartTls] {
            assert_eq!(fault(&r, c), Fault::TlsNotTrusted);
            assert!(find(&r, c).cert.is_some());
        }
    }
    // The address instead of the name: not what the certificate says.
    let by_address = Request::Directory {
        domain: None,
        hosts: vec![ip.to_string()],
        ca_pem: Some(ca.pem()),
    };
    assert_eq!(
        fault(&check(dns, vec![by_address]).await, Check::Ldaps),
        Fault::TlsWrongName
    );
    let other = Request::Directory {
        domain: Some("other.vault.test".into()),
        hosts: vec![],
        ca_pem: None,
    };
    assert_eq!(
        fault(&check(dns, vec![other]).await, Check::Controllers),
        Fault::NameNotFound
    );
    let name = Request::VaultName {
        name: "dc1.vault.test".into(),
        address: ip,
    };
    let r = check(dns, vec![name]).await;
    assert_eq!(
        fact(&r, Check::DnsForward),
        &Fact::DnsForward { matches: true }
    );
    // Samba makes no reverse zone.
    assert!(matches!(
        fault(&r, Check::DnsReverse),
        Fault::NameNotFound | Fault::DnsFailed
    ));
    "C1 domain controller"
}

async fn c2_time_server() -> &'static str {
    let s = Server::new("ntp");
    s.put(
        "/etc/chrony/test.conf",
        "local stratum 2\nallow all\ncmdport 0\n",
    );
    s.start(&["chronyd", "-x", "-d", "-f", "/etc/chrony/test.conf"]);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let ask = || vec![time_servers(&[&s.ip().to_string()])];
    let r = check(no_dns(), ask()).await;
    let f = fact(&r, Check::TimeServer);
    assert!(
        matches!(
            f,
            Fact::TimeServer {
                offset_ms: -200..=200,
                stratum: 1..=3
            }
        ),
        "{f:?}"
    );
    s.sh("killall chronyd").unwrap();
    let r = check(no_dns(), ask()).await;
    assert!(matches!(
        fault(&r, Check::TimeServer),
        Fault::Refused | Fault::TimedOut
    ));
    "C2 time server"
}

async fn c3_syslog_server() -> &'static str {
    let s = Server::new("log");
    let ip = s.ip().to_string();
    let ca = new_ca();
    let (cert, key) = identity(&ca, &ip);
    for (name, text) in [("cert", &cert), ("key", &key), ("ca", &ca.pem())] {
        s.put(&format!("/etc/tls/{name}.pem"), text);
    }
    s.put(
        "/etc/rsyslog-test.conf",
        r#"
global(DefaultNetstreamDriver="ossl" DefaultNetstreamDriverCAFile="/etc/tls/ca.pem"
  DefaultNetstreamDriverCertFile="/etc/tls/cert.pem" DefaultNetstreamDriverKeyFile="/etc/tls/key.pem")
module(load="imtcp" StreamDriver.Name="ossl" StreamDriver.Mode="1" StreamDriver.Authmode="anon")
input(type="imtcp" port="6514")
template(name="all" type="string" string="%PRI%|%HOSTNAME%|%APP-NAME%|%MSGID%|%msg%\n")
action(type="omfile" file="/tmp/all.log" template="all")
"#,
    );
    s.start(&[
        "rsyslogd",
        "-n",
        "-f",
        "/etc/rsyslog-test.conf",
        "-i",
        "/tmp/rsyslog.pid",
    ]);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let ask = |ca_pem| {
        vec![Request::LogTarget {
            host: ip.clone(),
            port: 6514,
            ca_pem,
            sender: "vault.example.test".into(),
        }]
    };
    let r = check(no_dns(), ask(Some(ca.pem()))).await;
    let Fact::LogMessage { id } = fact(&r, Check::LogMessage) else {
        panic!("no message");
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    let log = s.sh("cat /tmp/all.log").unwrap();
    let line = log
        .lines()
        .find(|l| l.contains(id))
        .unwrap_or_else(|| panic!("{log}"));
    assert!(
        line.starts_with("110|vault.example.test|sr-vault|readiness|"),
        "{line}"
    );
    assert!(line.ends_with(id), "{line}");
    let r = check(no_dns(), ask(None)).await;
    assert_eq!(fault(&r, Check::LogConnection), Fault::TlsNotTrusted);
    "C3 syslog server"
}

async fn c4_backup_target() -> &'static str {
    let s = Server::new("backup");
    let key = || PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let (good, other) = (key(), key());
    s.sh("adduser -D keeper; sed -i 's/^keeper:!/keeper:*/' /etc/shadow; ssh-keygen -A; \
          mkdir -p /home/keeper/backup /home/keeper/closed /run/sshd; chown keeper /home/keeper/backup")
        .unwrap();
    s.put("/etc/ssh/keys", &good.public_key().to_openssh().unwrap());
    s.sh("chmod 644 /etc/ssh/keys").unwrap();
    s.put(
        "/etc/ssh/test_config",
        "AuthorizedKeysFile /etc/ssh/keys\nPasswordAuthentication no\n\
         Subsystem sftp internal-sftp\nForceCommand internal-sftp\n",
    );
    s.start(&["/usr/sbin/sshd", "-D", "-f", "/etc/ssh/test_config"]);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let host = s.ip().to_string();
    let ask = |key: Option<&PrivateKey>, host_key: Option<String>, path: &str| {
        let text = key.map(|k| k.to_openssh(LineEnding::LF).unwrap().to_string());
        vec![Request::Backup {
            host: host.clone(),
            port: 22,
            host_key,
            login: text.map(|t| SftpLogin::new("keeper", Zeroizing::new(t))),
            path: path.into(),
        }]
    };
    let r = check(no_dns(), ask(None, None, "")).await;
    assert_eq!(fault(&r, Check::BackupTarget), Fault::HostKeyUnknown);
    let pin = find(&r, Check::BackupTarget).host_key.clone();
    let shown = s
        .sh("for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $k; done")
        .unwrap();
    assert!(shown.contains(pin.as_deref().unwrap()), "{shown} {pin:?}");

    for path in ["/home/keeper/backup", "backup/", "/home/keeper/backup"] {
        let r = check(no_dns(), ask(Some(&good), pin.clone(), path)).await;
        assert_eq!(fact(&r, Check::BackupTarget), &Fact::BackupTarget);
        assert_eq!(fact(&r, Check::BackupWrite), &Fact::BackupWrite, "{path}");
        assert!(matches!(
            fact(&r, Check::BackupSpace),
            Fact::BackupSpace { free_mib: 1.. }
        ));
        assert_eq!(
            s.sh("ls -A /home/keeper/backup").unwrap(),
            "",
            "a file stayed behind"
        );
        // What an interrupted check leaves is removed by the next one.
        s.sh("f=/home/keeper/backup/.sr-vault-readiness; echo old > $f; chown keeper $f")
            .unwrap();
    }
    for (path, expected) in [
        ("/home/keeper/closed", Fault::NotPermitted),
        ("/not/there", Fault::PathNotFound),
        ("", Fault::PathNotFound),
    ] {
        let r = check(no_dns(), ask(Some(&good), pin.clone(), path)).await;
        assert_eq!(fact(&r, Check::BackupTarget), &Fact::BackupTarget);
        assert_eq!(fault(&r, Check::BackupWrite), expected, "{path}");
    }
    let r = check(no_dns(), ask(Some(&other), pin.clone(), "backup")).await;
    assert_eq!(fault(&r, Check::BackupTarget), Fault::SignInRefused);
    "C4 backup target"
}

async fn c5_machine_and_neighbours() -> &'static str {
    let s = Server::new("neighbour");
    let there = s.ip().to_string();
    let two: Vec<&str> = there.split('.').take(2).collect();
    let two = two.join(".");
    let free = format!("{two}.77.77");
    let address = |a: &str| Request::AddressFree { address: a.into() };
    let requests = vec![
        Request::Machine {
            data_dir: "/target".into(),
        },
        Request::Network {
            interface: "eth0".into(),
            dhcp: false,
        },
        Request::Gateway {
            address: format!("{two}.0.1"),
        },
        address(&there),
        address(&free),
        address("192.0.2.77"),
    ];
    let r = check(no_dns(), requests).await;
    for o in &r.observations {
        eprintln!("{:?} {:?}", o.target, o.seen);
    }
    let of = |a: &str| {
        let found = r
            .observations
            .iter()
            .find(|o| o.target.as_deref() == Some(a));
        found.unwrap().seen.clone()
    };
    assert_eq!(of(&there), Seen::Fact(Fact::AddressFree { free: false }));
    assert_eq!(of(&free), Seen::Fact(Fact::AddressFree { free: true }));
    assert_eq!(of("192.0.2.77"), Seen::NotTested(Why::OtherNetwork));
    assert_eq!(fact(&r, Check::Gateway), &Fact::Gateway { answers: true });
    assert_eq!(fact(&r, Check::Link), &Fact::Link { up: true });
    assert!(matches!(fact(&r, Check::Mtu), Fact::Mtu { bytes: 1280.. }));
    assert!(matches!(
        fact(&r, Check::Processor),
        Fact::Processor { aes: true, .. }
    ));
    assert!(matches!(fact(&r, Check::Cores), Fact::Cores { count: 1.. }));
    assert!(matches!(
        fact(&r, Check::Memory),
        Fact::Memory { mib: 1000.. }
    ));
    assert!(matches!(
        fact(&r, Check::DiskSize),
        Fact::DiskSize { gib: 1.. }
    ));
    assert!(matches!(
        fact(&r, Check::DiskDelay),
        Fact::DiskDelay { p95_us: 1.. }
    ));

    // The machine goes away. For up to 45 seconds the system believes the last answer; after that a
    // remembered neighbour is asked again and not believed.
    drop(s);
    let gone = Instant::now();
    loop {
        let r = check(no_dns(), vec![address(&there)]).await;
        if fact(&r, Check::AddressFree) == (&Fact::AddressFree { free: true }) {
            break;
        }
        assert!(gone.elapsed() < Duration::from_secs(75), "still believed");
    }
    "C5 machine and neighbours"
}
