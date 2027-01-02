//! A throw-away directory (Samba) and log server at the address that the machine sees as its gateway.
use super::ways::HOST;
use crate::Res;
use crate::docker::Container;
use crate::vm::{Host, OTHER, OTHER_HOST};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use sv_appliance::secret::{SecretText, code};

const DOCKERFILE: &str = include_str!("../../../crates/sv-auth/tests/samba/Dockerfile");
const LOG_PORT: u16 = 6514;
const REACHED: &str = "/vm/other-reached";
/// A second name of the directory. It moves to the other server.
const MOVES: &str = "dc2";

/// A CA and the certificate of one server. Each container makes its own; no key leaves it.
const CERTIFICATES: &str = r#"
umask 077; mkdir -p /tmp/ca && cd /tmp/ca || exit 1
new="-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes"
openssl req -x509 $new -days 2 -subj "/CN=Test CA" -keyout authority.pem -out ca.pem &&
openssl req $new -subj "/CN=dc1.vault.test" -keyout key.pem -out request.pem &&
printf "subjectAltName=DNS:dc1.vault.test,IP:10.0.2.2\nbasicConstraints=CA:FALSE\n" > names &&
openssl x509 -req -in request.pem -CA ca.pem -CAkey authority.pem -CAcreateserial -days 2 -extfile names -out cert.pem
"#;
const LOG_SERVER: &str = r#"
socat -u OPENSSL-LISTEN:6514,bind=127.0.0.1,fork,reuseaddr,cert=/tmp/ca/cert.pem,key=/tmp/ca/key.pem,verify=0 \
    OPEN:/vm/log-server.txt,creat,append </dev/null >/dev/null 2>&1 &
"#;
const SAMBA: &str = r#"
umask 077; mkdir -p /var/lib/samba/private/tls && cp /tmp/ca/*.pem /var/lib/samba/private/tls/ || exit 1
samba --foreground --no-process-group --debug-stdout </dev/null >/tmp/log 2>&1 &
"#;
/// The container of the machine asks this directory for names, and so does the machine.
const NAMES: &str = "echo nameserver 127.0.0.1 > /etc/resolv.conf";
const ANSWERS: &str = "openssl s_client -connect 127.0.0.1:636 -CAfile /tmp/ca/ca.pem -verify_return_error </dev/null";

pub(super) struct Servers {
    dc: Container,
    admin: SecretText,
    directory_ca: String,
    log_ca: String,
    service: SecretText,
    /// The password of alice.
    pub person: SecretText,
}

fn password() -> Res<SecretText> {
    // Lower case too, for the rules of the directory.
    Ok(SecretText::new(format!("Aa1-{}", code(3)?.expose())))
}

/// Makes the certificates in this container and gives the one of the CA.
fn authority(c: &Container) -> Res<String> {
    c.quiet(&[], &["sh", "-c", CERTIFICATES])?;
    c.output(&["openssl", "x509", "-in", "/tmp/ca/ca.pem"])
}

impl Servers {
    pub fn start(h: &Host) -> Res<Self> {
        let log_ca = authority(&h.c)?;
        h.c.run(&["sh", "-c", LOG_SERVER])?;
        let dc = h.c.beside("vm-directory", "sv-test-samba", DOCKERFILE)?;
        let directory_ca = authority(&dc)?;
        let (admin, service, person) = (password()?, password()?, password()?);
        dc.quiet(&[], &["rm", "-f", "/etc/samba/smb.conf"])?;
        dc.quiet(
            &[],
            &[
                "samba-tool",
                "domain",
                "provision",
                "--realm=VAULT.TEST",
                "--domain=VAULT",
                "--server-role=dc",
                "--dns-backend=SAMBA_INTERNAL",
                "--host-name=dc1",
                &format!("--host-ip={HOST}"),
                &format!("--adminpass={}", admin.expose()),
                "--option=vfs objects = dfs_samba4 acl_xattr xattr_tdb",
                "--option=interfaces = lo",
            ],
        )?;
        for (name, password) in [("svc-vault", &service), ("alice", &person)] {
            dc.quiet(
                &[],
                &["samba-tool", "user", "create", name, password.expose()],
            )?;
        }
        dc.run(&["sh", "-c", SAMBA])?;
        h.c.run(&["sh", "-c", NAMES])?;
        let end = Instant::now() + Duration::from_secs(90);
        while !(dc.succeeds(&["sh", "-c", ANSWERS])
            && h.c.succeeds(&["getent", "hosts", "dc1.vault.test"]))
        {
            if Instant::now() > end {
                let log = dc.output(&["tail", "-20", "/tmp/log"])?;
                return Err(format!("the directory of the test does not answer:\n{log}").into());
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        Ok(Self {
            dc,
            admin,
            directory_ca,
            log_ca,
            service,
            person,
        })
    }

    /// The settings of the directory, by its name.
    pub fn directory(&self) -> Value {
        json!({ "mode": "always", "urls": ["ldaps://dc1.vault.test:636"], "start_tls": false,
            "ca_pem": self.directory_ca, "bind_dn": "CN=svc-vault,CN=Users,DC=vault,DC=test",
            "bind_password": self.service.expose(), "base_dn": "DC=vault,DC=test", "group_base_dn": "",
            "user_filter": "(&(objectCategory=person)(objectClass=user)(sAMAccountName={user}))" })
    }

    /// The settings of the log server, by its address.
    pub fn log(&self, enabled: bool) -> Value {
        json!({ "enabled": enabled, "host": HOST, "port": LOG_PORT, "ca_pem": self.log_ca })
    }

    /// The directory by its second name, and the log server at the address that this name moves to later.
    pub fn moving(&self, h: &Host) -> Res<(Value, Value)> {
        self.names(&["add", "127.0.0.1", "vault.test", MOVES, "A", HOST])?;
        let program =
            format!("printf '#!/bin/sh\\ntouch {REACHED}\\n' > {OTHER} && chmod 755 {OTHER}");
        h.c.run(&["sh", "-c", &program])?;
        let (mut directory, mut log) = (self.directory(), self.log(true));
        directory["urls"] = json!([format!("ldaps://{MOVES}.vault.test:636")]);
        log["host"] = json!(OTHER_HOST);
        Ok((directory, log))
    }

    /// One wrong password locks a person of the directory, or none ever does.
    pub fn locks_after_one(&self, on: bool) -> Res<()> {
        let threshold = format!("--account-lockout-threshold={}", u8::from(on));
        self.dc.quiet(
            &[],
            &[
                "samba-tool",
                "domain",
                "passwordsettings",
                "set",
                &threshold,
            ],
        )
    }

    /// `step`: disable, enable or unlock.
    pub fn account(&self, step: &str, name: &str) -> Res<()> {
        self.dc.quiet(&[], &["samba-tool", "user", step, name])
    }

    /// The second name means the other server from now on.
    pub fn moves(&self) -> Res<()> {
        self.names(&[
            "update",
            "127.0.0.1",
            "vault.test",
            MOVES,
            "A",
            HOST,
            OTHER_HOST,
        ])
    }

    fn names(&self, step: &[&str]) -> Res<()> {
        let who = format!("--user=Administrator%{}", self.admin.expose());
        let all = [&["samba-tool", "dns"], step, &[&who]].concat();
        self.dc.quiet(&[], &all)
    }

    /// Has anything come through to the other server?
    pub fn other_reached(h: &Host) -> bool {
        h.c.succeeds(&["test", "-e", REACHED])
    }

    /// Waits until a record about this person, written after the first `from` bytes, has arrived.
    pub fn arrived(h: &Host, from: usize, who: &str) -> Res<bool> {
        let end = Instant::now() + h.scale(90);
        loop {
            let new = Self::received(h)?;
            if new.get(from..).is_some_and(|new| new.contains(who)) {
                return Ok(true);
            }
            if Instant::now() > end {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    pub fn received(h: &Host) -> Res<String> {
        h.c.output(&[
            "sh",
            "-c",
            "touch /vm/log-server.txt; cat /vm/log-server.txt",
        ])
    }
}
