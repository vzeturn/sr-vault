//! The rules in a real nftables, in throw-away containers on a network of their own.
//! `cargo test -p sv-appliance firewall_real -- --ignored`
use crate::config::{Outbound, tests::sample};
use crate::firewall::ruleset;
use std::io::Write as _;
use std::process::{Command, Stdio};

const IMAGE: &str = "sv-test-nft";
const DOCKERFILE: &str = "FROM alpine:latest\nRUN apk add --no-cache nftables socat\n";

fn docker(args: &[&str], input: &str) -> Option<String> {
    let mut child = Command::new("docker")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("docker");
    let mut to = child.stdin.take().unwrap();
    // A program that reads nothing may be gone already.
    let _ = to.write_all(input.as_bytes());
    drop(to);
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    out.status.success().then_some(text)
}

/// A network without a way out, and three machines in it.
struct Net(String);

impl Net {
    fn new() -> Self {
        assert!(docker(&["build", "-q", "-t", IMAGE, "-"], DOCKERFILE).is_some());
        let me = Self(format!("sv-test-nft-{}", std::process::id()));
        assert!(docker(&["network", "create", "--internal", &me.0], "").is_some());
        for who in ["vault", "one", "two"] {
            let name = me.name(who);
            let run = [
                "run",
                "-d",
                "--rm",
                "--init",
                "--cap-add",
                "NET_ADMIN",
                "--network",
                &me.0,
                "--name",
                &name,
                IMAGE,
                "sleep",
                "300",
            ];
            assert!(docker(&run, "").is_some());
        }
        for who in ["one", "two"] {
            for port in ["636", "637"] {
                let listen = format!("TCP-LISTEN:{port},fork,reuseaddr");
                assert!(
                    docker(
                        &["exec", "-d", &me.name(who), "socat", &listen, "/dev/null"],
                        ""
                    )
                    .is_some()
                );
            }
        }
        me
    }
    fn name(&self, who: &str) -> String {
        format!("{}-{who}", self.0)
    }
    fn address(&self, who: &str) -> String {
        docker(&["exec", &self.name(who), "hostname", "-i"], "").unwrap()
    }
    fn load(&self, rules: &str) {
        let name = self.name("vault");
        assert!(docker(&["exec", "-i", &name, "nft", "-f", "-"], rules).is_some());
    }
    /// Which of the four ports the vault can connect to.
    fn reached(&self, ips: &[String; 2]) -> Vec<(usize, u16)> {
        let mut out = vec![];
        for (n, ip) in ips.iter().enumerate() {
            for port in [636, 637] {
                let nc = [
                    "exec",
                    &self.name("vault"),
                    "nc",
                    "-z",
                    "-w",
                    "2",
                    ip,
                    &port.to_string(),
                ];
                if docker(&nc, "").is_some() {
                    out.push((n, port));
                }
            }
        }
        out
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        for who in ["vault", "one", "two"] {
            docker(&["rm", "-f", &self.name(who)], "");
        }
        docker(&["network", "rm", &self.0], "");
    }
}

#[test]
#[ignore = "needs docker and the internet for the image"]
fn only_the_server_and_the_port_that_are_named_can_be_reached() {
    let net = Net::new();
    let ips = ["one", "two"].map(|who| net.address(who));
    std::thread::sleep(std::time::Duration::from_secs(1));
    // Without rules all four answer, so what is missing later was stopped by the rules.
    assert_eq!(net.reached(&ips), [(0, 636), (0, 637), (1, 636), (1, 637)]);
    let mut c = sample("10.0.0.20/24");
    let load =
        |c: &crate::config::SystemConfig| net.load(&ruleset(&c.network, &c.firewall, &[], &[]));
    c.firewall.outbound = vec![Outbound::server(ips[0].parse().unwrap(), 636).unwrap()];
    load(&c);
    assert_eq!(net.reached(&ips), [(0, 636)]);
    c.firewall.outbound = vec![];
    load(&c);
    assert_eq!(net.reached(&ips), []);
}
