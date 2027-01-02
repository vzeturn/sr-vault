//! Cases of "Commit-confirm" in docs/tests/sv-appliance.md.
use super::*;
use crate::config::{FirewallConfig, Ipv4, Ipv6, NetConfig};

const OLD: &str = "192.0.2.10/24";
const NEW: &str = "192.0.2.20/24";
const V6: &str = "2001:db8::10/64";

#[derive(Default)]
struct Machine {
    now: u64,
    applied: Vec<SystemConfig>,
}

impl Host for Machine {
    fn apply(&mut self, c: &SystemConfig) -> Result<(), String> {
        self.applied.push(c.clone());
        Ok(())
    }
    fn boot_ms(&self) -> u64 {
        self.now
    }
    fn boot_id(&self) -> String {
        "boot-1".to_owned()
    }
    fn wall_ms(&self) -> i64 {
        0
    }
    fn new_id(&self) -> Result<String, String> {
        Ok(format!("change-{}", self.applied.len()))
    }
}

fn config(v4: &str, v6: Option<&str>) -> SystemConfig {
    SystemConfig {
        network: NetConfig {
            interface: "eth0".to_owned().try_into().unwrap(),
            hostname: "vault".to_owned().try_into().unwrap(),
            ipv4: Ipv4::Static {
                address: v4.parse().unwrap(),
                gateway: None,
            },
            ipv6: v6.map(|a| Ipv6 {
                address: a.parse().unwrap(),
                gateway: None,
            }),
            dns: vec![],
            search_domains: vec![],
            ntp: vec![],
            vlan: None,
        },
        firewall: FirewallConfig::default(),
        timezone: "UTC".to_owned().try_into().unwrap(),
    }
}

/// A machine that uses `old`, while `new` waits for its confirmation.
struct Case {
    commit: Commit,
    machine: Machine,
    id: String,
    _dir: tempfile::TempDir,
}

fn waiting(old: SystemConfig, new: SystemConfig) -> Case {
    let dir = tempfile::tempdir().unwrap();
    let mut machine = Machine::default();
    let mut commit = Commit {
        dir: dir.path().to_owned(),
        committed: old,
        pending: None,
        returning: false,
    };
    let id = commit.begin(&mut machine, new).unwrap().change_id;
    Case {
        commit,
        machine,
        id,
        _dir: dir,
    }
}

impl Case {
    fn confirm(&mut self, over: &str) -> Result<(), CommitError> {
        let ip = over.parse().unwrap();
        self.commit.confirm(&mut self.machine, &self.id, Some(ip))
    }
}

#[test]
fn a_change_holds_only_with_its_confirmation_in_time() {
    let (old, new) = (config(OLD, None), config(NEW, None));
    let mut c = waiting(old.clone(), new.clone());
    c.confirm("192.0.2.20").unwrap();
    assert_eq!(c.commit.committed(), &new);
    let twice = c.confirm("192.0.2.20");
    assert!(matches!(twice, Err(CommitError::NoSuchChange)));

    let mut c = waiting(old.clone(), new.clone());
    c.machine.now = WINDOW_MS - 1;
    assert_eq!(c.commit.tick(&mut c.machine), None);
    c.machine.now = WINDOW_MS;
    let back = c.commit.tick(&mut c.machine);
    assert!(matches!(back, Some(Outcome::Returned { .. })));
    assert_eq!(c.machine.applied.last(), Some(&old));

    let mut c = waiting(old.clone(), new);
    c.machine.now = WINDOW_MS;
    let late = c.confirm("192.0.2.20");
    assert!(matches!(late, Err(CommitError::NoSuchChange)));
    assert_eq!(c.commit.committed(), &old);
}

#[test]
fn attack_an_address_of_before_confirms_nothing() {
    let new = || config(NEW, Some(V6));
    let mut c = waiting(config(OLD, Some(V6)), new());
    for old in ["192.0.2.10", "2001:db8::10", "127.0.0.1", "::1"] {
        let r = c.confirm(old);
        assert!(matches!(r, Err(CommitError::WrongAddress)), "{old}");
    }
    c.confirm("::ffff:192.0.2.20").unwrap();

    // Another IPv6 address is a new one, and with the same IPv4 address both are in use as before.
    let mut c = waiting(config(OLD, Some("2001:db8::99/64")), new());
    c.confirm("2001:db8::10").unwrap();
    let mut same = config(OLD, Some(V6));
    same.network.dns = vec!["192.0.2.2".parse().unwrap()];
    let mut c = waiting(config(OLD, Some(V6)), same);
    c.confirm("2001:db8::10").unwrap();
}
