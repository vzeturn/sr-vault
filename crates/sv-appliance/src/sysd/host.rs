//! Puts typed settings into effect.
use crate::cmd::Runner;
use crate::commit::Host;
use crate::config::{Ipv4, NetConfig, Outbound, SystemConfig};
use crate::firewall::{self, Bans};
use crate::proto::Interface;
use crate::{render, secret};
use std::fs;
use std::net::IpAddr;
use std::path::Path;

/// Every place on the machine that the helper touches, so that tests can use a temporary directory.
#[derive(Debug, Clone)]
pub struct Paths {
    pub state: String,
    pub run: String,
    pub staging: String,
    pub vault: String,
    pub networkd: String,
    pub timesyncd: String,
    /// The last time that the service of the time servers saw. At its start it moves the clock there, but never back.
    pub kept_time: String,
    pub netif: String,
    pub zoneinfo: String,
    pub esp: String,
    pub update_key: String,
    pub version: String,
    pub boot_id: String,
}

impl Paths {
    pub fn system() -> Self {
        Self {
            state: crate::STATE_DIR.into(),
            run: "/run/sv".into(),
            staging: crate::STAGING_DIR.into(),
            vault: crate::VAULT_DIR.into(),
            networkd: "/run/systemd/network".into(),
            timesyncd: "/run/systemd/timesyncd.conf.d".into(),
            kept_time: "/var/lib/systemd/timesync/clock".into(),
            netif: "/run/systemd/netif/state".into(),
            zoneinfo: "/usr/share/zoneinfo".into(),
            esp: "/run/sv-esp".into(),
            update_key: crate::UPDATE_KEY.into(),
            version: crate::VERSION_FILE.into(),
            boot_id: "/proc/sys/kernel/random/boot_id".into(),
        }
    }
}

pub struct Real<'a, R: Runner> {
    pub runner: &'a R,
    pub paths: &'a Paths,
    pub bans: &'a Bans,
    /// Servers that the vault itself may contact.
    pub outbound: &'a [Outbound],
    /// Network settings that are in effect, to leave the links alone when only the firewall changes.
    pub last: &'a mut Option<NetConfig>,
    /// Set the host name and the like only on a real system.
    pub live: bool,
}

pub fn boot_ms() -> u64 {
    #[cfg(target_os = "linux")]
    let clock = nix::time::ClockId::CLOCK_BOOTTIME;
    #[cfg(not(target_os = "linux"))]
    let clock = nix::time::ClockId::CLOCK_MONOTONIC;
    // The clock always exists; if it did not, time would stand still and only the console could confirm.
    nix::time::clock_gettime(clock).map_or(0, |t| {
        t.tv_sec() as u64 * 1000 + t.tv_nsec() as u64 / 1_000_000
    })
}

pub fn wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

pub fn interfaces<R: Runner>(r: &R) -> Vec<Interface> {
    let Ok(text) = r.run("ip", &["-json", "address"], None) else {
        return vec![];
    };
    let list: Vec<serde_json::Value> = serde_json::from_str(&text).unwrap_or_default();
    let get = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap_or_default().to_owned();
    list.iter()
        .filter(|v| v["link_type"] == "ether")
        .map(|v| Interface {
            name: get(v, "ifname"),
            mac: get(v, "address"),
            up: v["flags"]
                .as_array()
                .is_some_and(|f| f.iter().any(|x| x == "LOWER_UP")),
            addresses: v["addr_info"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|a| a["scope"] == "global")
                .map(|a| format!("{}/{}", get(a, "local"), a["prefixlen"]))
                .collect(),
        })
        .collect()
}

/// Name servers of the DHCP lease, from the state file of systemd-networkd.
pub fn lease_dns(path: &str) -> Vec<IpAddr> {
    let text = fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .filter_map(|l| l.strip_prefix("DNS="))
        .flat_map(str::split_ascii_whitespace)
        .filter_map(|v| v.parse().ok())
        .filter(|ip: &IpAddr| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
        .take(3)
        .collect()
}

impl<R: Runner> Real<'_, R> {
    /// Loads the rules and writes resolv.conf: both follow the same list of name servers.
    pub fn load_firewall(&self, c: &SystemConfig) -> Result<(), String> {
        let dns = if c.network.ipv4 == Ipv4::Dhcp && c.network.dns.is_empty() {
            lease_dns(&self.paths.netif)
        } else {
            c.network.dns.clone()
        };
        let mut fw = c.firewall.clone();
        fw.outbound.extend_from_slice(self.outbound);
        let text = firewall::ruleset(&c.network, &fw, &dns, &self.bans.list(boot_ms()));
        self.runner
            .run("nft", &["-f", "-"], Some(text.as_bytes()))
            .map_err(|e| e.to_string())?;
        Self::write(
            format!("{}/resolv.conf", self.paths.run),
            &render::resolv_conf(&dns, &c.network),
        )
    }

    /// Settings file of sr-vaultd. The server reads it at its start.
    pub fn write_vaultd(&self, n: Option<&NetConfig>) -> Result<(), String> {
        Self::write(
            format!("{}/sr-vaultd.toml", self.paths.run),
            &render::vaultd(n),
        )
    }

    fn write(path: String, text: &str) -> Result<(), String> {
        crate::store::write_bytes(Path::new(&path), text.as_bytes(), 0o644)
            .map_err(|e| format!("{path}: {e}"))
    }
}

impl<R: Runner> Host for Real<'_, R> {
    fn apply(&mut self, c: &SystemConfig) -> Result<(), String> {
        let run = |p, a: &[&str]| self.runner.run(p, a, None).map_err(|e| e.to_string());
        let zone = format!("{}/{}", self.paths.zoneinfo, c.timezone);
        if !Path::new(&zone).is_file() {
            return Err(format!("time zone {} does not exist", c.timezone));
        }
        // The rules come first: the new address is never reachable under the old, maybe wider, rules.
        self.load_firewall(c)?;
        self.write_vaultd(Some(&c.network))?;
        if self.last.as_ref() != Some(&c.network) {
            for f in fs::read_dir(&self.paths.networkd)
                .map_err(|e| e.to_string())?
                .flatten()
            {
                if f.file_name().to_string_lossy().contains("-sv") {
                    fs::remove_file(f.path()).map_err(|e| e.to_string())?;
                }
            }
            for (name, text) in render::networkd(&c.network) {
                Self::write(format!("{}/{name}", self.paths.networkd), &text)?;
            }
            Self::write(
                format!("{}/sv.conf", self.paths.timesyncd),
                &render::timesyncd(&c.network),
            )?;
            // From here the old state is gone: a failure must lead to a complete new try.
            let before = self.last.take();
            run(
                "systemctl",
                &[
                    "stop",
                    "systemd-networkd.service",
                    "systemd-networkd.socket",
                ],
            )?;
            for old in before.iter().chain([&c.network]) {
                if old.vlan.is_some() {
                    let _ = run("ip", &["link", "delete", render::VLAN_DEVICE]);
                }
                let _ = run("ip", &["address", "flush", "dev", old.interface.as_str()]);
            }
            if self.live {
                nix::unistd::sethostname(c.network.hostname.as_str())
                    .map_err(|e| format!("host name: {e}"))?;
            }
            run("systemctl", &["restart", "systemd-networkd.service"])?;
            run("systemctl", &["restart", "systemd-timesyncd.service"])?;
            *self.last = Some(c.network.clone());
        }
        let link = format!("{}/localtime", self.paths.run);
        let tmp = format!("{link}.new");
        let _ = fs::remove_file(&tmp);
        std::os::unix::fs::symlink(&zone, &tmp)
            .and_then(|()| fs::rename(&tmp, &link))
            .map_err(|e| format!("time zone: {e}"))
    }
    fn boot_ms(&self) -> u64 {
        boot_ms()
    }
    fn boot_id(&self) -> String {
        fs::read_to_string(&self.paths.boot_id)
            .unwrap_or_default()
            .trim()
            .to_owned()
    }
    fn wall_ms(&self) -> i64 {
        wall_ms()
    }
    fn new_id(&self) -> Result<String, String> {
        secret::random::<12>()
            .map(|b| secret::hex(&b))
            .map_err(|e| e.to_string())
    }
}
