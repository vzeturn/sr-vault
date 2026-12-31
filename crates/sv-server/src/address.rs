//! How people reach this server (docs/tests/sv-server.md, Q8 to Q12). The machine knows the address of its own network card;
//! behind a forwarded port, a load balancer or a name in the DNS people open another one. An administrator tells it
//! once, here, and the certificate of the internal CA and the addresses given to an identity provider follow.
//!
//! The file lies beside the certificate and not in the vault: the certificate is made while the vault is sealed. It
//! holds nothing that the certificate does not show to everybody.
use crate::certificate::good_name;
use crate::config::Config;
use crate::error::Fail;
use std::net::{IpAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{PoisonError, RwLock};
use sv_types::VaultAddress;

const FILE: &str = "address.json";
const NAMES: usize = 20;

fn no(text: &'static str) -> Fail {
    Fail::invalid_because(text)
}

pub struct Address {
    file: PathBuf,
    now: RwLock<VaultAddress>,
}

/// One way of writing a name: small letters, and an address as the certificate has it.
#[must_use]
pub fn tidy(name: &str) -> String {
    let name = name.trim().trim_start_matches('[').trim_end_matches(']');
    match name.parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => name.to_ascii_lowercase(),
    }
}

/// The host of "https://host[:port]", and the port when it is not the usual one.
fn parts(url: &str) -> Option<(String, Option<u16>)> {
    let rest = url.trim().strip_prefix("https://")?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (host, port) = match rest.strip_prefix('[') {
        Some(v6) => {
            let (host, after) = v6.split_once(']')?;
            host.parse::<std::net::Ipv6Addr>().ok()?;
            (
                host,
                after
                    .strip_prefix(':')
                    .or(after.is_empty().then_some("443"))?,
            )
        }
        None => rest.split_once(':').unwrap_or((rest, "443")),
    };
    let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
    Some((tidy(host), (port != 443).then_some(port)))
}

/// A name that a browser can open: "10.0.2" is no address and no name.
fn usable(name: &str) -> bool {
    let good = match name.parse::<IpAddr>() {
        Ok(ip) => !ip.is_unspecified() && !ip.is_multicast(),
        Err(_) => good_name(name) && !name.starts_with('*'),
    };
    good && as_browsers_write_it(name)
}

/// Browsers write some hosts in another way ("0x7f.1" becomes "127.0.0.1") and refuse others ("vault.10"). An identity
/// provider would then see another address than the one that was told.
fn as_browsers_write_it(host: &str) -> bool {
    let told = format!("{}/", origin(host, None));
    url::Url::parse(&told).is_ok_and(|u| u.as_str() == told)
}

fn origin(host: &str, port: Option<u16>) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    port.map_or_else(
        || format!("https://{host}"),
        |p| format!("https://{host}:{p}"),
    )
}

/// Brings what was typed into one form, or says what is wrong with it.
pub fn check(a: &VaultAddress) -> Result<VaultAddress, Fail> {
    let url = match a.url.trim() {
        "" => String::new(),
        url => {
            let known = parts(url).filter(|(host, _)| usable(host));
            let (host, port) = known.ok_or(no(
                "The address begins with https:// and holds only a name or an IP address, perhaps with a port.",
            ))?;
            origin(&host, port)
        }
    };
    let mut names: Vec<String> = a.names.iter().map(|n| tidy(n)).collect();
    names.retain(|n| !n.is_empty());
    names.sort();
    names.dedup();
    if names.len() > NAMES || !names.iter().all(|n| usable(n)) {
        return Err(no(
            "At most 20 further names or IP addresses, without https://, port or path.",
        ));
    }
    Ok(VaultAddress { url, names })
}

/// The new address, and among its further names the host of every sign-in address in use that would else fall out of
/// the certificate `have`: browsers that know the vault give no way past a wrong certificate.
pub fn keeping(
    mut new: VaultAddress,
    in_use: &[String],
    have: &[String],
) -> Result<VaultAddress, Fail> {
    let hosts = in_use.iter().filter_map(|url| {
        let url = url::Url::parse(url).ok()?;
        url.host_str().map(tidy)
    });
    new.names.extend(hosts.filter(|h| have.contains(h)));
    let main = parts(&new.url).map(|(host, _)| host);
    new.names.retain(|n| Some(n) != main.as_ref());
    check(&new)
}

impl Address {
    /// A file that cannot be read counts as nothing told: the server has to start.
    pub fn open(dir: &Path) -> Self {
        let file = dir.join(FILE);
        let now = match std::fs::read(&file) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .ok()
                .and_then(|a| check(&a).ok())
                .unwrap_or_else(|| {
                    tracing::error!(
                        "the address of the vault cannot be read; it has to be saved again"
                    );
                    VaultAddress::default()
                }),
            Err(_) => VaultAddress::default(),
        };
        Self {
            file,
            now: RwLock::new(now),
        }
    }

    #[must_use]
    pub fn get(&self) -> VaultAddress {
        let now = self.now.read().unwrap_or_else(PoisonError::into_inner);
        now.clone()
    }

    /// `new` went through [`check`].
    pub fn set(&self, new: VaultAddress) -> std::io::Result<()> {
        let json = serde_json::to_vec(&new)?;
        crate::tls::write_private(&self.file, &json)?;
        *self.now.write().unwrap_or_else(PoisonError::into_inner) = new;
        Ok(())
    }

    /// "https://name", without a slash at the end. It comes from what an administrator told or from the machine, never from
    /// a request: that could send the answers of an identity provider to somebody else.
    #[must_use]
    pub fn origin(&self, config: &Config) -> String {
        let told = self.get().url;
        if told.is_empty() {
            let (names, _) = config.machine_now();
            let own = names.first().map_or("localhost", String::as_str);
            return origin(&tidy(own), None);
        }
        told
    }

    /// The host of the address and the further names: what people told, and so what a certificate from outside can
    /// hold. Empty as long as no address was told.
    pub fn told_names(&self) -> Vec<String> {
        let told = self.get();
        let Some((host, _)) = parts(&told.url) else {
            return Vec::new();
        };
        let mut out = vec![host];
        for name in told.names {
            if !out.contains(&name) {
                out.push(name);
            }
        }
        out
    }

    /// What the certificate of the internal CA has to hold. The first is its common name. The second value is false while the
    /// machine does not know its own address: then nothing may be taken out.
    #[must_use]
    pub fn wanted(&self, config: &Config) -> (Vec<String>, bool) {
        let told = self.get();
        let (machine, with_own) = config.machine_now();
        let (own, sure) = match with_own.then(own_address) {
            None => (None, true),
            Some(found) => (found.map(|a| a.to_string()), found.is_some()),
        };
        let first = parts(&told.url).map(|(host, _)| host);
        let mut out: Vec<String> = Vec::new();
        for name in first
            .into_iter()
            .chain(machine.iter().map(|n| tidy(n)))
            .chain(own)
            .chain(told.names)
        {
            if !out.contains(&name) {
                out.push(name);
            }
        }
        (out, sure)
    }
}

/// The address of the network card that the way out goes over, for a machine that gets it by DHCP. Nothing is sent: a
/// UDP socket only looks up the way. The address asked for is one that exists nowhere (RFC 5737).
fn own_address() -> Option<IpAddr> {
    let s = UdpSocket::bind(("0.0.0.0", 0)).ok()?;
    s.connect(("192.0.2.1", 9)).ok()?;
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}
