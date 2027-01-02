//! Which addresses the vault may contact for a check. Names are looked up first; every address is
//! judged by its number, never by its spelling.
use crate::facts::Fault;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A name or an address as an administrator or the DNS gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    Ip(IpAddr),
    /// Lower case, without the dot at the end.
    Name(String),
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Name(n) => f.write_str(n),
        }
    }
}

impl Host {
    pub fn parse(text: &str) -> Result<Self, Fault> {
        let text = text.trim_matches(' ');
        let bare = text
            .strip_prefix('[')
            .and_then(|t| t.strip_suffix(']'))
            .unwrap_or(text);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Ok(Self::Ip(canonical(ip)));
        }
        let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
        let label = |l: &str| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        };
        let last = name.rsplit('.').next().unwrap_or_default();
        // "127.1" and "0x7f000001" are addresses for some programs. No real name ends like that.
        let number = last.chars().all(|c| c.is_ascii_digit()) || last.starts_with("0x");
        if name.len() > 253 || !name.split('.').all(label) || number {
            return Err(Fault::AddressInvalid);
        }
        if last == "localhost" {
            return Err(Fault::AddressForbidden);
        }
        Ok(Self::Name(name))
    }

    /// "name:port" or "[address]:port".
    pub fn with_port(&self, port: u16) -> String {
        match self {
            Self::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{port}"),
            other => format!("{other}:{port}"),
        }
    }
}

/// An IPv4 address inside an IPv6 one is that IPv4 address.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// IPv4 addresses that a translator or tunnel would reach through this IPv6 address.
fn inner_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();
    let join = |a: u16, b: u16| {
        let ([a, b], [c, d]) = (a.to_be_bytes(), b.to_be_bytes());
        Ipv4Addr::new(a, b, c, d)
    };
    match s {
        // Compatible form, also covers :: and ::1.
        [0, 0, 0, 0, 0, 0, a, b] => Some(join(a, b)),
        // NAT64, well-known and local prefix.
        [0x64, 0xff9b, 0, 0, 0, 0, a, b] | [0x64, 0xff9b, 1, _, _, _, a, b] => Some(join(a, b)),
        // 6to4.
        [0x2002, a, b, ..] => Some(join(a, b)),
        _ => None,
    }
}

fn special_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || a >= 240
        // Metadata services outside of the link-local range: Azure, Oracle, Alibaba.
        || ip == Ipv4Addr::new(168, 63, 129, 16)
        || (a, b, c) == (192, 0, 0)
        || ip == Ipv4Addr::new(100, 100, 100, 200)
}

fn special_v6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_unicast_link_local()
        // Teredo hides an IPv4 address.
        || (ip.segments()[0] == 0x2001 && ip.segments()[1] == 0)
        // Metadata services: AWS, Google.
        || ip == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)
        || ip == Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254)
}

/// The rule for one run: the addresses that belong to the vault at this moment.
#[derive(Debug, Clone)]
pub struct TargetPolicy {
    own: Vec<IpAddr>,
}

impl TargetPolicy {
    pub fn new(own: impl IntoIterator<Item = IpAddr>) -> Self {
        Self {
            own: own.into_iter().map(canonical).collect(),
        }
    }

    pub fn is_own(&self, ip: IpAddr) -> bool {
        self.own.contains(&canonical(ip))
    }

    /// The address to connect to.
    pub fn check(&self, ip: IpAddr) -> Result<IpAddr, Fault> {
        let ip = canonical(ip);
        let special = match ip {
            IpAddr::V4(v4) => special_v4(v4),
            IpAddr::V6(v6) => {
                special_v6(v6)
                    || inner_v4(v6).is_some_and(|v4| special_v4(v4) || self.is_own(v4.into()))
            }
        };
        if special || self.is_own(ip) {
            Err(Fault::AddressForbidden)
        } else {
            Ok(ip)
        }
    }
}
