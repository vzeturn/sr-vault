//! Typed settings of the appliance. Every value is checked when it is parsed ([`crate::values`]) and again as a whole by `check`.
use crate::values::{DnsName, HostName, IfName, Invalid, TimeZone, invalid};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Ipv4 {
    Dhcp,
    Static {
        address: Ipv4Net,
        gateway: Option<Ipv4Addr>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv6 {
    pub address: Ipv6Net,
    pub gateway: Option<Ipv6Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetConfig {
    pub interface: IfName,
    pub hostname: HostName,
    pub ipv4: Ipv4,
    pub ipv6: Option<Ipv6>,
    pub dns: Vec<IpAddr>,
    pub search_domains: Vec<DnsName>,
    /// Addresses only: the firewall opens the way to exactly these, and a name could change under it.
    pub ntp: Vec<IpAddr>,
    pub vlan: Option<u16>,
}

fn host_of(net: Ipv4Net, ip: Ipv4Addr) -> bool {
    net.contains(&ip) && ip != net.network() && ip != net.broadcast()
}

impl NetConfig {
    pub fn check(&self) -> Result<(), Invalid> {
        if let Ipv4::Static { address, gateway } = &self.ipv4 {
            let ip = address.addr();
            if !(8..=30).contains(&address.prefix_len()) {
                return Err(invalid("address", "the prefix must be from /8 to /30"));
            }
            if ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unspecified()
                || ip.is_link_local()
                || ip.octets()[0] >= 224
            {
                return Err(invalid("address", "is not a usable host address"));
            }
            if !host_of(*address, ip) {
                return Err(invalid(
                    "address",
                    "is the network or broadcast address of its subnet",
                ));
            }
            if let Some(gw) = gateway {
                if *gw == ip {
                    return Err(invalid("gateway", "is the same as the address"));
                }
                if !host_of(*address, *gw) {
                    return Err(invalid("gateway", "is not in the subnet of the address"));
                }
            }
        }
        if let Some(v6) = &self.ipv6 {
            let ip = v6.address.addr();
            if ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unspecified()
                || !(16..=127).contains(&v6.address.prefix_len())
            {
                return Err(invalid("ipv6", "is not a usable host address"));
            }
            if let Some(gw) = v6.gateway {
                let link_local = gw.segments()[0] & 0xffc0 == 0xfe80;
                if gw == ip || gw.is_multicast() || !(link_local || v6.address.contains(&gw)) {
                    return Err(invalid(
                        "ipv6",
                        "the gateway must be in the subnet or link-local",
                    ));
                }
            }
        }
        check_servers("dns", &self.dns, 3)?;
        check_servers("ntp", &self.ntp, 4)?;
        if self.search_domains.len() > 6 {
            return Err(invalid("search_domains", "at most 6"));
        }
        if self.vlan.is_some_and(|v| !(1..=4094).contains(&v)) {
            return Err(invalid("vlan", "must be from 1 to 4094"));
        }
        Ok(())
    }

    /// Static address, when there is one.
    pub fn static_ip(&self) -> Option<Ipv4Addr> {
        match &self.ipv4 {
            Ipv4::Static { address, .. } => Some(address.addr()),
            Ipv4::Dhcp => None,
        }
    }
}

fn check_servers(field: &'static str, list: &[IpAddr], max: usize) -> Result<(), Invalid> {
    if list.len() > max {
        return Err(invalid(field, format!("at most {max}")));
    }
    if list
        .iter()
        .any(|ip| ip.is_unspecified() || ip.is_multicast() || ip.is_loopback())
    {
        return Err(invalid(field, "is not a usable server address"));
    }
    Ok(())
}

/// The form used by the HTTP API. IPv6 is not part of it yet: a change through it keeps the IPv6 settings of `base`.
pub fn from_api(
    s: &sv_types::NetworkSettings,
    base: Option<&NetConfig>,
) -> Result<NetConfig, Invalid> {
    let ips = |field: &'static str, l: &[String]| -> Result<Vec<IpAddr>, Invalid> {
        l.iter()
            .map(|v| {
                v.parse()
                    .map_err(|_| invalid(field, "is not an IP address"))
            })
            .collect()
    };
    let ipv4 = if s.dhcp {
        Ipv4::Dhcp
    } else {
        let address = s
            .address
            .as_deref()
            .ok_or_else(|| invalid("address", "is missing"))?;
        Ipv4::Static {
            address: address
                .parse()
                .map_err(|_| invalid("address", "must look like 10.0.0.20/24"))?,
            gateway: match s.gateway.as_deref().filter(|g| !g.is_empty()) {
                Some(g) => Some(
                    g.parse()
                        .map_err(|_| invalid("gateway", "is not an IPv4 address"))?,
                ),
                None => None,
            },
        }
    };
    let net = NetConfig {
        interface: IfName::parse(&s.interface)?,
        hostname: HostName::parse(&s.hostname)?,
        ipv4,
        ipv6: base.and_then(|b| b.ipv6.clone()),
        dns: ips("dns", &s.dns)?,
        search_domains: s
            .search_domains
            .iter()
            .map(|d| DnsName::parse(d))
            .collect::<Result<_, _>>()?,
        ntp: ips("ntp", &s.ntp)?,
        vlan: s.vlan,
    };
    net.check()?;
    Ok(net)
}

pub fn to_api(n: &NetConfig) -> sv_types::NetworkSettings {
    let (dhcp, address, gateway) = match &n.ipv4 {
        Ipv4::Dhcp => (true, None, None),
        Ipv4::Static { address, gateway } => (
            false,
            Some(address.to_string()),
            gateway.map(|g| g.to_string()),
        ),
    };
    sv_types::NetworkSettings {
        interface: n.interface.to_string(),
        hostname: n.hostname.to_string(),
        dhcp,
        address,
        gateway,
        dns: n.dns.iter().map(ToString::to_string).collect(),
        search_domains: n.search_domains.iter().map(ToString::to_string).collect(),
        ntp: n.ntp.iter().map(ToString::to_string).collect(),
        vlan: n.vlan,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
}

/// One allowed destination for traffic from the vault (LDAP, syslog, rotation targets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outbound {
    pub proto: Proto,
    pub net: IpNet,
    pub port: u16,
}

/// Enough for the servers of one company, too few to open a network address by address.
pub const MAX_SERVERS: usize = 128;

impl Outbound {
    /// One server and one port over TCP. None for an address that is no single other machine.
    #[must_use]
    pub fn server(ip: IpAddr, port: u16) -> Option<Self> {
        let one = Self {
            proto: Proto::Tcp,
            net: ip.to_canonical().into(),
            port,
        };
        one.is_server().then_some(one)
    }

    #[must_use]
    pub fn is_server(&self) -> bool {
        let ip = self.net.addr().to_canonical();
        // Link-local: hypervisors and clouds answer there for the machine itself.
        let (broadcast, link_local) = match ip {
            IpAddr::V4(v) => (v.is_broadcast(), v.is_link_local()),
            IpAddr::V6(v) => (false, v.is_unicast_link_local()),
        };
        self.proto == Proto::Tcp
            && self.port != 0
            && self.net.prefix_len() == self.net.max_prefix_len()
            && !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || broadcast
                || link_local)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallConfig {
    /// Subnets that may reach the vault (443 and 8443). Both lists empty: any address.
    pub clients: Vec<IpNet>,
    /// Subnets of administrators. This version has one list: empty, or the same networks as `clients`.
    pub admins: Vec<IpNet>,
    pub outbound: Vec<Outbound>,
    pub max_connections_per_ip: u32,
    pub new_connections_per_second: u32,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            clients: vec![],
            admins: vec![],
            outbound: vec![],
            max_connections_per_ip: 128,
            new_connections_per_second: 50,
        }
    }
}

impl FirewallConfig {
    pub fn check(&self) -> Result<(), Invalid> {
        if self.clients.len() > 256 || self.admins.len() > 256 || self.outbound.len() > 1024 {
            return Err(invalid("firewall", "too many entries"));
        }
        // The server cannot tell administrators from other clients yet: a second list would promise what nothing enforces.
        let within =
            |a: &[IpNet], b: &[IpNet]| a.iter().all(|n| b.iter().any(|m| m.trunc() == n.trunc()));
        if !self.admins.is_empty()
            && !(within(&self.admins, &self.clients) && within(&self.clients, &self.admins))
        {
            return Err(invalid(
                "admins",
                "version 0.1.0 has one list of networks for the vault and its administration: leave admins empty",
            ));
        }
        for o in &self.outbound {
            if o.port == 0 {
                return Err(invalid("outbound", "port 0 is not allowed"));
            }
            if o.net.prefix_len() < 8
                || o.net.addr().is_unspecified()
                || o.net.addr().is_multicast()
            {
                return Err(invalid("outbound", "the destination is too wide"));
            }
        }
        if !(4..=10_000).contains(&self.max_connections_per_ip)
            || !(1..=10_000).contains(&self.new_connections_per_second)
        {
            return Err(invalid("firewall", "a limit is out of range"));
        }
        Ok(())
    }
}

/// Everything that a change can lock an administrator out with, changed as one unit under commit-confirm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemConfig {
    pub network: NetConfig,
    pub firewall: FirewallConfig,
    pub timezone: TimeZone,
}

impl SystemConfig {
    pub fn check(&self) -> Result<(), Invalid> {
        self.network.check()?;
        self.firewall.check()
    }
}
