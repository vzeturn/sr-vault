//! nftables rules from the typed model. The text goes to `nft -f -` on standard input, never to a command line.
use crate::config::{FirewallConfig, Ipv4, NetConfig, Proto};
use crate::values::{Invalid, invalid};
use ipnet::IpNet;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::IpAddr;

/// Browser and API; the second one asks for a client certificate and serves applications only.
const PORTS: &str = "tcp dport { 443, 8443 }";
pub const MAX_BANS: usize = 10_000;
pub const MAX_BAN_SECONDS: u32 = 86_400;

/// Loaded before the network starts: nothing in, nothing out. sv-sysd replaces it in one step.
pub const CLOSED: &str = "table inet sv {}\ndelete table inet sv\ntable inet sv {\n\tchain input { type filter hook input priority filter; policy drop; iif lo accept; }\n\tchain output { type filter hook output priority filter; policy drop; oif lo accept; }\n\tchain forward { type filter hook forward priority filter; policy drop; }\n}\n";

/// Banned address and the boot time in ms at which the ban ends.
#[derive(Debug, Default, Clone)]
pub struct Bans(BTreeMap<IpAddr, u64>);

impl Bans {
    pub fn add(
        &mut self,
        ip: IpAddr,
        seconds: u32,
        now: u64,
        own: &[IpAddr],
    ) -> Result<(), Invalid> {
        self.expire(now);
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || own.contains(&ip) {
            return Err(invalid("ip", "this address cannot be banned"));
        }
        if seconds == 0 || seconds > MAX_BAN_SECONDS {
            return Err(invalid("seconds", "must be from 1 to 86400"));
        }
        if self.0.len() >= MAX_BANS && !self.0.contains_key(&ip) {
            return Err(invalid("ip", "the ban list is full"));
        }
        let end = now + u64::from(seconds) * 1000;
        let e = self.0.entry(ip).or_insert(end);
        *e = (*e).max(end);
        Ok(())
    }
    pub fn remove(&mut self, ip: IpAddr) -> bool {
        self.0.remove(&ip).is_some()
    }
    pub fn expire(&mut self, now: u64) {
        self.0.retain(|_, end| *end > now);
    }
    /// Address and rest time in whole seconds.
    pub fn list(&self, now: u64) -> Vec<(IpAddr, u32)> {
        self.0
            .iter()
            .filter(|(_, end)| **end > now)
            .map(|(ip, end)| {
                (
                    *ip,
                    u32::try_from((end - now).div_ceil(1000)).unwrap_or(MAX_BAN_SECONDS),
                )
            })
            .collect()
    }
}

/// Text for one more ban, without loading everything again.
pub fn ban_element(ip: IpAddr, seconds: u32) -> String {
    let set = if ip.is_ipv4() { "ban4" } else { "ban6" };
    // Add first so that delete cannot fail; the last add sets the new time.
    format!(
        "add element inet sv {set} {{ {ip} }}\ndelete element inet sv {set} {{ {ip} }}\nadd element inet sv {set} {{ {ip} timeout {seconds}s }}\n"
    )
}

fn set(out: &mut String, name: &str, kind: &str, flags: &str, elements: &[String]) {
    let _ = write!(out, "\tset {name} {{ type {kind}; {flags}");
    if !elements.is_empty() {
        let _ = write!(out, " elements = {{ {} }};", elements.join(", "));
    }
    out.push_str(" }\n");
}

fn family(ip: &IpAddr) -> &'static str {
    if ip.is_ipv4() { "ip" } else { "ip6" }
}

/// Whole rule set. `dns` are the servers in use: the configured ones, or those of the DHCP lease.
pub fn ruleset(
    net: &NetConfig,
    fw: &FirewallConfig,
    dns: &[IpAddr],
    bans: &[(IpAddr, u32)],
) -> String {
    let mut o = String::from("table inet sv {}\ndelete table inet sv\ntable inet sv {\n");
    let elem = |v4: bool| -> Vec<String> {
        bans.iter()
            .filter(|(ip, _)| ip.is_ipv4() == v4)
            .map(|(ip, s)| format!("{ip} timeout {s}s"))
            .collect()
    };
    set(&mut o, "ban4", "ipv4_addr", "flags timeout;", &elem(true));
    set(&mut o, "ban6", "ipv6_addr", "flags timeout;", &elem(false));

    let any = fw.clients.is_empty() && fw.admins.is_empty();
    let sources: Vec<IpNet> = IpNet::aggregate(
        &fw.clients
            .iter()
            .chain(&fw.admins)
            .map(IpNet::trunc)
            .collect(),
    );
    let nets = |v4: bool| -> Vec<String> {
        sources
            .iter()
            .filter(|n| n.addr().is_ipv4() == v4)
            .map(ToString::to_string)
            .collect()
    };
    if !any {
        set(
            &mut o,
            "clients4",
            "ipv4_addr",
            "flags interval;",
            &nets(true),
        );
        set(
            &mut o,
            "clients6",
            "ipv6_addr",
            "flags interval;",
            &nets(false),
        );
    }
    for (n, k) in [("4", "ipv4_addr"), ("6", "ipv6_addr")] {
        set(
            &mut o,
            &format!("rate{n}"),
            k,
            "size 65535; flags dynamic,timeout; timeout 1m;",
            &[],
        );
        set(
            &mut o,
            &format!("conn{n}"),
            k,
            "size 65535; flags dynamic;",
            &[],
        );
    }

    let dhcp = net.ipv4 == Ipv4::Dhcp;
    o.push_str("\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n");
    o.push_str("\t\tiif lo accept\n\t\tip saddr @ban4 drop\n\t\tip6 saddr @ban6 drop\n");
    o.push_str("\t\tct state invalid drop\n\t\tct state established,related accept\n");
    if dhcp {
        o.push_str("\t\tudp sport 67 udp dport 68 accept\n");
    }
    o.push_str("\t\ticmp type echo-request limit rate 10/second accept\n");
    if net.ipv6.is_some() {
        o.push_str(
            "\t\ticmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept\n",
        );
        o.push_str("\t\ticmpv6 type echo-request limit rate 10/second accept\n");
    }
    for (n, f) in [("4", "ip"), ("6", "ip6")] {
        let from = if any {
            format!("meta nfproto {}", if n == "4" { "ipv4" } else { "ipv6" })
        } else {
            format!("{f} saddr @clients{n}")
        };
        let (rate, conn) = (fw.new_connections_per_second, fw.max_connections_per_ip);
        let _ = writeln!(
            o,
            "\t\t{from} {PORTS} ct state new add @rate{n} {{ {f} saddr limit rate over {rate}/second burst {} packets }} drop",
            rate * 2
        );
        let _ = writeln!(
            o,
            "\t\t{from} {PORTS} ct state new add @conn{n} {{ {f} saddr ct count over {conn} }} drop"
        );
        let _ = writeln!(o, "\t\t{from} {PORTS} ct state new accept");
    }
    o.push_str(
        "\t}\n\tchain output {\n\t\ttype filter hook output priority filter; policy drop;\n",
    );
    o.push_str("\t\toif lo accept\n\t\tct state established,related accept\n");
    if dhcp {
        o.push_str("\t\tudp sport 68 udp dport 67 accept\n");
    }
    if net.ipv6.is_some() {
        o.push_str("\t\ticmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, mld2-listener-report } accept\n");
    }
    for ip in dns {
        let _ = writeln!(
            o,
            "\t\t{} daddr {ip} meta l4proto {{ tcp, udp }} th dport 53 accept",
            family(ip)
        );
    }
    for ip in &net.ntp {
        let _ = writeln!(o, "\t\t{} daddr {ip} udp dport 123 accept", family(ip));
    }
    for r in &fw.outbound {
        let p = match r.proto {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        };
        let _ = writeln!(
            o,
            "\t\t{} daddr {} {p} dport {} accept",
            family(&r.net.addr()),
            r.net.trunc(),
            r.port
        );
    }
    o.push_str(
        "\t}\n\tchain forward { type filter hook forward priority filter; policy drop; }\n}\n",
    );
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Outbound, tests::sample};

    #[test]
    fn default_drop_and_only_the_two_ports_of_the_vault() {
        let c = sample("10.0.0.20/24");
        let t = ruleset(&c.network, &c.firewall, &c.network.dns, &[]);
        assert_eq!(t.matches("policy drop").count(), 3);
        assert!(!t.contains("policy accept") && !t.contains("dport 68") && !t.contains("icmpv6"));
        for l in t
            .lines()
            .filter(|l| l.contains("dport") && l.contains("ct state new"))
        {
            assert!(l.contains(" tcp dport { 443, 8443 } ct state new "), "{l}");
        }
        assert!(t.contains("ip daddr 10.0.0.2 meta l4proto { tcp, udp } th dport 53 accept"));
        assert!(t.contains("ip daddr 10.0.0.3 udp dport 123 accept"));
        assert!(!t.contains("@clients4"));
        assert_eq!(CLOSED.matches("policy drop").count(), 3);
    }

    #[test]
    fn client_and_target_lists() {
        let mut c = sample("10.0.0.20/24");
        c.firewall.clients = vec![
            "10.1.2.3/16".parse().unwrap(),
            "10.1.9.0/24".parse().unwrap(),
        ];
        c.firewall.admins = vec!["10.9.0.0/24".parse().unwrap()];
        c.firewall.outbound = vec![Outbound {
            proto: Proto::Tcp,
            net: "10.5.5.5/32".parse().unwrap(),
            port: 636,
        }];
        c.network.ipv4 = Ipv4::Dhcp;
        let t = ruleset(&c.network, &c.firewall, &[], &[]);
        assert!(t.contains("elements = { 10.1.0.0/16, 10.9.0.0/24 }"), "{t}");
        assert!(
            t.contains("ip saddr @clients4 tcp dport { 443, 8443 }")
                && !t.contains("meta nfproto ipv4 tcp")
        );
        assert!(t.contains("ip daddr 10.5.5.5/32 tcp dport 636 accept"));
        assert!(t.contains("udp sport 67 udp dport 68 accept") && !t.contains("dport 53"));
    }

    #[test]
    fn bans() {
        let own = ["10.0.0.20".parse().unwrap()];
        let bad: IpAddr = "10.0.0.66".parse().unwrap();
        let mut b = Bans::default();
        assert!(b.add("127.0.0.1".parse().unwrap(), 60, 0, &own).is_err());
        assert!(b.add(own[0], 60, 0, &own).is_err());
        assert!(b.add(bad, 0, 0, &own).is_err());
        assert!(b.add(bad, MAX_BAN_SECONDS + 1, 0, &own).is_err());
        b.add(bad, 60, 0, &own).unwrap();
        b.add(bad, 10, 0, &own).unwrap();
        assert_eq!(b.list(30_000), vec![(bad, 30)]);
        let c = sample("10.0.0.20/24");
        assert!(
            ruleset(&c.network, &c.firewall, &[], &b.list(30_000))
                .contains("10.0.0.66 timeout 30s")
        );
        assert!(b.list(60_000).is_empty());
        for i in 0..MAX_BANS as u32 {
            b.add(IpAddr::V4((0x0b00_0000 + i).into()), 60, 60_000, &own)
                .unwrap();
        }
        assert!(b.add(bad, 60, 60_000, &own).is_err());
        assert!(b.add(bad, 60, 200_000, &own).is_ok());
        assert!(b.remove(bad) && !b.remove(bad));
    }
}
