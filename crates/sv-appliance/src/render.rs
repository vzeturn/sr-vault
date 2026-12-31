//! Text of the systemd files made from the typed settings. All of them live in /run and are written again at every start.
use crate::config::{Ipv4, NetConfig};
use std::fmt::Write;
use std::net::IpAddr;

pub const VLAN_DEVICE: &str = "svlan";

/// File name and content for /run/systemd/network.
pub fn networkd(n: &NetConfig) -> Vec<(String, String)> {
    let mut files = Vec::new();
    let mut body = String::new();
    match n.vlan {
        Some(id) => {
            files.push((
                "20-sv-vlan.netdev".into(),
                format!("[NetDev]\nName={VLAN_DEVICE}\nKind=vlan\n\n[VLAN]\nId={id}\n"),
            ));
            files.push((
                "10-sv-parent.network".into(),
                format!(
                    "[Match]\nName={}\n\n[Network]\nVLAN={VLAN_DEVICE}\nLinkLocalAddressing=no\nLLDP=no\nIPv6AcceptRA=no\n",
                    n.interface
                ),
            ));
            let _ = writeln!(body, "[Match]\nName={VLAN_DEVICE}\n");
        }
        None => {
            let _ = writeln!(body, "[Match]\nName={}\n", n.interface);
        }
    }
    body.push_str("[Network]\nLLMNR=no\nMulticastDNS=no\nLLDP=no\nEmitLLDP=no\nIPv6AcceptRA=no\n");
    // Without an IPv6 address the link gets none at all, not even a link-local one.
    let _ = writeln!(
        body,
        "LinkLocalAddressing={}",
        if n.ipv6.is_some() { "ipv6" } else { "no" }
    );
    let _ = writeln!(
        body,
        "DHCP={}",
        if n.ipv4 == Ipv4::Dhcp { "ipv4" } else { "no" }
    );
    for ip in &n.dns {
        let _ = writeln!(body, "DNS={ip}");
    }
    if !n.search_domains.is_empty() {
        let list: Vec<&str> = n.search_domains.iter().map(|d| d.as_str()).collect();
        let _ = writeln!(body, "Domains={}", list.join(" "));
    }
    if let Ipv4::Static { address, gateway } = &n.ipv4 {
        // The kernel side of the duplicate check: networkd does not use an address that somebody else answers for.
        let _ = writeln!(
            body,
            "\n[Address]\nAddress={address}\nDuplicateAddressDetection=ipv4"
        );
        if let Some(gw) = gateway {
            let _ = writeln!(body, "\n[Route]\nGateway={gw}");
        }
    }
    if let Some(v6) = &n.ipv6 {
        let _ = writeln!(body, "\n[Address]\nAddress={}", v6.address);
        if let Some(gw) = v6.gateway {
            let _ = writeln!(body, "\n[Route]\nGateway={gw}");
        }
    }
    if n.ipv4 == Ipv4::Dhcp {
        let own_dns = if n.dns.is_empty() { "yes" } else { "no" };
        let _ = writeln!(
            body,
            "\n[DHCPv4]\nClientIdentifier=mac\nUseHostname=no\nUseDomains=no\nUseNTP=no\nSendHostname=no\nUseDNS={own_dns}"
        );
    }
    files.push(("30-sv.network".into(), body));
    files
}

/// /run/sv/resolv.conf, where /etc/resolv.conf points to.
pub fn resolv_conf(dns: &[IpAddr], n: &NetConfig) -> String {
    let mut t: String = dns.iter().map(|ip| format!("nameserver {ip}\n")).collect();
    if !dns.is_empty() {
        // Without this a dead first server costs 5 seconds, as long as a sign-in waits for the directory.
        t.push_str("options timeout:2 attempts:2\n");
    }
    if !n.search_domains.is_empty() {
        let list: Vec<&str> = n.search_domains.iter().map(|d| d.as_str()).collect();
        let _ = writeln!(t, "search {}", list.join(" "));
    }
    t
}

/// /run/systemd/timesyncd.conf.d/sv.conf. Without servers the clock comes from the hypervisor and nothing is contacted.
pub fn timesyncd(n: &NetConfig) -> String {
    let list: Vec<String> = n.ntp.iter().map(ToString::to_string).collect();
    format!("[Time]\nNTP={}\nFallbackNTP=\n", list.join(" "))
}

/// /run/sv/sr-vaultd.toml, the settings of the server. The names go into the certificate of the internal CA (SPEC section 11): the host
/// name comes first, also with every search domain, then the fixed addresses. The address of a DHCP lease changes, so the server looks for it itself. Without
/// network settings (damaged file) the server still starts, for the console.
pub fn vaultd(n: Option<&NetConfig>) -> String {
    let mut names = Vec::new();
    if let Some(n) = n {
        let host = n.hostname.as_str();
        names.push(host.to_owned());
        if !host.contains('.') {
            names.extend(
                n.search_domains
                    .iter()
                    .map(|d| format!("{host}.{}", d.as_str())),
            );
        }
        if let Ipv4::Static { address, .. } = &n.ipv4 {
            names.push(address.addr().to_string());
        }
        names.extend(n.ipv6.iter().map(|v6| v6.address.addr().to_string()));
    } else {
        names.push("localhost".into());
    }
    let own = n.is_some_and(|n| !matches!(n.ipv4, Ipv4::Static { .. }));
    format!(
        "listen = \"[::]:443\"\nlisten_client_cert = \"[::]:8443\"\ndata_dir = \"{}\"\ntls_names = {names:?}\ntls_own_address = {own}\n",
        crate::VAULT_DIR
    )
}
