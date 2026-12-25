//! Rules that decide what the page does. No browser calls here, so all of it is tested on the host.
use std::net::{IpAddr, Ipv4Addr};
use sv_types::*;

/// How long a value stays on the page and in the clipboard.
pub const SHOW_MS: i64 = 30_000;
/// The warning comes this long before the session ends.
pub const WARN_MS: i64 = 120_000;

/// Time left. A clock that jumps back before the start counts as expired: hiding too early is the safe side.
pub fn left(start: i64, now: i64, total: i64) -> i64 {
    if now < start {
        0
    } else {
        (total - (now - start)).max(0)
    }
}

/// Whole seconds for a countdown text: 1 until the very end, then 0.
pub fn secs(ms: i64) -> i64 {
    (ms.max(0) + 999) / 1000
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SessionStep {
    Fine,
    Warn,
    End,
}

/// `expires_at` and `now` are both on the server clock.
pub fn session_step(expires_at: i64, now: i64) -> SessionStep {
    match expires_at.saturating_sub(now) {
        i64::MIN..=0 => SessionStep::End,
        1..=WARN_MS => SessionStep::Warn,
        _ => SessionStep::Fine,
    }
}

/// Settings with the fields of a recommendation filled in. A field keeps its kind: a word where a number belongs, or a
/// name that the settings do not have, changes nothing at all.
pub fn overlay<T: serde::Serialize + serde::de::DeserializeOwned>(
    settings: &T,
    fields: &std::collections::BTreeMap<String, String>,
) -> Option<T> {
    use serde_json::Value;
    let mut all = serde_json::to_value(settings).ok()?;
    for (name, text) in fields {
        let place = all.get_mut(name)?;
        *place = match place {
            Value::Bool(_) => Value::Bool(text.parse().ok()?),
            Value::Number(_) => Value::Number(text.parse::<i64>().ok()?.into()),
            Value::Array(_) => Value::from(crate::util::lines(&text.replace(',', "\n"))),
            Value::String(_) | Value::Null => Value::String(text.clone()),
            Value::Object(_) => return None,
        };
    }
    serde_json::from_value(all).ok()
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum NetError {
    Host,
    Address,
    HostBits,
    Gateway,
    Dns,
    Ntp,
    Vlan,
}

pub fn host_ok(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|p| {
            !p.is_empty()
                && p.len() <= 63
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// "10.0.0.20/24" to address and mask.
pub fn cidr4(text: &str) -> Option<(Ipv4Addr, u32)> {
    let (ip, bits) = text.split_once('/')?;
    let bits: u32 = bits.parse().ok().filter(|b| (1..=32).contains(b))?;
    Some((ip.parse().ok()?, u32::MAX << (32 - bits)))
}

/// A subnet such as "10.0.0.0/8" or "fd00::/8", or one address.
pub fn subnet_ok(text: &str) -> bool {
    let (ip, bits) = match text.split_once('/') {
        Some((ip, bits)) => (ip, bits.parse::<u8>().ok()),
        None => (text, Some(0)),
    };
    match (ip.parse::<IpAddr>(), bits) {
        (Ok(IpAddr::V4(_)), Some(b)) => b <= 32,
        (Ok(IpAddr::V6(_)), Some(b)) => b <= 128,
        _ => false,
    }
}

pub fn check_network(n: &NetworkSettings) -> Result<(), NetError> {
    if !host_ok(&n.hostname) {
        return Err(NetError::Host);
    }
    if !n.dhcp {
        let (ip, mask) = n
            .address
            .as_deref()
            .and_then(cidr4)
            .ok_or(NetError::Address)?;
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
            return Err(NetError::Address);
        }
        let host = u32::from(ip) & !mask;
        if mask < u32::MAX << 1 && (host == 0 || host == !mask) {
            return Err(NetError::HostBits);
        }
        if let Some(g) = n.gateway.as_deref() {
            let g: Ipv4Addr = g.parse().map_err(|_| NetError::Gateway)?;
            if u32::from(g) & mask != u32::from(ip) & mask || g == ip {
                return Err(NetError::Gateway);
            }
        }
    }
    if n.dns.iter().any(|d| d.parse::<IpAddr>().is_err()) {
        return Err(NetError::Dns);
    }
    if n.ntp
        .iter()
        .any(|d| d.parse::<IpAddr>().is_err() && !host_ok(d))
    {
        return Err(NetError::Ntp);
    }
    if n.vlan.is_some_and(|v| !(1..=4094).contains(&v)) {
        return Err(NetError::Vlan);
    }
    Ok(())
}

/// Link to the new address. None with DHCP (the address is not known here) or when the address is not valid.
/// The token is in the fragment, so the browser does not send it with the page request.
pub fn new_address_link(n: &NetworkSettings, port: &str, token: &str) -> Option<String> {
    if n.dhcp {
        return None;
    }
    let (ip, _) = cidr4(n.address.as_deref()?)?;
    let port = if port.is_empty() || port == "443" {
        String::new()
    } else {
        format!(":{}", port.parse::<u16>().ok()?)
    };
    Some(format!(
        "https://{ip}{port}/#/network-confirm/{}",
        crate::util::enc(token)
    ))
}

/// Characters for a new password: no look-alikes, and none that need quoting in SQL, shells or URLs.
pub const PASSWORD_CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.~";

/// Maps random bytes to password characters without bias. Bytes past the last whole block are dropped.
pub fn password_from(random: &[u8], len: usize) -> Option<String> {
    let n = PASSWORD_CHARS.len();
    let limit = 256 / n * n;
    let out: String = random
        .iter()
        .map(|b| usize::from(*b))
        .filter(|b| *b < limit)
        .map(|b| char::from(PASSWORD_CHARS[b % n]))
        .take(len)
        .collect();
    (out.len() == len).then_some(out)
}

/// The page goes only to a web address with TLS, never to a script or to a file.
pub fn provider_address_ok(url: &str) -> bool {
    url.strip_prefix("https://").is_some_and(|rest| {
        rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '[')
            && !rest.contains(|c: char| c.is_control() || c.is_whitespace() || c == '\\')
    })
}

/// Names of machines and secrets: parts of letters, digits, dot, dash and underscore, separated by slashes.
pub fn secret_name_ok(name: &str) -> bool {
    name.len() <= 256
        && name.split('/').all(|p| {
            !p.is_empty()
                && p != "."
                && p != ".."
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.@+=".contains(&b))
        })
}

/// What an edit makes weaker, as far as this page can know. Protected folders are known to the server only;
/// it answers "second_person_required" to the edit.
pub fn weakened(old: &SecretMeta, new: &SecretInput) -> Vec<Weakening> {
    let level = |s| match s {
        Sensitivity::Normal => 0,
        Sensitivity::High => 1,
        Sensitivity::Critical => 2,
    };
    [
        (
            old.require_approval && !new.require_approval,
            Weakening::ApprovalOff,
        ),
        (
            old.require_reason && !new.require_reason,
            Weakening::ReasonOff,
        ),
        (
            level(new.sensitivity) < level(old.sensitivity),
            Weakening::SensitivityDown,
        ),
    ]
    .into_iter()
    .filter_map(|(yes, w)| yes.then_some(w))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recommendation_fills_in_what_it_may_and_nothing_else() {
        let old = SyslogSettings {
            enabled: false,
            host: "old.example".into(),
            port: 514,
            ca_pem: "kept".into(),
        };
        let with = |f: &[(&str, &str)]| {
            let f = f
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            overlay(&old, &f)
        };
        let new = with(&[
            ("enabled", "true"),
            ("host", "log.example"),
            ("port", "6514"),
        ]);
        assert!(new.is_some_and(|n| n.enabled
            && n.host == "log.example"
            && n.port == 6514
            && n.ca_pem == "kept"));
        for bad in [
            &[("port", "70000")][..],
            &[("port", "many")],
            &[("enabled", "yes")],
            &[("no_such_field", "x")],
        ] {
            assert!(with(bad).is_none(), "{bad:?}");
        }
        let ntp = NtpSettings { servers: vec![] };
        let f = [("servers".to_owned(), "10.0.0.5, 10.0.0.6".to_owned())];
        assert_eq!(
            overlay(&ntp, &f.into()).map(|n| n.servers),
            Some(vec!["10.0.0.5".to_owned(), "10.0.0.6".to_owned()])
        );
    }

    #[test]
    fn only_tls_addresses_are_followed() {
        assert!(provider_address_ok(
            "https://idp.example.test/saml2?SAMLRequest=a%2Bb"
        ));
        for bad in [
            "",
            "https://",
            "https:///x",
            "http://idp.example.test/",
            "//idp.example.test/",
            "/local",
            "javascript:alert(1)",
            "data:text/html,x",
            " https://idp.example.test/",
            "https://idp.example.test/\n",
            "https://idp\\x",
        ] {
            assert!(!provider_address_ok(bad), "{bad}");
        }
    }

    #[test]
    fn a_weaker_secret_is_noticed() {
        let old = |s, approval, reason| SecretMeta {
            id: "s".into(),
            name: "a/b".into(),
            kind: SecretKind::Note,
            sensitivity: s,
            description: String::new(),
            fields: vec![],
            tags: Default::default(),
            current_version: 1,
            created_at: 0,
            updated_at: 0,
            expires_at: None,
            deleted_at: None,
            require_reason: reason,
            require_approval: approval,
            rotation: None,
            allowed: vec![],
        };
        let new = |s, approval, reason| SecretInput {
            name: "a/b".into(),
            kind: SecretKind::Note,
            sensitivity: s,
            description: String::new(),
            tags: Default::default(),
            expires_at: None,
            require_reason: reason,
            require_approval: approval,
            values: None,
        };
        use Sensitivity::{Critical, High, Normal};
        use Weakening::{ApprovalOff, ReasonOff, SensitivityDown};
        for (from, to, want) in [
            ((High, true, true), (High, true, true), vec![]),
            ((Normal, false, false), (Critical, true, true), vec![]),
            ((High, true, true), (High, false, true), vec![ApprovalOff]),
            ((High, true, true), (High, true, false), vec![ReasonOff]),
            (
                (Critical, false, false),
                (High, true, true),
                vec![SensitivityDown],
            ),
            (
                (High, true, true),
                (Normal, false, false),
                vec![ApprovalOff, ReasonOff, SensitivityDown],
            ),
        ] {
            assert_eq!(
                weakened(&old(from.0, from.1, from.2), &new(to.0, to.1, to.2)),
                want
            );
        }
    }

    fn net(address: &str, gateway: &str) -> NetworkSettings {
        NetworkSettings {
            interface: "eth0".into(),
            hostname: "vault01.corp.example".into(),
            dhcp: false,
            address: Some(address.into()),
            gateway: Some(gateway.into()),
            dns: vec!["10.0.0.2".into()],
            search_domains: vec![],
            ntp: vec!["ntp.corp.example".into()],
            vlan: None,
        }
    }

    #[test]
    fn countdown_ends_on_time_and_on_clock_jumps() {
        assert!(left(1000, 1000 + 29_900, SHOW_MS) > 0);
        assert_eq!(left(1000, 1000 + 30_000, SHOW_MS), 0);
        assert_eq!(left(1000, 9_000_000, SHOW_MS), 0);
        assert_eq!(left(1000, 999, SHOW_MS), 0);
        assert_eq!((secs(30_000), secs(1), secs(0), secs(-5)), (30, 1, 0, 0));
    }

    #[test]
    fn session_warns_then_ends() {
        assert_eq!(
            session_step(1_000_000, 1_000_000 - WARN_MS - 1),
            SessionStep::Fine
        );
        assert_eq!(
            session_step(1_000_000, 1_000_000 - WARN_MS),
            SessionStep::Warn
        );
        assert_eq!(session_step(1_000_000, 1_000_000), SessionStep::End);
        assert_eq!(session_step(i64::MIN, i64::MAX), SessionStep::End);
    }

    #[test]
    fn network_input_is_checked() {
        assert_eq!(check_network(&net("10.0.0.20/24", "10.0.0.1")), Ok(()));
        for bad in [
            "10.0.0.20",
            "10.0.0.20/33",
            "10.0.0.20/0",
            "10.0.0/24",
            "x/24",
            "127.0.0.1/8",
            "",
        ] {
            assert_eq!(
                check_network(&net(bad, "10.0.0.1")),
                Err(NetError::Address),
                "{bad}"
            );
        }
        assert_eq!(
            check_network(&net("10.0.0.0/24", "10.0.0.1")),
            Err(NetError::HostBits)
        );
        assert_eq!(
            check_network(&net("10.0.0.255/24", "10.0.0.1")),
            Err(NetError::HostBits)
        );
        assert_eq!(
            check_network(&net("10.0.0.20/24", "10.0.1.1")),
            Err(NetError::Gateway)
        );
        assert_eq!(
            check_network(&net("10.0.0.20/24", "10.0.0.20")),
            Err(NetError::Gateway)
        );
        assert_eq!(check_network(&net("10.0.0.20/31", "10.0.0.21")), Ok(()));
        let with = |f: fn(&mut NetworkSettings)| {
            let mut n = net("10.0.0.20/24", "10.0.0.1");
            f(&mut n);
            check_network(&n)
        };
        assert_eq!(with(|n| n.hostname = "-bad".into()), Err(NetError::Host));
        assert_eq!(with(|n| n.dns = vec!["dns".into()]), Err(NetError::Dns));
        assert_eq!(with(|n| n.ntp = vec!["a b".into()]), Err(NetError::Ntp));
        assert_eq!(with(|n| n.vlan = Some(4095)), Err(NetError::Vlan));
        assert_eq!(with(|n| (n.dhcp, n.address) = (true, None)), Ok(()));
    }

    #[test]
    fn link_is_built_from_a_checked_address_only() {
        let n = net("10.0.0.20/24", "10.0.0.1");
        assert_eq!(
            new_address_link(&n, "", "a/b").as_deref(),
            Some("https://10.0.0.20/#/network-confirm/a%2Fb")
        );
        assert_eq!(
            new_address_link(&n, "8443", "t").as_deref(),
            Some("https://10.0.0.20:8443/#/network-confirm/t")
        );
        assert_eq!(new_address_link(&n, "8443@evil", "t"), None);
        assert_eq!(new_address_link(&net("evil.example/24", ""), "", "t"), None);
    }

    #[test]
    fn subnets() {
        assert!(
            ["10.0.0.0/8", "10.1.2.3", "fd00::/8"]
                .iter()
                .all(|s| subnet_ok(s))
        );
        assert!(
            !["", "10.0.0.0/33", "10.0.0.0/", "abc/8", "fd00::/129"]
                .iter()
                .any(|s| subnet_ok(s))
        );
    }

    #[test]
    fn password_has_no_bias_and_the_right_length() {
        let all: Vec<u8> = (0..=255).collect();
        let text = password_from(&all, 256 / PASSWORD_CHARS.len() * PASSWORD_CHARS.len())
            .unwrap_or_default();
        for c in PASSWORD_CHARS {
            assert_eq!(
                text.bytes().filter(|b| b == c).count(),
                256 / PASSWORD_CHARS.len()
            );
        }
        assert_eq!(password_from(&[255; 64], 24), None);
    }

    #[test]
    fn names() {
        assert!(secret_name_ok("erp/prod/sql-app"));
        assert!(
            !["", "/a", "a/", "a//b", "a/../b", "a b", "a?b", "<b>"]
                .iter()
                .any(|n| secret_name_ok(n))
        );
    }
}
