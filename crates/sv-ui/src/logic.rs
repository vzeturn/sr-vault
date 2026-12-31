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

/// The claim rules of a signed token, one per line as `name = value`. None when a line is not of that form.
pub fn claim_rules(text: &str) -> Option<Vec<ClaimRule>> {
    let lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    lines
        .map(|line| {
            let (name, value) = line.split_once('=')?;
            let (name, value) = (name.trim(), value.trim());
            (!name.is_empty() && !value.is_empty()).then(|| ClaimRule {
                name: name.to_owned(),
                value: value.to_owned(),
            })
        })
        .collect()
}

pub fn claim_text(rules: &[ClaimRule]) -> String {
    let lines: Vec<_> = rules
        .iter()
        .map(|r| format!("{} = {}", r.name, r.value))
        .collect();
    lines.join("\n")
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
