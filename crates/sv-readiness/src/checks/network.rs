//! Link, address, gateway and the name of the vault in the DNS.
use crate::checks::{Bench, STEP, within};
use crate::facts::{Check, Fact, Fault, Observation, Seen, Why};
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

pub(crate) fn link(b: &Bench, root: &Path, interface: &str, dhcp: bool) -> Vec<Observation> {
    // Goes into a path.
    let named = (1..=15).contains(&interface.len())
        && !interface.starts_with('.')
        && interface
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c));
    let dir = root.join("sys/class/net").join(interface);
    let read = |p: &str| {
        let text = named
            .then(|| fs::read_to_string(dir.join(p)).ok())
            .flatten();
        text.map(|t| t.trim().to_owned())
    };
    let seen = |f: Option<Fact>| f.map_or(Seen::NotTested(Why::NotSupported), Seen::Fact);
    let up = read("operstate").map(|state| {
        // Some virtual cards only say "unknown".
        state == "up" || (state == "unknown" && read("carrier").as_deref() == Some("1"))
    });
    let mtu = read("mtu").and_then(|m| m.parse().ok());
    vec![
        b.saw(Check::Link, seen(up.map(|up| Fact::Link { up }))),
        b.saw(Check::Mtu, seen(mtu.map(|bytes| Fact::Mtu { bytes }))),
        b.fact(Fact::StaticAddress { fixed: !dhcp }),
    ]
}

/// The entry of the neighbour table: Some(true) with a hardware address, Some(false) while there is no
/// answer, None if the system never asked, because another router is responsible.
fn entry(root: &Path, ip: IpAddr) -> io::Result<Option<bool>> {
    let table = fs::read_to_string(root.join("proc/net/arp"))?;
    let ip = ip.to_string();
    let found = table.lines().skip(1).find_map(|l| {
        let mut f = l.split_whitespace();
        (f.next()? == ip).then_some(())?;
        let flags = u32::from_str_radix(f.nth(1)?.strip_prefix("0x")?, 16).ok()?;
        let hardware = f.next()?;
        Some(flags & 2 != 0 && hardware != "00:00:00:00:00:00")
    });
    Ok(found)
}

/// Linux asks a silent neighbour for about three seconds.
const ASKS: Duration = Duration::from_millis(3500);
/// An old entry is believed for five seconds more, then it is asked three times. Not so if the
/// neighbour answered within the last 45 seconds: then the system believes it without asking, and only
/// that is known. The texts say so.
const ASKS_AGAIN: Duration = Duration::from_secs(9);

/// Does something in this network have the address? One empty packet makes the system ask.
async fn present(b: &Bench, root: &Path, to: SocketAddr) -> Result<bool, Seen> {
    let unknown = |_: io::Error| Seen::NotTested(Why::NotSupported);
    if to.is_ipv6() {
        return Err(Seen::NotTested(Why::NotSupported));
    }
    let old = entry(root, to.ip()).map_err(unknown)? == Some(true);
    let sent = async {
        let socket = b.wire.udp(to).await?;
        socket.send(&[]).await
    };
    if sent.await.is_err() {
        return Err(Seen::Fault(Fault::Unreachable));
    }
    if old {
        tokio::time::sleep(ASKS_AGAIN).await;
        return Ok(entry(root, to.ip()).map_err(unknown)? == Some(true));
    }
    let end = tokio::time::Instant::now() + ASKS;
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        match entry(root, to.ip()).map_err(unknown)? {
            Some(true) => return Ok(true),
            now if tokio::time::Instant::now() >= end => {
                return now.ok_or(Seen::NotTested(Why::OtherNetwork));
            }
            _ => {}
        }
    }
}

/// `check`: `AddressFree` or `Gateway`.
pub(crate) async fn neighbour(
    b: &Bench,
    root: &Path,
    to: &[SocketAddr],
    check: Check,
) -> Vec<Observation> {
    let Some(to) = to.first() else {
        return vec![b.fault(check, Fault::AddressInvalid)];
    };
    vec![match (present(b, root, *to).await, check) {
        (Err(seen), _) => b.saw(check, seen),
        (Ok(answers), Check::Gateway) => b.fact(Fact::Gateway { answers }),
        (Ok(there), _) => b.fact(Fact::AddressFree { free: !there }),
    }]
}

pub(crate) async fn vault_name(b: &Bench, name: &str, address: IpAddr) -> Vec<Observation> {
    let forward = within(STEP, b.wire.addresses(name)).await;
    let reverse = within(STEP, b.wire.names(address)).await;
    vec![
        match forward {
            Ok(a) => b.fact(Fact::DnsForward {
                matches: a.contains(&address),
            }),
            Err(f) => b.fault(Check::DnsForward, f),
        },
        match reverse {
            Ok(n) => b.fact(Fact::DnsReverse {
                matches: n.iter().any(|n| n == name),
            }),
            Err(f) => b.fault(Check::DnsReverse, f),
        },
    ]
}
