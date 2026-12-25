//! Address ranges a machine may come from.
use crate::error::AuthError;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

fn bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(v) => (u128::from(u32::from(v)) << 96, 32),
        IpAddr::V6(v) => (u128::from(v), 128),
    }
}

fn mask(prefix: u8) -> u128 {
    u128::MAX
        .checked_shl(128 - u32::from(prefix))
        .unwrap_or_default()
}

impl Cidr {
    /// "10.0.0.0/8", "2001:db8::/32" or one address. Bits behind the prefix are an error, because then
    /// it is not clear what was meant.
    pub fn parse(text: &str) -> Result<Self, AuthError> {
        let bad = || AuthError::Config(format!("not an address range: {text:.60}"));
        let (ip, prefix) = match text.trim().split_once('/') {
            Some((ip, p)) => {
                let digits = !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
                let prefix = digits.then(|| p.parse::<u8>().ok()).flatten();
                (ip, Some(prefix.ok_or_else(bad)?))
            }
            None => (text.trim(), None),
        };
        let network: IpAddr = ip.parse().map_err(|_| bad())?;
        let (value, max) = bits(network);
        let prefix = prefix.unwrap_or(max);
        let mapped = network.to_canonical() != network;
        if prefix > max || mapped || value & !mask(prefix) != 0 {
            return Err(bad());
        }
        Ok(Self { network, prefix })
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let ((a, max_a), (b, max_b)) = (bits(self.network), bits(ip));
        max_a == max_b && (a ^ b) & mask(self.prefix) == 0
    }
}

/// True if one of the ranges holds the address. No ranges or a broken one: false.
#[must_use]
pub fn allowed(ranges: &[String], ip: IpAddr) -> bool {
    ranges
        .iter()
        .any(|r| Cidr::parse(r).is_ok_and(|c| c.contains(ip)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn has(range: &str, ip: &str) -> bool {
        Cidr::parse(range).unwrap().contains(ip.parse().unwrap())
    }

    #[test]
    fn ranges() {
        assert!(has("10.0.0.0/8", "10.255.1.2") && !has("10.0.0.0/8", "11.0.0.0"));
        assert!(has("10.1.2.3", "10.1.2.3") && !has("10.1.2.3", "10.1.2.4"));
        assert!(has("10.1.2.4/31", "10.1.2.5") && !has("10.1.2.4/31", "10.1.2.6"));
        assert!(has("0.0.0.0/0", "8.8.8.8") && !has("0.0.0.0/0", "::1"));
        assert!(has("2001:db8::/32", "2001:db8:1::1") && !has("2001:db8::/32", "2001:db9::1"));
        assert!(has("::/0", "::1") && !has("::/0", "1.1.1.1"));
        assert!(
            has("10.0.0.0/8", "::ffff:10.1.1.1"),
            "mapped address counts as IPv4"
        );
    }

    #[test]
    fn broken_ranges_are_refused() {
        for bad in [
            "",
            "/",
            "10.0.0.0/33",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "10.0.0.1/8",
            "10.0.0/8",
            "::/129",
            "a/8",
            "::ffff:10.0.0.0/104",
            "10.0.0.0/8/8",
        ] {
            assert!(Cidr::parse(bad).is_err(), "{bad}");
        }
        let any: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(!allowed(&[], any) && !allowed(&["nonsense".into()], any));
    }
}
