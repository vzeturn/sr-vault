//! Text values that later reach a file or an argument list. Each type can only be made through its check.
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{field}: {reason}")]
pub struct Invalid {
    pub field: &'static str,
    pub reason: String,
}

pub fn invalid(field: &'static str, reason: impl Into<String>) -> Invalid {
    Invalid {
        field,
        reason: reason.into(),
    }
}

macro_rules! text {
    ($(#[$m:meta])* $n:ident, $field:literal, $check:ident) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $n(String);
        impl $n {
            pub fn parse(s: &str) -> Result<Self, Invalid> {
                $check(s).map_err(|r| invalid($field, r))?;
                Ok(Self(s.to_owned()))
            }
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
        impl TryFrom<String> for $n {
            type Error = Invalid;
            fn try_from(s: String) -> Result<Self, Invalid> {
                Self::parse(&s)
            }
        }
        impl From<$n> for String {
            fn from(v: $n) -> String {
                v.0
            }
        }
        impl fmt::Display for $n {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

text!(
    /// Host name, one label or a full name.
    HostName,
    "hostname",
    check_host
);
text!(DnsName, "search_domains", check_dns);
text!(
    /// Linux network interface name.
    IfName,
    "interface",
    check_if
);
text!(
    /// Name of a zone in /usr/share/zoneinfo.
    TimeZone,
    "timezone",
    check_zone
);

fn check_dns(s: &str) -> Result<(), &'static str> {
    if s.is_empty() || s.len() > 253 {
        return Err("must have 1 to 253 characters");
    }
    for label in s.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return Err("each part must have 1 to 63 characters");
        }
        if !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-') {
            return Err("only letters, digits, hyphen and dot are allowed");
        }
        if b[0] == b'-' || b[b.len() - 1] == b'-' {
            return Err("a part cannot start or end with a hyphen");
        }
    }
    Ok(())
}

fn check_host(s: &str) -> Result<(), &'static str> {
    // The kernel limit is 64 bytes.
    if s.len() > 64 {
        return Err("must have at most 64 characters");
    }
    check_dns(s)?;
    if s.split('.')
        .next_back()
        .is_some_and(|l| l.bytes().all(|c| c.is_ascii_digit()))
    {
        return Err("the last part cannot be only digits");
    }
    Ok(())
}

fn check_if(s: &str) -> Result<(), &'static str> {
    if s.is_empty() || s.len() > 15 {
        return Err("must have 1 to 15 characters");
    }
    if s == "lo" || s == "all" || s == "default" || s.starts_with('.') || s.starts_with('-') {
        return Err("this name is reserved");
    }
    if !s
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
    {
        return Err("only letters, digits, hyphen, underscore and dot are allowed");
    }
    Ok(())
}

fn check_zone(s: &str) -> Result<(), &'static str> {
    if s.is_empty() || s.len() > 64 {
        return Err("must have 1 to 64 characters");
    }
    for part in s.split('/') {
        if part.is_empty() || !part.starts_with(|c: char| c.is_ascii_alphabetic()) {
            return Err("is not a time zone name");
        }
        if !part
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'+'))
        {
            return Err("is not a time zone name");
        }
    }
    Ok(())
}
