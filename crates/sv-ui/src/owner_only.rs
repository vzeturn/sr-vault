//! What an administrator sees but only an owner changes. The server decides; the pages then show no button that would only
//! be refused. tests/owner_only.rs holds the list against docs/tests/rights.md.

/// The settings that a form of the pages saves and only an owner may save.
pub const OWNER_ONLY: [&str; 10] = [
    "/directory-check",
    "/outside",
    "/settings/access-requests",
    "/settings/ldap",
    "/settings/metrics",
    "/settings/network",
    "/settings/saml",
    "/settings/second-person",
    "/settings/sso",
    "/settings/syslog",
];

pub fn owner_only(path: &str) -> bool {
    OWNER_ONLY.contains(&path)
}
