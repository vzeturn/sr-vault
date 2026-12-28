//! Every call that the interface makes. Nothing else leaves the page: `api` refuses what is not in this list, and what belongs
//! to a part that is switched off. tests/calls.rs compares the list with the routes of the server.
use crate::api::Verb::{self, Delete, Get, Post, Put};
use crate::parts::{Part, has};

pub struct Call {
    pub verb: Verb,
    /// Below /api/v1. "{}" stands for one part that changes.
    pub path: &'static str,
    /// None: always there.
    pub part: Option<Part>,
}

const fn call(verb: Verb, path: &'static str) -> Call {
    Call {
        verb,
        path,
        part: None,
    }
}
const fn part(verb: Verb, path: &'static str, part: Part) -> Call {
    Call {
        verb,
        path,
        part: Some(part),
    }
}

pub const CALLS: &[Call] = &[
    call(Get, "/status"),
    call(Post, "/init"),
    call(Get, "/setup/progress"),
    call(Post, "/setup/owner"),
    call(Post, "/setup/clock"),
    call(Post, "/setup/again"),
    call(Post, "/setup/restart"),
    call(Post, "/setup/finish"),
    call(Get, "/init/confirm"),
    call(Post, "/init/confirm"),
    call(Post, "/unseal"),
    call(Post, "/seal"),
    call(Get, "/brand"),
    call(Get, "/dashboard"),
    call(Get, "/auth/methods"),
    call(Get, "/auth/me"),
    call(Post, "/auth/local"),
    call(Post, "/auth/ldap"),
    call(Post, "/auth/totp"),
    call(Post, "/auth/totp/enrol"),
    call(Post, "/auth/enrol-codes"),
    call(Post, "/auth/step-up"),
    call(Post, "/auth/logout"),
    call(Get, "/auth/saml/start"),
    call(Get, "/auth/saml/metadata"),
    call(Post, "/auth/saml/step-up"),
    part(Get, "/auth/microsoft/start", Part::Microsoft),
    part(Post, "/auth/microsoft/redeem", Part::Microsoft),
    part(Post, "/auth/microsoft/finish", Part::Microsoft),
    part(Post, "/auth/microsoft/link", Part::Microsoft),
    part(Get, "/auth/microsoft/links", Part::Microsoft),
    part(Post, "/auth/microsoft/links", Part::Microsoft),
    part(Get, "/auth/microsoft/keys", Part::Microsoft),
    part(Post, "/auth/microsoft/keys", Part::Microsoft),
    part(Post, "/auth/microsoft/keys/{}", Part::Microsoft),
    part(Get, "/settings/microsoft", Part::Microsoft),
    part(Put, "/settings/microsoft", Part::Microsoft),
    part(Post, "/settings/microsoft/test/start", Part::Microsoft),
    part(Post, "/settings/microsoft/test/redeem", Part::Microsoft),
    part(Post, "/settings/microsoft/test/finish", Part::Microsoft),
    call(Get, "/secrets"),
    call(Post, "/secrets"),
    call(Get, "/secrets/{}"),
    call(Put, "/secrets/{}"),
    call(Delete, "/secrets/{}"),
    call(Get, "/secrets/{}/versions"),
    call(Post, "/secrets/{}/versions"),
    call(Post, "/secrets/{}/restore"),
    call(Post, "/secrets/{}/reveal"),
    call(Get, "/folders"),
    call(Get, "/approvals"),
    call(Post, "/approvals"),
    call(Post, "/approvals/{}/decide"),
    call(Get, "/changes"),
    call(Post, "/changes"),
    call(Post, "/changes/{}/decide"),
    call(Get, "/grants"),
    call(Post, "/grants"),
    call(Put, "/grants/{}"),
    call(Delete, "/grants/{}"),
    call(Get, "/people"),
    call(Post, "/people/link"),
    call(Post, "/people/unlink"),
    call(Get, "/local-accounts"),
    call(Post, "/local-accounts"),
    call(Put, "/local-accounts/{}"),
    call(Delete, "/local-accounts/{}"),
    call(Get, "/machines"),
    call(Post, "/machines"),
    call(Put, "/machines/{}"),
    call(Delete, "/machines/{}"),
    call(Post, "/machines/{}/credentials"),
    call(Get, "/audit"),
    call(Get, "/audit/verify"),
    call(Post, "/audit/export"),
    call(Put, "/settings/brand"),
    call(Delete, "/settings/brand"),
    call(Put, "/settings/brand/assets/{}"),
    call(Delete, "/settings/brand/assets/{}"),
    call(Get, "/settings/saml"),
    call(Put, "/settings/saml"),
    call(Post, "/settings/saml/test"),
    call(Get, "/settings/ldap"),
    call(Put, "/settings/ldap"),
    call(Post, "/settings/ldap/test"),
    call(Get, "/settings/syslog"),
    call(Put, "/settings/syslog"),
    call(Post, "/settings/syslog/test"),
    call(Get, "/settings/sso"),
    call(Put, "/settings/sso"),
    call(Get, "/settings/session"),
    call(Put, "/settings/session"),
    part(Get, "/settings/ntp", Part::Clock),
    part(Put, "/settings/ntp", Part::Clock),
    part(Post, "/settings/ntp/test", Part::Clock),
    part(Get, "/settings/firewall", Part::Firewall),
    part(Put, "/settings/firewall", Part::Firewall),
    part(Get, "/settings/network", Part::Network),
    part(Put, "/settings/network", Part::Network),
    part(Post, "/settings/network/confirm", Part::Network),
    part(Get, "/tls", Part::Certificate),
    part(Post, "/tls/csr", Part::Certificate),
    part(Post, "/tls/import", Part::Certificate),
    call(Get, "/recovery/unproven"),
    call(Post, "/recovery/confirm"),
    call(Post, "/recovery/remove"),
    part(Get, "/update", Part::Update),
    part(Post, "/update", Part::Update),
    part(Get, "/settings/backup", Part::Backup),
    part(Put, "/settings/backup", Part::Backup),
    part(Get, "/backups", Part::Backup),
    part(Post, "/backup", Part::Backup),
    part(Get, "/backups/{}/file", Part::Backup),
    part(Get, "/restore", Part::Restore),
    part(Post, "/restore", Part::Restore),
    part(Delete, "/restore", Part::Restore),
    part(Post, "/restore/new", Part::Restore),
    part(Post, "/restore/shares", Part::Restore),
    part(Post, "/restore/reviewed", Part::Restore),
    part(Post, "/rekey", Part::Rekey),
    part(Get, "/rekey/confirm", Part::Rekey),
    part(Post, "/rekey/confirm", Part::Rekey),
    part(Get, "/readiness", Part::Readiness),
    part(Post, "/readiness/run", Part::Readiness),
    part(Get, "/readiness/runs/{}", Part::Readiness),
    part(Post, "/readiness/apply", Part::Readiness),
    part(Post, "/readiness/browser", Part::Readiness),
    part(Get, "/secrets/{}/rotation", Part::Rotation),
    part(Put, "/secrets/{}/rotation", Part::Rotation),
    part(Post, "/secrets/{}/rotate", Part::Rotation),
    part(Get, "/rotation-targets", Part::Rotation),
    part(Post, "/rotation-targets", Part::Rotation),
    part(Put, "/rotation-targets/{}", Part::Rotation),
    part(Delete, "/rotation-targets/{}", Part::Rotation),
];

/// True when an address, without its query, has the form of an entry.
pub fn fits(pattern: &str, path: &str) -> bool {
    let path = path.split_once('?').map_or(path, |(p, _)| p);
    let (mut a, mut b) = (pattern.split('/'), path.split('/'));
    loop {
        match (a.next(), b.next()) {
            (None, None) => return true,
            (Some("{}"), Some(y)) if !y.is_empty() => {}
            (Some(x), Some(y)) if x == y && x != "{}" => {}
            _ => return false,
        }
    }
}

/// May the page make this call?
pub fn allowed(verb: Verb, path: &str) -> bool {
    CALLS
        .iter()
        .any(|c| c.verb == verb && fits(c.path, path) && has(c.part))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_fits_its_entry_only() {
        assert!(fits("/secrets/{}", "/secrets/a%2Fb?x=/y"));
        assert!(fits("/secrets", "/secrets?folder=a/b"));
        for wrong in ["/secrets/", "/secrets", "/secrets/a/b", "secrets/a"] {
            assert!(!fits("/secrets/{}", wrong), "{wrong}");
        }
        assert!(!allowed(Get, "/secrets/a/no-such-call"));
        assert!(!allowed(Delete, "/audit"));
        assert!(allowed(Get, "/audit?actor=a"));
    }

    #[test]
    fn no_call_stands_twice() {
        for (n, a) in CALLS.iter().enumerate() {
            let twice = CALLS[n + 1..]
                .iter()
                .any(|b| a.verb == b.verb && a.path == b.path);
            assert!(!twice, "{} {}", a.verb.name(), a.path);
        }
    }

    /// What a release sends when a page of a switched-off part is opened by some way nobody thought of.
    #[cfg(not(feature = "mock"))]
    #[test]
    fn a_switched_off_part_sends_nothing() {
        use crate::parts::released;
        for c in CALLS {
            let on = c.part.is_none_or(released);
            assert_eq!(
                allowed(c.verb, &c.path.replace("{}", "x")),
                on,
                "{}",
                c.path
            );
        }
    }
}
