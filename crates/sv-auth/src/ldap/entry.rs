//! Reads directory entries. Never trusts their form: a bad entry is an error, not a panic.
use crate::error::Refusal;
use crate::person::ldap_identity;
use crate::principal::{Principal, login_of};
use ldap3::ResultEntry;
use std::collections::HashMap;
use sv_types::AuthMethod;

pub(super) const ACCOUNT_ATTRIBUTES: [&str; 8] = [
    "objectGUID",
    "sAMAccountName",
    "userPrincipalName",
    "mail",
    "displayName",
    "userAccountControl",
    "accountExpires",
    "msDS-User-Account-Control-Computed",
];

const UAC_DISABLED: i64 = 0x2;
const UAC_LOCKED: i64 = 0x10;
const UAC_NORMAL_ACCOUNT: i64 = 0x200;
const UAC_PASSWORD_EXPIRED: i64 = 0x80_0000;
/// Milliseconds from 1601 to 1970.
const FILETIME_OFFSET_MS: i64 = 11_644_473_600_000;

pub(super) struct Entry {
    pub dn: String,
    values: HashMap<String, Vec<Vec<u8>>>,
}

impl Entry {
    /// SearchResultEntry ::= { objectName, attributes SEQUENCE OF { type, vals SET OF value } }
    pub(super) fn read(raw: ResultEntry) -> Option<Self> {
        let mut parts = raw.0.expect_constructed()?.into_iter();
        let dn = String::from_utf8(parts.next()?.expect_primitive()?).ok()?;
        let mut values = HashMap::new();
        for attribute in parts.next()?.expect_constructed()? {
            let mut pair = attribute.expect_constructed()?.into_iter();
            let name = String::from_utf8(pair.next()?.expect_primitive()?).ok()?;
            let set: Option<Vec<_>> = pair
                .next()?
                .expect_constructed()?
                .into_iter()
                .map(|v| v.expect_primitive())
                .collect();
            values.insert(name.to_ascii_lowercase(), set?);
        }
        Some(Self { dn, values })
    }

    fn one(&self, name: &str) -> Option<&[u8]> {
        match self.values.get(&name.to_ascii_lowercase())?.as_slice() {
            [one] => Some(one),
            _ => None,
        }
    }

    fn text(&self, name: &str) -> Option<String> {
        let t = String::from_utf8(self.one(name)?.to_vec()).ok()?;
        (!t.trim().is_empty()).then(|| t.trim().to_owned())
    }

    fn number(&self, name: &str) -> Option<i64> {
        self.text(name)?.parse().ok()
    }
}

/// The form in which group DNs are compared: ASCII letters in lower case, everything else as it is. AD
/// always writes a name the same way, and folding other letters would make different groups one.
#[must_use]
pub fn group_key(dn: &str) -> String {
    dn.trim().to_ascii_lowercase()
}

#[derive(Debug)]
pub(super) struct Account {
    pub dn: String,
    /// Lasting id of the account: name, group and place in the tree can change.
    pub identity: String,
    login: String,
    mail: Option<String>,
    display: String,
    control: i64,
    computed: i64,
    expires: i64,
}

/// Name of a directory, part of every identity in it: "DC=corp,DC=example" at the end of the base DN as
/// "corp.example", or the whole base DN if it has no such parts.
pub(super) fn directory_id(base_dn: &str) -> Option<String> {
    let lower = base_dn.trim().to_ascii_lowercase();
    let parts: Vec<_> = lower
        .split(',')
        .filter_map(|p| p.trim().strip_prefix("dc="))
        .collect();
    let id = match parts.join(".") {
        d if d.is_empty() => lower.clone(),
        d => d,
    };
    let clean = !id.is_empty() && !id.contains('|') && !id.chars().any(char::is_control);
    clean.then_some(id)
}

impl Account {
    /// A missing or unreadable state counts as the unsafe one.
    pub(super) fn read(e: &Entry, directory: &str) -> Result<Self, Refusal> {
        let unknown = Refusal::AccountStateUnknown;
        let guid: [u8; 16] = e
            .one("objectGUID")
            .and_then(|g| g.try_into().ok())
            .ok_or(unknown)?;
        let short = e.text("sAMAccountName").ok_or(unknown)?;
        // The form with a backslash cannot be the principal name of somebody else.
        let login = e
            .text("userPrincipalName")
            .unwrap_or_else(|| format!("{directory}\\{short}"));
        let login = login_of(&login).ok_or(unknown)?;
        if e.dn.is_empty() {
            return Err(unknown);
        }
        let control = e.number("userAccountControl").ok_or(unknown)?;
        // Computed by the server on request. Not every server knows it; a present but bad one is refused.
        let computed = match e.one("msDS-User-Account-Control-Computed") {
            Some(_) => e
                .number("msDS-User-Account-Control-Computed")
                .ok_or(unknown)?,
            None => 0,
        };
        let expires = match e.one("accountExpires") {
            Some(_) => e.number("accountExpires").ok_or(unknown)?,
            None => 0,
        };
        Ok(Self {
            dn: e.dn.clone(),
            // AD stores the first three parts of a GUID in little-endian order.
            identity: ldap_identity(directory, &uuid::Uuid::from_bytes_le(guid)),
            display: e.text("displayName").map_or(short, |d| {
                d.chars().filter(|c| !c.is_control()).take(256).collect()
            }),
            login,
            // A name for the comparison only, so an odd one is no reason to refuse the account.
            mail: e.text("mail").as_deref().and_then(login_of),
            control,
            computed,
            expires,
        })
    }

    /// AD checks the same in the bind; this does not depend on it.
    pub(super) fn check_state(&self, now: i64) -> Result<(), Refusal> {
        if self.control & UAC_NORMAL_ACCOUNT == 0 {
            return Err(Refusal::AccountStateUnknown);
        }
        if self.control & UAC_DISABLED != 0 {
            return Err(Refusal::AccountDisabled);
        }
        if self.computed & UAC_LOCKED != 0 {
            return Err(Refusal::AccountLocked);
        }
        if self.computed & UAC_PASSWORD_EXPIRED != 0 {
            return Err(Refusal::PasswordExpired);
        }
        // 0 and the largest number mean never.
        let never = self.expires == 0 || self.expires == i64::MAX;
        if !never && self.expires / 10_000 - FILETIME_OFFSET_MS <= now {
            return Err(Refusal::AccountExpired);
        }
        Ok(())
    }

    pub(super) fn principal(self, groups: Vec<String>) -> Principal {
        let mail = self.mail;
        let who = Principal::new(
            self.identity,
            AuthMethod::Ldap,
            self.login,
            self.display,
            groups,
        );
        Principal { mail, ..who }
    }
}

/// AD puts the reason into the text of the bind answer: "... AcceptSecurityContext error, data 533, ...".
pub(super) fn refusal_in(text: &str) -> Refusal {
    let code = text
        .split("data ")
        .nth(1)
        .and_then(|t| t.split(|c: char| !c.is_ascii_alphanumeric()).next());
    match code {
        Some("533") => Refusal::AccountDisabled,
        Some("701") => Refusal::AccountExpired,
        Some("775") => Refusal::AccountLocked,
        Some("532" | "773") => Refusal::PasswordExpired,
        _ => Refusal::BadCredentials,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const NOW: i64 = 1_800_000_000_000;

    fn read(e: &Entry) -> Result<Account, Refusal> {
        Account::read(e, "example.test")
    }

    fn entry(values: &[(&str, &[u8])]) -> Entry {
        let mut e = Entry {
            dn: "CN=Ann,OU=People,DC=example,DC=test".into(),
            values: HashMap::from([
                ("objectguid".to_owned(), vec![(0..16).collect()]),
                ("samaccountname".to_owned(), vec![b"Ann".to_vec()]),
                ("useraccountcontrol".to_owned(), vec![b"512".to_vec()]),
            ]),
        };
        for (k, v) in values {
            e.values.insert(k.to_ascii_lowercase(), vec![v.to_vec()]);
        }
        e
    }

    #[test]
    fn account_names() {
        let a = read(&entry(&[])).unwrap();
        assert!(a.check_state(NOW).is_ok());
        let p = a.principal(vec![]);
        assert_eq!(p.login, "example.test\\ann");
        assert_eq!(
            p.id,
            "ldap:example.test|03020100-0504-0706-0809-0a0b0c0d0e0f"
        );
        assert_eq!(p.person, p.id);
        let a = read(&entry(&[("userPrincipalName", b"Ann@Corp.test")])).unwrap();
        let p = a.principal(vec![]);
        assert_eq!((p.login.as_str(), p.mail), ("ann@corp.test", None));
        for (mail, want) in [
            ("Ann@Example.test", Some("ann@example.test")),
            ("\u{212A}arl@example.test", None),
            ("a b@example.test", None),
        ] {
            let a = read(&entry(&[("mail", mail.as_bytes())])).unwrap();
            assert_eq!(a.principal(vec![]).mail.as_deref(), want, "{mail}");
        }
    }

    #[test]
    fn unknown_state_is_refused() {
        for (k, v) in [
            ("objectGUID", &b"short"[..]),
            ("userAccountControl", b"x"),
            ("userAccountControl", b""),
            ("accountExpires", b"soon"),
            ("msDS-User-Account-Control-Computed", b"-"),
            ("userPrincipalName", b"a b@example.test"),
        ] {
            let r = read(&entry(&[(k, v)])).unwrap_err();
            assert_eq!(r, Refusal::AccountStateUnknown, "{k}");
        }
        let mut e = entry(&[]);
        e.values.remove("useraccountcontrol");
        assert!(read(&e).is_err());
    }

    #[test]
    fn account_states() {
        let filetime = |ms: i64| ((ms + FILETIME_OFFSET_MS) * 10_000).to_string();
        let (past, future) = (filetime(NOW - 1000), filetime(NOW + 1000));
        let never = i64::MAX.to_string();
        for (k, v, want) in [
            ("userAccountControl", "514", Err(Refusal::AccountDisabled)),
            (
                "userAccountControl",
                "4096",
                Err(Refusal::AccountStateUnknown),
            ),
            (
                "msDS-User-Account-Control-Computed",
                "16",
                Err(Refusal::AccountLocked),
            ),
            (
                "msDS-User-Account-Control-Computed",
                "8388608",
                Err(Refusal::PasswordExpired),
            ),
            (
                "accountExpires",
                past.as_str(),
                Err(Refusal::AccountExpired),
            ),
            ("accountExpires", future.as_str(), Ok(())),
            ("accountExpires", never.as_str(), Ok(())),
            ("accountExpires", "0", Ok(())),
        ] {
            let a = read(&entry(&[(k, v.as_bytes())])).unwrap();
            assert_eq!(a.check_state(NOW), want, "{k} {v}");
        }
    }

    #[test]
    fn bind_reasons() {
        let text =
            |c: &str| format!("80090308: LdapErr: DSID-0C09, comment: x error, data {c}, v1");
        for (c, want) in [
            ("52e", Refusal::BadCredentials),
            ("533", Refusal::AccountDisabled),
            ("701", Refusal::AccountExpired),
            ("773", Refusal::PasswordExpired),
            ("775", Refusal::AccountLocked),
        ] {
            assert_eq!(refusal_in(&text(c)), want);
        }
        assert_eq!(refusal_in(""), Refusal::BadCredentials);
    }
}
