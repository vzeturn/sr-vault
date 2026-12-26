//! Which identities belong to one person. Names never decide this. Two identities are one person only
//! through a claim of the identity provider that holds the objectGUID of the directory account, through
//! the password of the directory account, or through a link that an administrator made. That last one
//! proves "the same person" and never "somebody else": the administrator may be the one who gains from it.
use crate::clock::Clock;
use crate::error::{AuthError, Refusal};
use crate::store::{Store, Table, decode, load, save_new};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

/// Longest chain: break-glass account, SAML or Microsoft account, directory account.
const MAX_CHAIN: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkSource {
    /// The identity provider named the directory account in a signed claim.
    Claim,
    /// The person signed in at Microsoft and proved the directory account with its password and
    /// the TOTP of the vault.
    Password,
    Administrator,
}

#[derive(Serialize, Deserialize)]
struct Record {
    to: String,
    source: LinkSource,
    by: Option<String>,
    at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonLink {
    pub identity: String,
    pub linked_to: String,
    pub source: LinkSource,
    /// Identity of the administrator.
    pub created_by: Option<String>,
    pub created_at: i64,
}

/// Answer to "are these two different people?".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonMatch {
    Same,
    /// Two accounts of the same directory or identity provider, which knows its people.
    Different,
    /// It could be one person with two ways in: different sources without a link, or two break-glass
    /// accounts, which one administrator can make alone.
    NotProvedDifferent,
}

impl PersonMatch {
    /// Why the second must not approve what the first requested. None: the approval is allowed.
    #[must_use]
    pub fn refusal(self) -> Option<Refusal> {
        match self {
            Self::Different => None,
            Self::Same => Some(Refusal::ApproverIsRequester),
            Self::NotProvedDifferent => Some(Refusal::PersonsNotLinked),
        }
    }
}

pub(crate) fn saml_identity(issuer: &str, object_id: &str) -> String {
    format!("saml:{issuer}|{object_id}")
}

pub(crate) fn oidc_identity(tenant: &Uuid, object_id: &Uuid) -> String {
    format!("oidc:{tenant}|{object_id}")
}

pub(crate) fn ldap_identity(directory: &str, guid: &Uuid) -> String {
    format!("ldap:{directory}|{guid}")
}

/// "saml:ISSUER", "oidc:TENANT", "ldap:DIRECTORY", "local" or "machine". Two different identities of one source are
/// two accounts. None: not an identity.
pub(crate) fn source_of(identity: &str) -> Option<&str> {
    let (kind, rest) = identity.split_once(':')?;
    match kind {
        "saml" | "oidc" | "ldap" => {
            let (source, id) = identity.split_once('|')?;
            (source.len() > kind.len() + 1 && !id.is_empty()).then_some(source)
        }
        "local" | "machine" if !rest.is_empty() => Some(kind),
        _ => None,
    }
}

/// Directory or identity provider of an identity. Its accounts are given to people by somebody outside
/// this server, so two of them are two people. Break-glass accounts and machines prove nothing.
fn people_source(identity: &str) -> Option<&str> {
    source_of(identity).filter(|s| !matches!(*s, "local" | "machine"))
}

/// Which end of a link an identity is: the directory account stands for the person, then the SAML or
/// Microsoft account. A machine is never a person.
fn rank_of(identity: &str) -> Option<u8> {
    source_of(identity)?;
    match identity.split_once(':')?.0 {
        "local" => Some(0),
        "saml" | "oidc" => Some(1),
        "ldap" => Some(2),
        _ => None,
    }
}

/// objectGUID as text, with or without braces, or as base64 of the 16 bytes in the order of AD
/// (the ImmutableId of Entra).
pub(crate) fn guid_of(text: &str) -> Option<Uuid> {
    let text = text.trim();
    let guid = Uuid::try_parse(text).ok().or_else(|| {
        let raw: [u8; 16] = STANDARD.decode(text).ok()?.try_into().ok()?;
        Some(Uuid::from_bytes_le(raw))
    })?;
    (!guid.is_nil() && !guid.is_max()).then_some(guid)
}

#[derive(Clone)]
pub struct People {
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
}

impl People {
    #[must_use]
    pub fn new(store: Arc<dyn Store>, clock: Arc<dyn Clock>) -> Self {
        Self { store, clock }
    }

    /// The identity and everything it is linked to, the person last. `proof`: stops at a link that an
    /// administrator made.
    fn chain(&self, identity: &str, proof: bool) -> Result<Vec<String>, AuthError> {
        let now = self.clock.now_ms();
        let mut chain = vec![identity.to_owned()];
        let mut at = identity.to_owned();
        while let Some(r) = load::<Record>(&*self.store, Table::PersonLink, &at, now)? {
            if proof && r.source == LinkSource::Administrator {
                break;
            }
            if chain.len() == MAX_CHAIN || chain.contains(&r.to) {
                return Err(AuthError::Internal("person links"));
            }
            chain.push(r.to.clone());
            at = r.to;
        }
        Ok(chain)
    }

    /// The person of an identity: itself, or the identity at the end of its links.
    pub fn person_of(&self, identity: &str) -> Result<String, AuthError> {
        let mut chain = self.chain(identity, false)?;
        chain.pop().ok_or(AuthError::Internal("person links"))
    }

    /// The one check for "never the requester". Takes the `id` of both principals and looks at the
    /// links as they are now. Approve only if [`PersonMatch::refusal`] gives None.
    pub fn same_or_unlinked_person(&self, a: &str, b: &str) -> Result<PersonMatch, AuthError> {
        if self.person_of(a)? == self.person_of(b)? {
            return Ok(PersonMatch::Same);
        }
        let (a, b) = (self.chain(a, true)?, self.chain(b, true)?);
        let common = a
            .iter()
            .filter_map(|x| people_source(x))
            .any(|s| b.iter().any(|y| people_source(y) == Some(s)));
        Ok(if common {
            PersonMatch::Different
        } else {
            PersonMatch::NotProvedDifferent
        })
    }

    /// Says that two identities are one person. The order does not matter. Returns the identity that now
    /// points to the other one, or None if the link was there already. An identity that is linked to
    /// somebody else is refused until that link is removed.
    pub(crate) fn link(
        &self,
        a: &str,
        b: &str,
        source: LinkSource,
        by: Option<&str>,
    ) -> Result<Option<String>, AuthError> {
        let rank = |id| rank_of(id).ok_or(Refusal::LinkNotAllowed);
        let (ra, rb) = (rank(a)?, rank(b)?);
        // Links go up in rank only, so there is no circle, also not when two are made at once.
        let (from, to) = match ra.cmp(&rb) {
            std::cmp::Ordering::Less => (a, b),
            std::cmp::Ordering::Greater => (b, a),
            // Two accounts of one kind are two people.
            std::cmp::Ordering::Equal => return Err(Refusal::LinkNotAllowed.into()),
        };
        let now = self.clock.now_ms();
        let chain = self.chain(from, false)?;
        if chain.last() == self.chain(to, false)?.last() {
            return Ok(None);
        }
        // No new link while one of them is damaged or gone: it could be the one that speaks against this.
        self.list()?;
        let record = Record {
            to: to.to_owned(),
            source,
            by: by.map(str::to_owned),
            at: now,
        };
        if chain.len() == 1 && save_new(&*self.store, Table::PersonLink, from, &record, None, now)?
        {
            Ok(Some(from.to_owned()))
        } else {
            Err(Refusal::PersonConflict.into())
        }
    }

    /// Another Microsoft account than `identity` that points to the directory account.
    pub(crate) fn microsoft_account_of(
        &self,
        account: &str,
        identity: &str,
    ) -> Result<Option<String>, AuthError> {
        let all = self.list()?.into_iter();
        Ok(all
            .filter(|l| l.linked_to == account && l.identity.starts_with("oidc:"))
            .map(|l| l.identity)
            .find(|i| i != identity))
    }

    pub(crate) fn unlink(&self, identity: &str) -> Result<bool, AuthError> {
        let now = self.clock.now_ms();
        let old = self.store.take(Table::PersonLink, identity, now)?;
        Ok(old.is_some())
    }

    pub fn list(&self) -> Result<Vec<PersonLink>, AuthError> {
        self.store
            .list(Table::PersonLink, self.clock.now_ms())?
            .into_iter()
            .map(|(identity, raw)| {
                let r: Record = decode(&raw)?;
                Ok(PersonLink {
                    identity,
                    linked_to: r.to,
                    source: r.source,
                    created_by: r.by,
                    created_at: r.at,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::clock::ManualClock;
    use crate::store::MemoryStore;

    const SAML: &str = "saml:https://idp.test|a1";
    const SAML_2: &str = "saml:https://idp.test|a2";
    const LDAP: &str = "ldap:corp.test|g1";
    const LDAP_2: &str = "ldap:corp.test|g2";
    const LOCAL: &str = "local:1";
    const MACHINE: &str = "machine:1";

    fn people() -> People {
        let clock = Arc::new(ManualClock::new(1_800_000_000_000));
        People::new(Arc::new(MemoryStore::default()), clock)
    }

    fn join(p: &People, a: &str, b: &str) -> Result<Option<String>, Option<Refusal>> {
        p.link(a, b, LinkSource::Administrator, Some("local:9"))
            .map_err(|e| e.refusal())
    }

    /// R10.
    #[test]
    fn who_may_approve() {
        use PersonMatch::{Different, NotProvedDifferent, Same};
        let p = people();
        let ask = |a: &str, b: &str| {
            let r = p.same_or_unlinked_person(a, b).unwrap();
            assert_eq!(r, p.same_or_unlinked_person(b, a).unwrap(), "{a} {b}");
            r
        };
        assert_eq!(ask(SAML, SAML), Same);
        assert_eq!(ask(SAML, SAML_2), Different);
        assert_eq!(ask(LDAP, LDAP_2), Different);
        assert_eq!(ask("ldap:other.test|g1", LDAP), NotProvedDifferent);
        assert_eq!(ask(SAML, LDAP), NotProvedDifferent);
        assert_eq!(ask(SAML, LOCAL), NotProvedDifferent);
        assert_eq!(ask(MACHINE, LDAP), NotProvedDifferent);
        for unknown in ["", "ann", "saml:", "saml:x", "saml:|x", "ldap:x|"] {
            assert_eq!(ask(unknown, LDAP), NotProvedDifferent, "{unknown}");
        }
        join(&p, SAML, LDAP).unwrap();
        join(&p, SAML, LOCAL).unwrap();
        assert_eq!(ask(SAML, LDAP), Same);
        assert_eq!(ask(LOCAL, LDAP), Same);
        // R29: a link by hand does not make anybody somebody else.
        assert_eq!(ask(SAML, LDAP_2), NotProvedDifferent);
        assert_eq!(ask(LOCAL, SAML_2), NotProvedDifferent);
        assert_eq!(ask(LOCAL, LDAP_2), NotProvedDifferent);
        // R28.
        assert_eq!(ask(LOCAL, "local:2"), NotProvedDifferent);
        assert_eq!(ask(MACHINE, "machine:2"), NotProvedDifferent);
        // The claim of the identity provider says which directory account the person has.
        p.link(SAML_2, LDAP_2, LinkSource::Claim, None).unwrap();
        assert_eq!(ask(SAML_2, LDAP), Different);
        assert_eq!(ask(SAML_2, LDAP_2), Same);
        assert_eq!(Different.refusal(), None);
        assert_eq!(Same.refusal(), Some(Refusal::ApproverIsRequester));
        let r = NotProvedDifferent.refusal().unwrap();
        assert_eq!(AuthError::from(r).public_code(), "persons_not_linked");
    }

    /// R9.
    #[test]
    fn rules_for_links() {
        let p = people();
        for (a, b) in [
            (SAML, SAML_2),
            (LDAP, LDAP_2),
            (LOCAL, "local:2"),
            (SAML, SAML),
            (MACHINE, LDAP),
            (SAML, MACHINE),
            ("ann", LDAP),
        ] {
            assert_eq!(
                join(&p, a, b),
                Err(Some(Refusal::LinkNotAllowed)),
                "{a} {b}"
            );
        }
        // The order does not matter: the directory account is the person.
        assert_eq!(join(&p, LDAP, SAML).unwrap().as_deref(), Some(SAML));
        assert_eq!(join(&p, SAML, LDAP), Ok(None), "there already");
        assert_eq!(join(&p, SAML, LDAP_2), Err(Some(Refusal::PersonConflict)));
        assert_eq!(join(&p, LOCAL, SAML).unwrap().as_deref(), Some(LOCAL));
        assert_eq!(p.person_of(LOCAL).unwrap(), LDAP);
        assert_eq!(join(&p, LOCAL, LDAP), Ok(None), "the same person already");
        let all = p.list().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].created_by.as_deref(), Some("local:9"));
        assert!(p.unlink(SAML).unwrap() && !p.unlink(SAML).unwrap());
        assert_eq!(p.person_of(LOCAL).unwrap(), SAML);
        assert!(join(&p, SAML, LDAP_2).is_ok());
    }

    #[test]
    fn two_links_at_once_have_one_winner() {
        let p = people();
        let done = std::thread::scope(|t| {
            let runs: Vec<_> = (0..8)
                .map(|n| {
                    let p = &p;
                    t.spawn(move || join(p, SAML, &format!("ldap:corp.test|g{n}")).is_ok())
                })
                .collect();
            runs.into_iter()
                .filter_map(|h| h.join().ok())
                .filter(|x| *x)
                .count()
        });
        assert_eq!(done, 1);
    }

    /// R7.
    #[test]
    fn forms_of_a_guid() {
        let text = "03020100-0504-0706-0809-0a0b0c0d0e0f";
        let guid = Uuid::parse_str(text).unwrap();
        for good in [
            text.to_owned(),
            text.to_uppercase(),
            format!(" {{{text}}} "),
            // AD order: the bytes 0 to 15.
            "AAECAwQFBgcICQoLDA0ODw==".to_owned(),
        ] {
            assert_eq!(guid_of(&good), Some(guid), "{good}");
        }
        for bad in [
            "",
            "ann@corp.test",
            "AAECAwQFBgcICQoLDA0O",
            "AAAAAAAAAAAAAAAAAAAAAA==",
            "00000000-0000-0000-0000-000000000000",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
        ] {
            assert_eq!(guid_of(bad), None, "{bad}");
        }
    }
}
