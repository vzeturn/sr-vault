//! One-time tickets that carry a person from the first factor to the second.
use crate::clock::Clock;
use crate::crypto::{Secret, random_token, sha256_hex};
use crate::error::{AuthError, Refusal};
use crate::principal::Principal;
use crate::store::{Store, Table, save_new, update};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub const TICKET_TTL_MS: i64 = 5 * 60_000;
pub const TICKET_TRIES: u32 = 5;

/// What the holder may do next. A ticket for one purpose is worthless for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Purpose {
    /// Give a TOTP code.
    Totp,
    /// Not enrolled yet: prove the right to enrol with the code of an administrator.
    EnrolProof,
    /// Proof given, secret shown: confirm it with a first code.
    EnrolConfirm,
}

#[derive(Serialize, Deserialize)]
struct Record {
    principal: Principal,
    purpose: Purpose,
    tries: u32,
}

#[derive(Clone)]
pub struct Tickets {
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
}

impl Tickets {
    #[must_use]
    pub fn new(store: Arc<dyn Store>, clock: Arc<dyn Clock>) -> Self {
        Self { store, clock }
    }

    pub fn issue(&self, principal: &Principal, purpose: Purpose) -> Result<Secret, AuthError> {
        let token = random_token()?;
        let now = self.clock.now_ms();
        let record = Record {
            principal: principal.clone(),
            purpose,
            tries: 0,
        };
        let key = sha256_hex(token.expose().as_bytes());
        let end = Some(now + TICKET_TTL_MS);
        if save_new(&*self.store, Table::Ticket, &key, &record, end, now)? {
            Ok(token)
        } else {
            Err(AuthError::Internal("ticket"))
        }
    }

    /// Counts one try and says who holds the ticket. After five tries the ticket is gone.
    pub fn attempt(&self, token: &str, purpose: Purpose) -> Result<Principal, AuthError> {
        let now = self.clock.now_ms();
        let key = sha256_hex(token.as_bytes());
        let found = update(
            &*self.store,
            Table::Ticket,
            &key,
            now,
            |r: &mut Record| -> Result<_, AuthError> {
                if r.purpose != purpose {
                    return Err(Refusal::TicketInvalid.into());
                }
                r.tries = r.tries.saturating_add(1);
                Ok((r.tries, r.principal.clone()))
            },
        )?;
        match found {
            Some((tries, principal)) if tries <= TICKET_TRIES => Ok(principal),
            Some(_) => {
                self.store.take(Table::Ticket, &key, now)?;
                Err(Refusal::TicketInvalid.into())
            }
            None => Err(Refusal::TicketInvalid.into()),
        }
    }

    /// Uses the ticket up. Of two callers at the same time only one succeeds.
    pub fn redeem(&self, token: &str, purpose: Purpose) -> Result<Principal, AuthError> {
        let now = self.clock.now_ms();
        let key = sha256_hex(token.as_bytes());
        let raw = self.store.take(Table::Ticket, &key, now)?;
        let record: Option<Record> = raw.map(|b| crate::store::decode(&b)).transpose()?;
        match record {
            Some(r) if r.purpose == purpose => Ok(r.principal),
            _ => Err(Refusal::TicketInvalid.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::clock::ManualClock;
    use crate::store::MemoryStore;
    use sv_types::AuthMethod;

    fn setup() -> (Tickets, Arc<ManualClock>, Principal) {
        let clock = Arc::new(ManualClock::new(1_800_000_000_000));
        let p = Principal {
            id: "ldap:1".into(),
            method: AuthMethod::Ldap,
            login: "alice@vault.test".into(),
            display: "Alice".into(),
            groups: vec![],
        };
        let store = Arc::new(MemoryStore::default());
        (Tickets::new(store, clock.clone()), clock, p)
    }

    #[test]
    fn works_once_and_only_for_its_purpose() {
        let (t, _, p) = setup();
        let k = t.issue(&p, Purpose::Totp).unwrap();
        assert!(t.attempt(k.expose(), Purpose::EnrolConfirm).is_err());
        assert_eq!(t.attempt(k.expose(), Purpose::Totp).unwrap(), p);
        assert_eq!(t.redeem(k.expose(), Purpose::Totp).unwrap(), p);
        assert!(t.redeem(k.expose(), Purpose::Totp).is_err());
        assert!(t.attempt("", Purpose::Totp).is_err());
    }

    #[test]
    fn expires_and_allows_five_tries() {
        let (t, clock, p) = setup();
        let k = t.issue(&p, Purpose::Totp).unwrap();
        for _ in 0..TICKET_TRIES {
            assert!(t.attempt(k.expose(), Purpose::Totp).is_ok());
        }
        assert!(t.attempt(k.expose(), Purpose::Totp).is_err());
        assert!(t.redeem(k.expose(), Purpose::Totp).is_err());
        let k = t.issue(&p, Purpose::Totp).unwrap();
        clock.advance(TICKET_TTL_MS);
        assert!(t.attempt(k.expose(), Purpose::Totp).is_err());
    }

    #[test]
    fn two_at_once_give_one_winner_and_tries_are_not_lost() {
        let (t, _, p) = setup();
        let k = t.issue(&p, Purpose::Totp).unwrap();
        let count = |f: &(dyn Fn() -> bool + Sync)| {
            std::thread::scope(|s| {
                let hs: Vec<_> = (0..16).map(|_| s.spawn(f)).collect();
                hs.into_iter()
                    .filter_map(|h| h.join().ok())
                    .filter(|x| *x)
                    .count()
            })
        };
        assert_eq!(count(&|| t.attempt(k.expose(), Purpose::Totp).is_ok()), 5);
        let k = t.issue(&p, Purpose::Totp).unwrap();
        assert_eq!(count(&|| t.redeem(k.expose(), Purpose::Totp).is_ok()), 1);
    }
}
