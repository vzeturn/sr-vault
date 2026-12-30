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
    /// Signed in at Microsoft for the first time: sign in to the directory account with password and code.
    Link,
}

#[derive(Serialize, Deserialize)]
struct Record {
    holder: Holder,
    purpose: Purpose,
    tries: u32,
}

/// Who gave the first factor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Holder {
    pub principal: Principal,
    /// State of a break-glass account when its password was checked, see
    /// [`crate::local::LocalAccounts::is_current`]. 0 for everybody else.
    pub generation: u64,
    /// Microsoft account that gets linked to `principal` once the second factor is good too.
    #[serde(default)]
    pub link: Option<Principal>,
    /// For [`Purpose::Link`]: hash of the cookie of the browser that signed in at Microsoft.
    #[serde(default)]
    pub browser_hash: Option<String>,
}

impl Holder {
    /// Without a generation and without a link.
    #[must_use]
    pub fn new(principal: Principal) -> Self {
        Self {
            principal,
            generation: 0,
            link: None,
            browser_hash: None,
        }
    }

    fn answers_to(&self, key: &str) -> bool {
        self.principal.answers_to(key) || self.link.as_ref().is_some_and(|l| l.answers_to(key))
    }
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

    pub fn issue(&self, holder: &Holder, purpose: Purpose) -> Result<Secret, AuthError> {
        let token = random_token()?;
        let now = self.clock.now_ms();
        let record = Record {
            holder: holder.clone(),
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

    /// Who holds the ticket, without counting a try. Nothing may be decided with this alone.
    pub(crate) fn peek(&self, token: &str, purpose: Purpose) -> Result<Holder, AuthError> {
        let key = sha256_hex(token.as_bytes());
        let found: Option<Record> =
            crate::store::load(&*self.store, Table::Ticket, &key, self.clock.now_ms())?;
        found
            .filter(|r| r.purpose == purpose)
            .map(|r| r.holder)
            .ok_or_else(|| Refusal::TicketInvalid.into())
    }

    /// Counts one try and says who holds the ticket. After five tries the ticket is gone.
    pub fn attempt(&self, token: &str, purpose: Purpose) -> Result<Holder, AuthError> {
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
                Ok((r.tries, r.holder.clone()))
            },
        )?;
        match found {
            Some((tries, holder)) if tries <= TICKET_TRIES => Ok(holder),
            Some(_) => {
                self.store.take(Table::Ticket, &key, now)?;
                Err(Refusal::TicketInvalid.into())
            }
            None => Err(Refusal::TicketInvalid.into()),
        }
    }

    /// Takes one try back that ended before anything was checked.
    pub(crate) fn give_back(&self, token: &str) -> Result<(), AuthError> {
        let now = self.clock.now_ms();
        let key = sha256_hex(token.as_bytes());
        update(&*self.store, Table::Ticket, &key, now, |r: &mut Record| {
            r.tries = r.tries.saturating_sub(1);
            Ok::<_, AuthError>(())
        })?;
        Ok(())
    }

    /// Uses the ticket up. Of two callers at the same time only one succeeds.
    pub fn redeem(&self, token: &str, purpose: Purpose) -> Result<Holder, AuthError> {
        let now = self.clock.now_ms();
        let key = sha256_hex(token.as_bytes());
        let raw = self.store.take(Table::Ticket, &key, now)?;
        let record: Option<Record> = raw.map(|b| crate::store::decode(&b)).transpose()?;
        match record {
            Some(r) if r.purpose == purpose => Ok(r.holder),
            _ => Err(Refusal::TicketInvalid.into()),
        }
    }

    /// Ends every ticket of an identity or person and says how many.
    pub fn revoke_all(&self, key: &str) -> Result<usize, AuthError> {
        let now = self.clock.now_ms();
        let mut gone = 0;
        for (id, raw) in self.store.list(Table::Ticket, now)? {
            let r: Record = crate::store::decode(&raw)?;
            if r.holder.answers_to(key) && self.store.take(Table::Ticket, &id, now)?.is_some() {
                gone += 1;
            }
        }
        Ok(gone)
    }
}
