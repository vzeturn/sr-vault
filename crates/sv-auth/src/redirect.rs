//! What every sign-in through a redirect needs: the value that ties a request to the browser that made it,
//! and limits, because starting needs no sign-in.
use crate::crypto::{Secret, random_token};
use crate::error::AuthError;
use crate::session::SessionHandle;
use crate::store::{Store, Table};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

/// Time a person has for the sign-in at the identity provider.
pub const REQUEST_TTL_MS: i64 = 10 * 60_000;
/// Open requests in total, starts per address and per IPv6 network in one window. A whole office can
/// come from one address.
const MAX_OPEN_REQUESTS: usize = 100_000;
/// Left free for step-ups, which are limited per session.
const STEP_UP_RESERVE: usize = 10_000;
const MAX_STARTS_PER_ADDRESS: u32 = 1_000;
const MAX_STARTS_PER_NETWORK: u32 = 5_000;
const MAX_STARTS_PER_SESSION: u32 = 30;
const MAX_ADDRESSES: usize = 100_000;

/// The value of the cookie in the request, if this server could have made it: a second tab must not make
/// the first one useless. Anything else is replaced, not stored.
pub(crate) fn browser_value(given: Option<&str>) -> Result<Secret, AuthError> {
    match given.filter(|b| is_browser_value(b)) {
        Some(b) => Ok(Secret::from(b)),
        None => random_token(),
    }
}

fn is_browser_value(text: &str) -> bool {
    text.len() == 43
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// What the starts are counted for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum StartKey {
    Address(IpAddr),
    /// IPv6 /64.
    Network(IpAddr),
    Session(String),
}

/// Counts starts and looks at the number of open requests in `table`.
pub(crate) struct Starts {
    table: Table,
    counted: Mutex<HashMap<StartKey, (i64, u32)>>,
}

impl Starts {
    pub(crate) fn new(table: Table) -> Self {
        Self {
            table,
            counted: Mutex::default(),
        }
    }

    pub(crate) fn sign_in(&self, store: &dyn Store, ip: IpAddr, now: i64) -> Result<(), AuthError> {
        let ip = ip.to_canonical();
        let mut keys = vec![(StartKey::Address(ip), MAX_STARTS_PER_ADDRESS)];
        if ip.is_ipv6() {
            let net = crate::throttle::counted_address(ip);
            keys.push((StartKey::Network(net), MAX_STARTS_PER_NETWORK));
        }
        self.count(&keys, now)?;
        self.room(store, MAX_OPEN_REQUESTS, now)
    }

    pub(crate) fn step_up(
        &self,
        store: &dyn Store,
        session: &SessionHandle,
        now: i64,
    ) -> Result<(), AuthError> {
        let key = StartKey::Session(session.key().to_owned());
        self.count(&[(key, MAX_STARTS_PER_SESSION)], now)?;
        self.room(store, MAX_OPEN_REQUESTS + STEP_UP_RESERVE, now)
    }

    /// Counts one start for every key, or none of them.
    fn count(&self, keys: &[(StartKey, u32)], now: i64) -> Result<(), AuthError> {
        let mut starts = self.counted.lock().unwrap_or_else(PoisonError::into_inner);
        let running = |e: &(i64, u32)| e.0 + REQUEST_TTL_MS > now;
        // The clock was put right and is now before the window: the window begins now and keeps its count.
        for (key, _) in keys {
            if let Some(e) = starts.get_mut(key) {
                e.0 = e.0.min(now);
            }
        }
        for (key, limit) in keys {
            let entry = starts.get(key).filter(|e| running(e));
            if let Some((since, _)) = entry.filter(|e| e.1 >= *limit) {
                return Err(AuthError::Throttled {
                    retry_after_ms: (since + REQUEST_TTL_MS - now).unsigned_abs(),
                });
            }
        }
        if starts.len() + keys.len() > MAX_ADDRESSES {
            starts.retain(|_, e| {
                e.0 = e.0.min(now);
                running(e)
            });
            // Sessions are few and belong to people who signed in: they are always let through.
            let open = keys.iter().all(|k| matches!(k.0, StartKey::Session(_)));
            if starts.len() + keys.len() > MAX_ADDRESSES && !open {
                return Err(AuthError::Overloaded);
            }
        }
        for (key, _) in keys {
            let entry = starts.entry(key.clone()).or_insert((now, 0));
            if !running(entry) {
                *entry = (now, 0);
            }
            entry.1 += 1;
        }
        Ok(())
    }

    fn room(&self, store: &dyn Store, limit: usize, now: i64) -> Result<(), AuthError> {
        if store.count(self.table)? >= limit {
            store.purge_expired(now)?;
            if store.count(self.table)? >= limit {
                return Err(AuthError::Overloaded);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A full window from a clock that was hours ahead ends after its own time, not after those hours.
    #[test]
    fn a_clock_that_is_put_right_does_not_lengthen_the_window() {
        const AHEAD: i64 = 10 * 60 * 60_000;
        let now = 1_800_000_000_000;
        let starts = Starts::new(Table::Ticket);
        let keys = [(StartKey::Session("s".to_owned()), 2)];
        starts.count(&keys, now + AHEAD).unwrap();
        starts.count(&keys, now + AHEAD).unwrap();
        // The count stays: moving back gives no new starts.
        let refused = starts.count(&keys, now).unwrap_err();
        assert!(
            matches!(refused, AuthError::Throttled { retry_after_ms } if retry_after_ms == REQUEST_TTL_MS.unsigned_abs())
        );
        starts.count(&keys, now + REQUEST_TTL_MS).unwrap();
    }
}
