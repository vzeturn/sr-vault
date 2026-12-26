//! Refusals of callers without an identity. A flood of them must not fill the disk through the audit chain, so equal
//! ones are counted and written as one record with their number, at the latest after a minute.
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use sv_core::{AuditEvent, Context, Vault};
use sv_types::Outcome;

const MAX_KINDS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Kind {
    /// None: more kinds than the table holds.
    ip: Option<IpAddr>,
    action: &'static str,
    why: &'static str,
}

#[derive(Default)]
pub struct Denials(Mutex<HashMap<Kind, u64>>);

impl Denials {
    fn lock(&self) -> MutexGuard<'_, HashMap<Kind, u64>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn add(&self, ip: IpAddr, action: &'static str, why: &'static str) {
        let mut m = self.lock();
        let mut kind = Kind {
            ip: Some(ip),
            action,
            why,
        };
        if m.len() >= MAX_KINDS && !m.contains_key(&kind) {
            kind.ip = None;
        }
        *m.entry(kind).or_default() += 1;
    }

    /// Writes what was counted. What cannot be written is kept.
    pub fn flush(&self, vault: &Vault) {
        let all: Vec<_> = self.lock().drain().collect();
        for (kind, count) in all {
            let mut ctx = Context::system("http");
            ctx.source_ip = kind.ip.map(|i| i.to_string());
            let event = AuditEvent::new(kind.action, Outcome::Denied)
                .detail("why", kind.why)
                .detail("count", count);
            if let Err(e) = vault.record(&ctx, event) {
                tracing::error!(
                    code = e.code(),
                    count,
                    "refusals could not be written to the audit chain"
                );
                *self.lock().entry(kind).or_default() += count;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flood_stays_a_small_number_of_records() {
        let d = Denials::default();
        for n in 0..50_000_u32 {
            d.add(IpAddr::V4(n.into()), "http.refused", "no_session");
        }
        let m = d.lock();
        assert_eq!(m.len(), MAX_KINDS + 1);
        assert_eq!(m.values().sum::<u64>(), 50_000);
    }
}
