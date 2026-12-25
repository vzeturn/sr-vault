//! Reading the chain: query, forwarding, counts and verification.
use crate::{
    audit::{Checkpoint, Head, Row, epoch_of, seq_of},
    crypto::hex,
    engine::{place, rd},
    error::{Error, Result},
    model::*,
    store::{self, T, row},
    vault::Vault,
};
use aws_lc_rs::constant_time::verify_slices_are_equal as same;
use redb::{ReadTransaction, ReadableTable};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use sv_types::*;

/// Records looked at in one query call, so that a rare filter cannot hold a thread for long.
const MAX_SCAN: usize = 20_000;

/// The record before the oldest one still stored.
#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct Base {
    pub seq: u64,
    pub hash: String,
}

impl Vault {
    /// Returns when the record is durable, with its number. While sealed it goes to the spool (number 0).
    pub fn record(&self, ctx: &Context, event: AuditEvent) -> Result<u64> {
        let (c, e) = (ctx.clone(), event.clone());
        match self.writer.submit(move |tx| Ok(tx.log(&c, e))) {
            Err(Error::Sealed | Error::NotInitialised) => {}
            other => return other,
        }
        let ctx = ctx.clone();
        self.writer.alone(move |engine| {
            // It may have been unsealed in between.
            if engine.chain.is_some() {
                return engine.run_now(move |tx| Ok(tx.log(&ctx, event)));
            }
            engine.spool(&ctx, event).map(|()| 0)
        })
    }

    /// Keyed hash of, for example, a failed user name, for `details`. Needs an unsealed vault.
    pub fn fingerprint(&self, text: &str) -> Result<String> {
        let mac = self
            .shared
            .ring()?
            .current
            .audit
            .mac(&[b"sv/v1/fingerprint", text.as_bytes()]);
        Ok(hex(&mac[..16]))
    }

    /// Newest first. Owner, auditor or system. A page may hold fewer items than `limit` and still have a cursor.
    pub fn audit_query(
        &self,
        ctx: &Context,
        filter: &AuditFilter,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<AuditRecord>> {
        self.authorize(ctx, &[SystemRole::Owner, SystemRole::Auditor], "audit.read")?;
        let before = match cursor {
            Some(c) => c.parse().map_err(|_| Error::Invalid("cursor"))?,
            None => u64::MAX,
        };
        let limit = limit.clamp(1, 1000);
        let q = filter.q.as_ref().map(|q| q.to_lowercase());
        let mut items = Vec::new();
        let mut next_cursor = None;
        let mut seen = 0;
        self.newest_first(before, |r| {
            seen += 1;
            let seq = r.seq;
            if matches(filter, q.as_deref(), &r) {
                items.push(r);
            }
            if items.len() == limit || seen == MAX_SCAN {
                next_cursor = Some(seq.to_string());
                return false;
            }
            true
        })?;
        Ok(Page { items, next_cursor })
    }

    /// Oldest first from `seq`, for the syslog forwarder. System only.
    pub fn audit_since(&self, ctx: &Context, seq: u64, limit: usize) -> Result<Vec<AuditRecord>> {
        self.authorize(ctx, &[], "audit.read")?;
        let (txn, epochs) = self.audit_snapshot()?;
        let table = txn.open_table(T::Audit.def())?;
        let mut out = Vec::new();
        for item in table
            .range(seq.to_be_bytes().as_slice()..)?
            .take(limit.clamp(1, 10_000))
        {
            let (k, v) = item?;
            out.push(Row::open(&epochs, k.value(), v.value())?.record()?);
        }
        Ok(out)
    }

    /// Number of records per action and outcome since a time. Looks at the newest 200,000 records at most.
    pub fn audit_counts(&self, ctx: &Context, since: TimeMs) -> Result<AuditCounts> {
        use SystemRole::*;
        self.authorize(ctx, &[Owner, Admin, Operator, Auditor], "audit.counts")?;
        let mut counts = BTreeMap::new();
        self.newest_first(u64::MAX, |r| {
            if r.time >= since {
                *counts.entry((r.action, r.outcome)).or_default() += 1;
                return true;
            }
            // Events from the sealed time are older than their neighbours.
            r.details.contains_key("spooled")
        })?;
        Ok(AuditCounts {
            counts,
            complete: true,
        })
    }

    pub fn audit_head(&self) -> Result<AuditAnchor> {
        self.shared.ring()?;
        rd(&self.shared.head)
            .as_ref()
            .map(|c| c.anchor())
            .ok_or(Error::Sealed)
    }

    /// Ed25519 key of the current checkpoints, hex.
    pub fn audit_public_key(&self) -> Result<String> {
        let (_, epochs) = self.audit_snapshot()?;
        epochs.last().ok_or(Error::Integrity)?.public_key()
    }

    /// Checks the whole chain; `known` is a record held outside (syslog).
    pub fn audit_verify(&self, ctx: &Context, known: Option<&AuditAnchor>) -> Result<ChainStatus> {
        self.authorize(
            ctx,
            &[SystemRole::Owner, SystemRole::Auditor],
            "audit.verify",
        )?;
        let status = self.check_chain(known)?;
        let outcome = match status.ok {
            true => Outcome::Success,
            false => Outcome::Failure,
        };
        let event = AuditEvent::new("audit.verify", outcome).detail("checked", status.checked);
        self.record(ctx, event)?;
        Ok(status)
    }

    fn check_chain(&self, known: Option<&AuditAnchor>) -> Result<ChainStatus> {
        let (txn, epochs) = self.audit_snapshot()?;
        let mut bad: Option<(u64, &'static str)> = None;
        // Keeps the earliest fault.
        let mut fault = |seq: u64, what: &'static str| {
            if bad.is_none_or(|(s, _)| seq < s) {
                bad = Some((seq, what));
            }
        };
        let base = self.base(&txn)?;
        let head: Option<Head> = self.meta_row(&txn, row::HEAD)?;

        // Signed points inside the chain, from the checkpoints and from outside.
        let mut points: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        let mut last_checkpoint = None;
        let mut index = 0;
        store::scan(&txn, T::Checkpoints, |k, v| {
            index += 1;
            let good = serde_json::from_slice::<Checkpoint>(v)
                .ok()
                .filter(|c| seq_of(k) == Ok(c.index) && c.index == index)
                .filter(|c| c.verify(&epochs).is_ok());
            match good {
                Some(c) => {
                    last_checkpoint = Some(c.time);
                    points.entry(c.seq).or_default().push(c.hash);
                }
                None => fault(base.seq + 1, "a checkpoint is damaged or missing"),
            }
            Ok(())
        })?;
        if head.as_ref().is_some_and(|h| h.cp_index != index) {
            fault(base.seq + 1, "a checkpoint is damaged or missing");
        }
        if let Some(a) = known.filter(|a| a.seq > base.seq) {
            points
                .entry(a.seq)
                .or_default()
                .push(a.hash.to_ascii_lowercase());
        }

        let mut seq = base.seq;
        let mut prev = base.hash;
        let mut checked = 0;
        store::scan(&txn, T::Audit, |k, v| {
            let found = seq_of(k)?;
            if found != seq + 1 {
                fault(seq + 1, "a record is missing");
            }
            seq = found;
            checked += 1;
            let Ok(r) = Row::open(&epochs, k, v) else {
                fault(found, "a record was changed or moved");
                // The next record names the hash that this one had; it is checked against itself.
                prev = String::new();
                return Ok(());
            };
            let expected = epoch_of(&epochs, found)?.mac(&[r.prev(), r.json()]);
            if same(&expected, r.hash()).is_err() || r.body().map(|b| b.seq) != Ok(found) {
                fault(found, "a record was changed");
            }
            if !prev.is_empty() && prev != hex(r.prev()) {
                fault(found, "a record does not follow the one before it");
            }
            prev = hex(r.hash());
            if points
                .remove(&found)
                .is_some_and(|p| p.iter().any(|h| *h != prev))
            {
                fault(
                    found,
                    "a record differs from its checkpoint or outside copy",
                );
            }
            Ok(())
        })?;
        points.retain(|s, _| *s > seq);
        if !points.is_empty() {
            fault(seq + 1, "the end of the chain was cut off");
        }
        match head {
            Some(h) if h.seq == seq && (h.hash == prev || seq == base.seq) => {}
            Some(h) => fault(seq.min(h.seq) + 1, "the end of the chain was cut off"),
            None => fault(seq + 1, "the head record is damaged or missing"),
        }
        Ok(ChainStatus {
            ok: bad.is_none(),
            checked,
            first_bad_seq: bad.map(|(s, _)| s),
            last_checkpoint,
            message: bad.map_or("the chain is complete", |(_, m)| m).to_owned(),
            compared: known.is_some(),
        })
    }

    pub(crate) fn base(&self, txn: &ReadTransaction) -> Result<Base> {
        Ok(self.meta_row(txn, row::BASE)?.unwrap_or(Base {
            seq: 0,
            hash: hex(&[0; 32]),
        }))
    }
    /// An encrypted row of the meta table. A row that does not open counts as missing.
    pub(crate) fn meta_row<R: serde::de::DeserializeOwned>(
        &self,
        txn: &ReadTransaction,
        key: &'static [u8],
    ) -> Result<Option<R>> {
        let Some(sealed) = store::fetch(txn, T::Meta, key)? else {
            return Ok(None);
        };
        let ring = self.shared.ring()?;
        Ok(ring
            .open_meta(place(T::Meta, key), &sealed)
            .ok()
            .and_then(|p| serde_json::from_slice(&p).ok()))
    }

    /// The transaction first, then the keys: the keys then always cover it.
    pub(crate) fn audit_snapshot(
        &self,
    ) -> Result<(
        ReadTransaction,
        std::sync::Arc<Vec<crate::audit::AuditEpoch>>,
    )> {
        self.shared.ring()?;
        let txn = store::begin_read(&self.shared.db)?;
        let epochs = rd(&self.shared.head)
            .as_ref()
            .map(|c| c.epochs.clone())
            .ok_or(Error::Sealed)?;
        Ok((txn, epochs))
    }

    fn newest_first(&self, before: u64, mut f: impl FnMut(AuditRecord) -> bool) -> Result<()> {
        let (txn, epochs) = self.audit_snapshot()?;
        let table = txn.open_table(T::Audit.def())?;
        for item in table.range(..before.to_be_bytes().as_slice())?.rev() {
            let (k, v) = item?;
            // A damaged row must not hide the others; `audit_verify` names it.
            let Ok(r) = Row::open(&epochs, k.value(), v.value()).and_then(|r| r.record()) else {
                tracing::error!("an audit record failed its integrity check");
                continue;
            };
            if !f(r) {
                break;
            }
        }
        Ok(())
    }
}

fn matches(f: &AuditFilter, q: Option<&str>, r: &AuditRecord) -> bool {
    let action = |a: &String| {
        r.action
            .strip_prefix(a.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    };
    let text = |q: &str| {
        [&r.target_name, &r.reason, &Some(r.actor_display.clone())]
            .into_iter()
            .flatten()
            .any(|t| t.to_lowercase().contains(q))
    };
    f.from.is_none_or(|t| r.time >= t)
        && f.to.is_none_or(|t| r.time <= t)
        && f.actor_id.as_ref().is_none_or(|a| *a == r.actor_id)
        && f.action.as_ref().is_none_or(action)
        && f.target_id
            .as_ref()
            .is_none_or(|t| Some(t) == r.target_id.as_ref())
        && f.outcome.is_none_or(|o| o == r.outcome)
        && q.is_none_or(text)
}
