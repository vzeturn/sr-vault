//! Reading the chain: query, forwarding, counts and verification.
use crate::{
    audit::{AuditEpoch, Base, Chain, Head, Row},
    collection::size_of_event,
    crypto::hex,
    engine::{rd, wr},
    error::{Error, Result},
    gaps::Gap,
    model::*,
    store::{self, T},
    vault::Vault,
};
use redb::{ReadTransaction, ReadableTable};
use std::{collections::BTreeMap, sync::Arc};
use sv_types::*;

/// Records looked at in one query call, so that a rare filter cannot hold a thread for long.
const MAX_SCAN: usize = 20_000;

/// The same for the counts.
const MAX_COUNT: usize = 200_000;

/// The chain at one moment.
pub(crate) struct Snapshot {
    pub txn: ReadTransaction,
    pub epochs: Arc<Vec<AuditEpoch>>,
    /// What the running vault knew before. The file must not say less.
    pub before: Chain,
    /// None when the head row does not open.
    pub head: Option<Head>,
    pub base: Base,
    pub exported: u64,
}

impl Snapshot {
    /// Accepted parts, as the stored head names them.
    pub fn gaps(&self) -> &[Gap] {
        self.head.as_ref().map_or(&[], |h| h.gaps.as_slice())
    }
}

impl Vault {
    /// Returns when the record is durable, with its number. While sealed it goes to the spool (number 0).
    pub fn record(&self, ctx: &Context, event: AuditEvent) -> Result<u64> {
        let (c, e) = (ctx.clone(), event.clone());
        let size = size_of_event(&event);
        let done = self
            .writer
            .submit_sized(&self.shared, size, move |tx| Ok(tx.log(&c, e)));
        match done {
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

    /// The same for work that must go on when the disk is full.
    pub(crate) fn note(&self, ctx: &Context, event: AuditEvent) -> Result<u64> {
        let ctx = ctx.clone();
        self.writer.submit_urgent(move |tx| Ok(tx.log(&ctx, event)))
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

    /// The newest first, in one pass that ends at the first record from before `since`. True: there are older records
    /// that were not looked at. System only; the caller asks for the right.
    pub fn audit_recent(
        &self,
        ctx: &Context,
        since: Option<TimeMs>,
        limit: usize,
        wanted: impl Fn(&AuditRecord) -> bool,
    ) -> Result<(Vec<AuditRecord>, bool)> {
        self.authorize(ctx, &[], "audit.read")?;
        let since = since.unwrap_or(TimeMs::MIN);
        let (mut items, mut seen, mut more) = (Vec::new(), 0, false);
        self.newest_first(u64::MAX, |r| {
            if seen == MAX_SCAN || items.len() == limit {
                more = true;
                return false;
            }
            seen += 1;
            if r.time < since {
                // Events from the sealed time are older than their neighbours.
                return r.details.contains_key("spooled");
            }
            if wanted(&r) {
                items.push(r);
            }
            true
        })?;
        Ok((items, more))
    }

    /// Oldest first from `seq`, for the syslog forwarder. System only.
    pub fn audit_since(&self, ctx: &Context, seq: u64, limit: usize) -> Result<Vec<AuditRecord>> {
        self.authorize(ctx, &[], "audit.read")?;
        self.shared.guarded(|| self.forwards(seq, limit))
    }
    fn forwards(&self, seq: u64, limit: usize) -> Result<Vec<AuditRecord>> {
        let (txn, epochs) = self.audit_read()?;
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
        let (mut seen, mut complete) = (0, true);
        self.newest_first(u64::MAX, |r| {
            seen += 1;
            if seen > MAX_COUNT {
                complete = false;
                return false;
            }
            if r.time >= since {
                *counts.entry((r.action, r.outcome)).or_default() += 1;
                return true;
            }
            // Events from the sealed time are older than their neighbours.
            r.details.contains_key("spooled")
        })?;
        Ok(AuditCounts { counts, complete })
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
        let (_, epochs) = self.shared.guarded(|| self.audit_read())?;
        epochs.last().ok_or(Error::Integrity)?.public_key()
    }

    /// Checks the whole chain; `known` is a record held outside (syslog). Without it an older copy of the
    /// whole file cannot be noticed, and the answer says so. The result for `known` stays in the status.
    pub fn audit_verify(&self, ctx: &Context, known: Option<&AuditAnchor>) -> Result<ChainStatus> {
        self.authorize(
            ctx,
            &[SystemRole::Owner, SystemRole::Auditor],
            "audit.verify",
        )?;
        let long = self.shared.long_job();
        let check = || self.audit_snapshot()?.check(known, &long);
        let (status, copy) = self.shared.guarded(check)?;
        if copy != OutsideCopy::NotCompared {
            *wr(&self.shared.outside_copy) = copy;
        }
        let outcome = match status.ok {
            true => Outcome::Success,
            false => Outcome::Failure,
        };
        let event = AuditEvent::new("audit.verify", outcome)
            .detail("checked", status.checked)
            .detail("outside_copy", format!("{copy:?}"));
        self.note(ctx, event)?;
        Ok(status)
    }

    /// The transaction first, then the keys: the keys then always cover it.
    fn audit_read(&self) -> Result<(ReadTransaction, Arc<Vec<AuditEpoch>>)> {
        self.shared.ring()?;
        let txn = store::begin_read(&self.shared.db)?;
        let head = rd(&self.shared.head);
        let epochs = head.as_ref().map(|c| c.epochs.clone());
        Ok((txn, epochs.ok_or(Error::Sealed)?))
    }
    pub(crate) fn audit_snapshot(&self) -> Result<Snapshot> {
        let before = rd(&self.shared.head).clone().ok_or(Error::Sealed)?;
        let (txn, epochs) = self.audit_read()?;
        let head = Head::read(&txn, self.shared.ring()?.as_ref())?;
        let base = head.as_ref().and_then(|h| h.base().ok());
        Ok(Snapshot {
            txn,
            epochs,
            base: base.unwrap_or(before.base),
            exported: head.as_ref().map_or(0, |h| h.exported),
            head,
            before,
        })
    }

    fn newest_first(&self, before: u64, f: impl FnMut(AuditRecord) -> bool) -> Result<()> {
        self.shared.guarded(|| self.backwards(before, f))
    }
    fn backwards(&self, before: u64, mut f: impl FnMut(AuditRecord) -> bool) -> Result<()> {
        let (txn, epochs) = self.audit_read()?;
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
