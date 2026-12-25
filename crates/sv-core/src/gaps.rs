//! Damaged parts of the audit chain that somebody accepted with recovery shares. Without this one bad record
//! would stop export and removal for ever, and the disk would fill. Accepting hides nothing: the chain gets a
//! record of its own, the list stays in the head row, and verification and archives name every part. The
//! stored bytes of a part are kept in mind by their hash, so a later change inside it is a new fault.
use crate::{
    access::denied,
    audit::Base,
    audit_check::Broken,
    engine::{Engine, rd, wr},
    error::{Error, Result},
    limits::LongJob,
    model::*,
    rekey::own,
    store::T,
    vault::Vault,
};
use aws_lc_rs::digest::{Context as Sha, SHA256};
use redb::{ReadTransaction, ReadableTable};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use sv_types::*;

const ACTION: &str = "audit.accept_damage";
/// More new parts than this in one call become one part.
const MAX_PARTS: usize = 32;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Gap {
    #[serde(flatten)]
    pub part: AuditGap,
    /// Over the stored rows from first to last.
    pub sha256: String,
}

/// The part that holds this number.
pub(crate) fn part_of(gaps: &[AuditGap], seq: u64) -> Option<&AuditGap> {
    gaps.iter().find(|g| (g.first..=g.last).contains(&seq))
}

fn hash_of(txn: &ReadTransaction, (first, last): (u64, u64), long: &LongJob<'_>) -> Result<String> {
    let mut sha = Sha::new(&SHA256);
    let table = txn.open_table(T::Audit.def())?;
    let (from, to) = (first.to_be_bytes(), last.to_be_bytes());
    for item in table.range(from.as_slice()..=to.as_slice())? {
        long.check()?;
        let (k, v) = item?;
        sha.update(k.value());
        sha.update(&(v.value().len() as u64).to_be_bytes());
        sha.update(v.value());
    }
    Ok(crate::crypto::hex(sha.finish().as_ref()))
}

/// The accepted parts after `base` that are as they were when somebody accepted them.
pub(crate) fn unchanged(
    txn: &ReadTransaction,
    gaps: &[Gap],
    base: &Base,
    long: &LongJob<'_>,
) -> Result<Vec<AuditGap>> {
    let mut out = Vec::new();
    for g in gaps.iter().filter(|g| g.part.last > base.seq) {
        // A removal always ends outside of a part, so none is half gone.
        if hash_of(txn, (g.part.first, g.part.last), long)? == g.sha256 {
            out.push(g.part.clone());
        }
    }
    Ok(out)
}

/// Joins what touches, together with the older parts that are inside or beside it.
fn join(new: &[(u64, u64)], old: &[Gap]) -> Vec<(u64, u64)> {
    let touches = |g: &&Gap| {
        let p = &g.part;
        new.iter()
            .any(|(a, b)| p.first <= b.saturating_add(1) && *a <= p.last.saturating_add(1))
    };
    let mut all: Vec<_> = new.to_vec();
    all.extend(
        old.iter()
            .filter(touches)
            .map(|g| (g.part.first, g.part.last)),
    );
    all.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (a, b) in all {
        match out.last_mut() {
            Some((_, end)) if a <= end.saturating_add(1) => *end = b.max(*end),
            _ => out.push((a, b)),
        }
    }
    match (out.first(), out.last()) {
        (Some((a, _)), Some((_, b))) if out.len() > MAX_PARTS => vec![(*a, *b)],
        _ => out,
    }
}

impl Vault {
    /// Accepts that parts of the audit chain are damaged or missing, so that export and removal go on. Console
    /// only (`Context::system`), with enough recovery shares. Nothing is repaired: the chain records who did
    /// it, and every later verification and archive names the parts. Returns the new parts; none when the
    /// chain is whole. Copy the file before, it is the evidence.
    pub fn audit_accept_damage(&self, ctx: &Context, shares: &[&str]) -> Result<Vec<AuditGap>> {
        let (c, shares) = (ctx.clone(), own(shares));
        self.writer.alone_urgent(move |e| {
            if c.actor.kind != ActorKind::System {
                return e.run_now(move |tx| Err(denied(tx, &c, ACTION, "not_the_console")));
            }
            let config = rd(&e.shared.config).clone();
            let config = config.ok_or(Error::NotInitialised)?;
            e.prove(&c, &config, &shares, ACTION).map(|_| ())
        })?;
        let (base, parts, broken) = self.shared.guarded(|| {
            let long = self.shared.long_job();
            let snapshot = self.audit_snapshot()?;
            let broken = snapshot.examine(None, &long)?.broken;
            let old = snapshot.gaps();
            let mut parts = Vec::new();
            for range in join(&broken.records, old) {
                parts.push((range, hash_of(&snapshot.txn, range, &long)?));
            }
            Ok((snapshot.base, parts, broken))
        })?;
        if parts.is_empty() && !broken.checkpoints {
            return Ok(Vec::new());
        }
        let ctx = ctx.clone();
        self.writer
            .alone_urgent(move |e| e.accept_damage(&ctx, base, parts, &broken))
    }

    /// Damaged parts that were accepted, also those that a removal took away since.
    pub fn audit_gaps(&self, ctx: &Context) -> Result<Vec<AuditGap>> {
        use SystemRole::*;
        self.authorize(ctx, &[Owner, Auditor], "audit.gaps")?;
        let head = rd(&self.shared.head);
        let chain = head.as_ref().ok_or(Error::Sealed)?;
        Ok(chain.gaps.iter().map(|g| g.part.clone()).collect())
    }
}

impl Engine {
    fn accept_damage(
        &mut self,
        ctx: &Context,
        base: Base,
        parts: Vec<((u64, u64), String)>,
        broken: &Broken,
    ) -> Result<Vec<AuditGap>> {
        let shared = self.shared.clone();
        let ring = shared.ring()?;
        if self.chain.as_ref().is_none_or(|c| c.base != base) {
            // Somebody removed records in between.
            return Err(Error::Busy);
        }
        let now = shared.now();
        let (chain, state, new) = self.transact(|e, txn| {
            let (mut chain, mut state) = e.parts()?;
            if broken.checkpoints {
                // One that is damaged or missing breaks the row of all: a new row starts with this commit.
                txn.open_table(T::Checkpoints.def())?.retain(|_, _| false)?;
                (chain.cp_index, chain.cp_seq) = (0, 0);
            }
            let mut rows = Vec::new();
            let mut new = Vec::new();
            for ((first, last), sha256) in parts {
                let event = AuditEvent::new(ACTION, Outcome::Success)
                    .detail("first", first)
                    .detail("last", last)
                    .detail("new_checkpoints", broken.checkpoints);
                let row = chain.append(ctx, &event, now)?;
                let part = AuditGap {
                    first,
                    last,
                    record: row.0,
                };
                rows.push(row);
                new.push(Gap { part, sha256 });
            }
            if new.is_empty() {
                let event = AuditEvent::new(ACTION, Outcome::Success);
                rows.push(chain.append(ctx, &event.detail("new_checkpoints", true), now)?);
            }
            let inside = |g: &Gap| {
                new.iter()
                    .any(|n| n.part.first <= g.part.first && g.part.last <= n.part.last)
            };
            let old = chain.gaps.iter().filter(|g| !inside(g)).cloned();
            let mut all: Vec<Gap> = old.collect();
            all.extend(new.iter().cloned());
            all.sort_by_key(|g| g.part.first);
            chain.gaps = Arc::new(all);
            chain.finish(txn, &ring, &mut state, rows, now, true)?;
            Ok((chain, state, new))
        })?;
        *wr(&shared.head) = Some(chain.clone());
        (self.chain, self.state) = (Some(chain), Some(state));
        Ok(new.into_iter().map(|g| g.part).collect())
    }
}
