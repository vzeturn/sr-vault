//! Verification of the whole chain.
use crate::{
    audit::{Checkpoint, Row, epoch_of, seq_of},
    audit_read::Snapshot,
    crypto::hex,
    error::Result,
    gaps::{part_of, unchanged},
    limits::LongJob,
    model::*,
    store::{self, T},
};
use aws_lc_rs::constant_time::verify_slices_are_equal as same;
use std::collections::BTreeMap;
use sv_types::*;

const ALONE: &str = "the chain is complete in itself, not compared with an outside copy";
const BOTH: &str = "the chain is complete and fits the outside copy";
const REMOVED: &str = "the chain is complete in itself, not compared with an outside copy: that record was already removed after an export";
const CHECKPOINT: &str = "a checkpoint is damaged or missing";
const CUT: &str = "the end of the chain was cut off";
const DIFFERS: &str = "a record differs from its checkpoint or outside copy";

/// What must be accepted before the chain counts as whole again.
#[derive(Default)]
pub(crate) struct Broken {
    /// First and last number of each part, in order.
    pub records: Vec<(u64, u64)>,
    /// The checkpoints cannot be used as they are.
    pub checkpoints: bool,
}
pub(crate) struct Report {
    pub status: ChainStatus,
    pub copy: OutsideCopy,
    pub broken: Broken,
}

/// Keeps the earliest fault for the answer, and all of them.
struct Faults {
    first: Option<(u64, &'static str)>,
    broken: Broken,
    accepted: Vec<AuditGap>,
}
impl Faults {
    fn add(&mut self, seq: u64, what: &'static str) {
        if self.first.is_none_or(|(s, _)| seq < s) {
            self.first = Some((seq, what));
        }
    }
    fn checkpoint(&mut self, seq: u64, what: &'static str) {
        self.broken.checkpoints = true;
        self.add(seq, what);
    }
    /// Records that are missing or wrong, without what was accepted.
    fn records(&mut self, first: u64, last: u64, what: &'static str) {
        let mut at = first;
        while at <= last {
            if let Some(g) = part_of(&self.accepted, at) {
                at = g.last + 1;
                continue;
            }
            let next = self.accepted.iter().map(|g| g.first).filter(|f| *f > at);
            let end = next.min().map_or(last, |f| last.min(f - 1));
            self.add(at, what);
            match self.broken.records.last_mut() {
                Some((_, l)) if *l + 1 >= at => *l = end.max(*l),
                _ => self.broken.records.push((at, end)),
            }
            at = end + 1;
        }
    }
}

impl Snapshot {
    pub fn check(
        &self,
        known: Option<&AuditAnchor>,
        long: &LongJob<'_>,
    ) -> Result<(ChainStatus, OutsideCopy)> {
        self.examine(known, long).map(|r| (r.status, r.copy))
    }
    pub fn examine(&self, known: Option<&AuditAnchor>, long: &LongJob<'_>) -> Result<Report> {
        let mut bad = Faults {
            first: None,
            broken: Broken::default(),
            accepted: unchanged(&self.txn, self.gaps(), &self.base, long)?,
        };
        let base_hash = hex(&self.base.hash);
        let known = known.map(|a| (a.seq, a.hash.to_ascii_lowercase()));
        let removed = known.as_ref().is_some_and(|(s, _)| *s < self.base.seq);
        let known = known.filter(|_| !removed);
        let mut copy = match &known {
            None => OutsideCopy::NotCompared,
            Some((s, h)) if *s == self.base.seq && *h == base_hash => OutsideCopy::Matches,
            // A damaged record cannot be compared. The next ones can.
            Some((s, _)) if part_of(&bad.accepted, *s).is_some() => OutsideCopy::NotCompared,
            Some(_) => OutsideCopy::Differs,
        };
        if known.as_ref().is_some_and(|(s, _)| *s == self.base.seq) && copy != OutsideCopy::Matches
        {
            bad.add(self.base.seq, DIFFERS);
        }

        // Signed points inside the chain, and what the running vault remembers.
        let mut points: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        let mut last_checkpoint = None;
        let mut index = 0;
        store::scan(&self.txn, T::Checkpoints, |k, v| {
            index += 1;
            let good = serde_json::from_slice::<Checkpoint>(v)
                .ok()
                .filter(|c| seq_of(k) == Ok(c.index) && c.index == index)
                .filter(|c| c.verify(&self.epochs).is_ok());
            match good {
                Some(c) => {
                    last_checkpoint = Some(c.time);
                    points.entry(c.seq).or_default().push(c.hash);
                }
                None => bad.checkpoint(self.base.seq + 1, CHECKPOINT),
            }
            Ok(())
        })?;
        if self.head.as_ref().is_some_and(|h| h.cp_index != index) {
            bad.checkpoint(self.base.seq + 1, CHECKPOINT);
        }
        let remembered = self.before.anchor();
        if remembered.seq > self.base.seq {
            points
                .entry(remembered.seq)
                .or_default()
                .push(remembered.hash);
        }
        if let Some((s, h)) = known.as_ref().filter(|(s, _)| *s > self.base.seq) {
            points.entry(*s).or_default().push(h.clone());
        }

        let mut seq = self.base.seq;
        let mut prev = base_hash;
        let mut checked = 0;
        store::scan(&self.txn, T::Audit, |k, v| {
            long.check()?;
            let found = seq_of(k)?;
            if found != seq + 1 {
                bad.records(seq + 1, found.saturating_sub(1), "a record is missing");
                // The hash before the hole is gone. The record itself is still checked.
                prev = String::new();
            }
            seq = found;
            checked += 1;
            let Ok(r) = Row::open(&self.epochs, k, v) else {
                bad.records(found, found, "a record was changed or moved");
                // The next record names the hash that this one had; it is checked against itself.
                prev = String::new();
                return Ok(());
            };
            let keys = epoch_of(&self.epochs, found)?;
            let expected = keys.mac(&[r.prev(), r.json()]);
            if same(&expected, r.hash()).is_err() || r.body().map(|b| b.seq) != Ok(found) {
                bad.records(found, found, "a record was changed");
            }
            if !prev.is_empty() && prev != hex(r.prev()) {
                bad.records(found, found, "a record does not follow the one before it");
            }
            prev = hex(r.hash());
            if known
                .as_ref()
                .is_some_and(|(s, h)| *s == found && *h == prev)
            {
                copy = OutsideCopy::Matches;
            }
            let wrong = |p: Vec<String>| p.iter().any(|h| *h != prev);
            if points.remove(&found).is_some_and(wrong) {
                bad.checkpoint(found, DIFFERS);
            }
            Ok(())
        })?;
        points.retain(|s, _| *s > seq);
        if !points.is_empty() {
            bad.checkpoint(seq + 1, CUT);
        }
        match &self.head {
            Some(h) if h.seq == seq && (h.hash == prev || seq == self.base.seq) => {}
            Some(h) if h.seq > seq => bad.records(seq + 1, h.seq, CUT),
            Some(h) => bad.add(seq.min(h.seq) + 1, CUT),
            None => bad.add(seq + 1, "the head record is damaged or missing"),
        }
        let good = match copy {
            OutsideCopy::Matches => BOTH,
            _ if removed => REMOVED,
            _ => ALONE,
        };
        let mut message = bad.first.map_or(good, |(_, m)| m).to_owned();
        let parts = bad.accepted.len();
        if bad.first.is_none() && parts > 0 {
            message.push_str(&format!(
                "; {parts} damaged parts are not in it, accepted with recovery shares"
            ));
        }
        let status = ChainStatus {
            ok: bad.first.is_none(),
            checked,
            first_bad_seq: bad.first.map(|(s, _)| s),
            last_checkpoint,
            message,
            compared: copy != OutsideCopy::NotCompared,
        };
        Ok(Report {
            status,
            copy,
            broken: bad.broken,
        })
    }
}
