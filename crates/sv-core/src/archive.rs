//! Signed export of old audit records, its check, and removal after an export.
use crate::{
    audit::{Base, Row, seq_of, verify_signature},
    audit_read::Snapshot,
    crypto::hex,
    error::{Error, Result},
    gaps::part_of,
    limits::LongJob,
    model::*,
    store::T,
    vault::Vault,
};
use aws_lc_rs::digest::{Context as Sha, SHA256};
use redb::ReadableTable;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use sv_types::*;

const FORMAT: &str = "sr-vault-audit-1";
const MAX_LINE: u64 = 1 << 20;
const DAY: i64 = 86_400_000;
const PRUNE_CHUNK: u64 = 20_000;

#[derive(Serialize, Deserialize)]
struct First {
    format: String,
    first_seq: u64,
    prev_hash: String,
    /// Signs this file.
    public_key: String,
    /// All keys of the checkpoints, oldest first: each checkpoint can be checked without the vault.
    public_keys: Vec<Signer>,
    /// Damaged parts among these records, accepted with recovery shares. Nothing else may be missing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    gaps: Vec<AuditGap>,
}
#[derive(Serialize, Deserialize)]
struct Signer {
    from_seq: u64,
    public_key: String,
}
#[derive(Serialize, Deserialize)]
struct Last {
    last_seq: u64,
    records: u64,
    /// Over all lines before this one.
    sha256: String,
    signature: String,
}
const IN_GAP: Error =
    Error::Invalid("the last record lies in a damaged part, name one before or after it");
fn message(sha: &str) -> Vec<u8> {
    [b"sv/v1/audit/archive", sha.as_bytes()].concat()
}

impl Vault {
    /// Signs the SHA-256 of a list of files, for the evidence file. As for an export, nothing is
    /// signed while the chain has a fault. Returns the public key and the signature, as hex.
    pub fn audit_sign_list(&self, ctx: &Context, sha256: &str) -> Result<(String, String)> {
        self.shared.guarded(|| {
            self.authorize(
                ctx,
                &[SystemRole::Owner, SystemRole::Auditor],
                "audit.evidence",
            )?;
            if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::Invalid("not a SHA-256"));
            }
            let long = self.shared.long_job();
            let snapshot = self.audit_snapshot()?;
            self.sound(ctx, "audit.evidence", &snapshot, &long)?;
            let signer = snapshot.epochs.last().ok_or(Error::Integrity)?;
            let message = [b"sv/v1/audit/evidence", sha256.as_bytes()].concat();
            let signature = hex(signer.signer()?.try_sign(&message)?.as_ref());
            Ok((signer.public_key()?, signature))
        })
    }

    /// A signature or a removal must not cover up a fault, so the whole chain is checked first.
    fn sound(
        &self,
        ctx: &Context,
        action: &str,
        snapshot: &Snapshot,
        long: &LongJob<'_>,
    ) -> Result<()> {
        let (status, _) = snapshot.check(None, long)?;
        if status.ok {
            return Ok(());
        }
        let event = AuditEvent::new(action, Outcome::Failure)
            .detail("why", status.message)
            .detail("record", status.first_bad_seq.unwrap_or(0));
        self.note(ctx, event)?;
        Err(Error::Integrity)
    }

    /// Signed JSON lines from the oldest record up to `through`. Owner, auditor or system.
    pub fn audit_export(
        &self,
        ctx: &Context,
        through: u64,
        out: &mut dyn Write,
    ) -> Result<ArchiveInfo> {
        self.shared.guarded(|| self.export(ctx, None, through, out))
    }

    /// The same for the records `from..=through` only, such as one month. It does not count as an export:
    /// what lies before was in no file, so nothing may be removed for it.
    pub fn audit_export_part(
        &self,
        ctx: &Context,
        from: u64,
        through: u64,
        out: &mut dyn Write,
    ) -> Result<ArchiveInfo> {
        self.shared
            .guarded(|| self.export(ctx, Some(from), through, out))
    }

    fn export(
        &self,
        ctx: &Context,
        from: Option<u64>,
        through: u64,
        out: &mut dyn Write,
    ) -> Result<ArchiveInfo> {
        self.authorize(
            ctx,
            &[SystemRole::Owner, SystemRole::Auditor],
            "audit.export",
        )?;
        let start = AuditEvent::new("audit.export", Outcome::Success).detail("through", through);
        self.note(ctx, start)?;

        let long = self.shared.long_job();
        let snapshot = self.audit_snapshot()?;
        self.sound(ctx, "audit.export", &snapshot, &long)?;
        let mut first = from
            .unwrap_or(0)
            .max(snapshot.base.seq.checked_add(1).ok_or(Error::Integrity)?);
        let mut gaps: Vec<AuditGap> = snapshot.gaps().iter().map(|g| g.part.clone()).collect();
        // A part starts after a record that can be read.
        while first > snapshot.base.seq + 1 {
            match part_of(&gaps, first - 1) {
                Some(g) => first = g.first.max(snapshot.base.seq + 1),
                None => break,
            }
        }
        gaps.retain(|g| g.last >= first && g.first <= through);
        let Snapshot {
            txn, epochs, base, ..
        } = snapshot;
        let keys = epochs.iter().map(|e| {
            Ok(Signer {
                from_seq: e.from_seq,
                public_key: e.public_key()?,
            })
        });
        let signer = epochs.last().ok_or(Error::Integrity)?;
        let public_key = signer.public_key()?;
        let table = txn.open_table(T::Audit.def())?;
        let head = table.last()?.map_or(Ok(0), |(k, _)| seq_of(k.value()))?;
        if through < first || through > head {
            return Err(Error::Invalid("no such records"));
        }
        if part_of(&gaps, through).is_some() {
            return Err(IN_GAP);
        }
        let prev_hash = if first == base.seq + 1 {
            hex(&base.hash)
        } else {
            let seq = (first - 1).to_be_bytes();
            let value = table.get(seq.as_slice())?.ok_or(Error::Integrity)?;
            hex(Row::open(&epochs, &seq, value.value())?.hash())
        };
        let mut sha = Sha::new(&SHA256);
        let mut line = |value: &[u8]| -> Result<()> {
            for part in [value, b"\n"] {
                sha.update(part);
                out.write_all(part)?;
            }
            Ok(())
        };
        line(&json(&First {
            format: FORMAT.into(),
            first_seq: first,
            prev_hash,
            public_key: public_key.clone(),
            public_keys: keys.collect::<Result<_>>()?,
            gaps: gaps.clone(),
        })?)?;
        let mut records = 0;
        let (low, high) = (first.to_be_bytes(), through.to_be_bytes());
        for item in table.range(low.as_slice()..=high.as_slice())? {
            let (k, v) = item?;
            long.check()?;
            let record = Row::open(&epochs, k.value(), v.value()).and_then(|r| r.record());
            if record.is_err() && part_of(&gaps, seq_of(k.value())?).is_some() {
                continue;
            }
            line(&json(&record?)?)?;
            records += 1;
        }
        let sha256 = hex(sha.finish().as_ref());
        let last = Last {
            last_seq: through,
            records,
            signature: hex(signer.signer()?.try_sign(&message(&sha256))?.as_ref()),
            sha256: sha256.clone(),
        };
        out.write_all(&json(&last)?)?;
        out.write_all(b"\n")?;
        out.flush()?;

        let info = ArchiveInfo {
            first_seq: first,
            last_seq: through,
            records,
            sha256: sha256.clone(),
            public_key,
            gaps,
        };
        let ctx = ctx.clone();
        self.writer.submit_urgent(move |tx| {
            if from.is_none() {
                tx.exported = tx.exported.max(through);
            }
            let done = AuditEvent::new("audit.exported", Outcome::Success)
                .detail("through", through)
                .detail("sha256", sha256);
            tx.log(&ctx, done);
            Ok(())
        })?;
        Ok(info)
    }

    /// Removes records up to `through`, only when an export covered them and they are older than
    /// `older_than_ms` (at least 7 days). Owner or system.
    pub fn audit_prune(&self, ctx: &Context, through: u64, older_than_ms: i64) -> Result<u64> {
        self.shared
            .guarded(|| self.prune(ctx, through, older_than_ms))
    }
    fn prune(&self, ctx: &Context, through: u64, older_than_ms: i64) -> Result<u64> {
        self.authorize(ctx, &[SystemRole::Owner], "audit.prune")?;
        if older_than_ms < 7 * DAY {
            return Err(Error::Invalid("records of the last 7 days stay"));
        }
        let long = self.shared.long_job();
        let mut snapshot = self.audit_snapshot()?;
        if through <= snapshot.base.seq {
            return Ok(0);
        }
        self.sound(ctx, "audit.prune", &snapshot, &long)?;
        let mut removed = 0;
        while through > snapshot.base.seq {
            let gaps: Vec<AuditGap> = snapshot.gaps().iter().map(|g| g.part.clone()).collect();
            let Snapshot {
                txn,
                epochs,
                base,
                exported,
                ..
            } = snapshot;
            if exported < through {
                return Err(Error::Conflict("export these records first"));
            }
            let mut end = through.min(base.seq + PRUNE_CHUNK);
            // The new start needs the hash of a good record.
            while let Some(g) = part_of(&gaps, end) {
                end = g.last + 1;
            }
            if end > through {
                return Err(IN_GAP);
            }
            let table = txn.open_table(T::Audit.def())?;
            let limit = self.shared.seen() - older_than_ms;
            let mut last = None;
            for item in table.range(..=end.to_be_bytes().as_slice())? {
                let (k, v) = item?;
                long.check()?;
                let r = Row::open(&epochs, k.value(), v.value());
                if r.is_err() && part_of(&gaps, seq_of(k.value())?).is_some() {
                    continue;
                }
                let r = r?;
                if r.body()?.time > limit {
                    return Err(Error::Conflict("some of these records are too new"));
                }
                last = Some(Base {
                    seq: seq_of(k.value())?,
                    hash: r.hash().try_into().map_err(|_| Error::Integrity)?,
                });
            }
            let new_base = last.filter(|b| b.seq == end).ok_or(Error::Integrity)?;
            let first = base.seq + 1;
            let ctx = ctx.clone();
            self.writer.submit_urgent(move |tx| {
                // Somebody else may have pruned in between.
                if tx.base != base || tx.exported < end {
                    return Err(Error::Busy);
                }
                for seq in first..=end {
                    tx.remove(T::Audit, &seq.to_be_bytes());
                }
                tx.base = new_base;
                let event = AuditEvent::new("audit.prune", Outcome::Success)
                    .detail("first", first)
                    .detail("last", end);
                tx.log(&ctx, event);
                Ok(())
            })?;
            removed += end + 1 - first;
            snapshot = self.audit_snapshot()?;
        }
        Ok(removed)
    }
}

fn json(v: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| Error::Crypto)
}

/// Checks a file written by `audit_export` against a public key kept elsewhere: signature, and every
/// record follows the one before it.
pub fn verify_archive(input: &mut dyn Read, public_key: &str) -> Result<ArchiveInfo> {
    let mut input = BufReader::new(input);
    let mut next = || -> Result<Option<Vec<u8>>> {
        let mut line = Vec::new();
        let n = (&mut input).take(MAX_LINE).read_until(b'\n', &mut line)?;
        match (n, line.last()) {
            (0, _) => Ok(None),
            (_, Some(b'\n')) => Ok(Some(line)),
            _ => Err(Error::Integrity),
        }
    };
    let mut sha = Sha::new(&SHA256);
    let line = next()?.ok_or(Error::Integrity)?;
    let first: First = serde_json::from_slice(&line).map_err(|_| Error::Integrity)?;
    if first.format != FORMAT || first.public_key != public_key {
        return Err(Error::Integrity);
    }
    sha.update(&line);
    let (mut prev, mut seq) = (
        first.prev_hash,
        first.first_seq.checked_sub(1).ok_or(Error::Integrity)?,
    );
    let mut records = 0;
    let gaps = first.gaps;
    let mut line = next()?.ok_or(Error::Integrity)?;
    while let Some(following) = next()? {
        let r: AuditRecord = serde_json::from_slice(&line).map_err(|_| Error::Integrity)?;
        // Missing records and a broken link only where the signed list names them.
        let mut next = seq.checked_add(1).ok_or(Error::Integrity)?;
        while let Some(g) = part_of(&gaps, next).filter(|_| next < r.seq) {
            next = g.last.checked_add(1).ok_or(Error::Integrity)?.min(r.seq);
        }
        let damaged = [r.seq, r.seq.saturating_sub(1)]
            .iter()
            .any(|n| part_of(&gaps, *n).is_some());
        if r.seq <= seq || r.seq != next || (r.prev_hash != prev && !damaged) {
            return Err(Error::Integrity);
        }
        records += 1;
        (prev, seq) = (r.hash, r.seq);
        sha.update(&line);
        line = following;
    }
    let last: Last = serde_json::from_slice(&line).map_err(|_| Error::Integrity)?;
    let sha256 = hex(sha.finish().as_ref());
    if last.sha256 != sha256 || last.last_seq != seq || last.records != records {
        return Err(Error::Integrity);
    }
    verify_signature(public_key, &message(&sha256), &last.signature)?;
    Ok(ArchiveInfo {
        first_seq: first.first_seq,
        last_seq: seq,
        records,
        sha256,
        public_key: public_key.to_owned(),
        gaps,
    })
}
