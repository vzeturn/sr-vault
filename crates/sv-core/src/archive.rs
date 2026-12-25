//! Signed export of old audit records, its check, and removal after an export.
use crate::{
    audit::{Row, seq_of, verify_signature},
    audit_read::Base,
    crypto::hex,
    error::{Error, Result},
    model::*,
    store::{T, row},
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
#[derive(Serialize, Deserialize)]
struct Exported {
    through: u64,
}

fn message(sha: &str) -> Vec<u8> {
    [b"sv/v1/audit/archive", sha.as_bytes()].concat()
}

impl Vault {
    /// Signed JSON lines from the oldest record up to `through`. Owner, auditor or system.
    pub fn audit_export(
        &self,
        ctx: &Context,
        through: u64,
        out: &mut dyn Write,
    ) -> Result<ArchiveInfo> {
        self.authorize(
            ctx,
            &[SystemRole::Owner, SystemRole::Auditor],
            "audit.export",
        )?;
        let start = AuditEvent::new("audit.export", Outcome::Success).detail("through", through);
        self.record(ctx, start)?;

        let (txn, epochs) = self.audit_snapshot()?;
        let base = self.base(&txn)?;
        let signer = epochs.last().ok_or(Error::Integrity)?;
        let public_key = signer.public_key()?;
        let table = txn.open_table(T::Audit.def())?;
        let head = table.last()?.map_or(Ok(0), |(k, _)| seq_of(k.value()))?;
        if through <= base.seq || through > head {
            return Err(Error::Invalid("no such records"));
        }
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
            first_seq: base.seq + 1,
            prev_hash: base.hash,
            public_key: public_key.clone(),
        })?)?;
        let mut records = 0;
        for item in table.range(..=through.to_be_bytes().as_slice())? {
            let (k, v) = item?;
            line(&json(&Row::open(&epochs, k.value(), v.value())?.record()?)?)?;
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
            first_seq: base.seq + 1,
            last_seq: through,
            records,
            sha256: sha256.clone(),
            public_key,
        };
        let ctx = ctx.clone();
        self.writer.submit(move |tx| {
            let mark = json(&Exported { through })?;
            tx.put_sealed(T::Meta, row::EXPORTED, &mark)?;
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
        self.authorize(ctx, &[SystemRole::Owner], "audit.prune")?;
        if older_than_ms < 7 * DAY {
            return Err(Error::Invalid("records of the last 7 days stay"));
        }
        let mut removed = 0;
        loop {
            let (txn, epochs) = self.audit_snapshot()?;
            let base = self.base(&txn)?;
            if through <= base.seq {
                return Ok(removed);
            }
            let exported: Option<Exported> = self.meta_row(&txn, row::EXPORTED)?;
            if exported.is_none_or(|e| e.through < through) {
                return Err(Error::Conflict("export these records first"));
            }
            let end = through.min(base.seq + PRUNE_CHUNK);
            let table = txn.open_table(T::Audit.def())?;
            let limit = self.shared.now() - older_than_ms;
            let mut hash = String::new();
            for item in table.range(..=end.to_be_bytes().as_slice())? {
                let (k, v) = item?;
                let r = Row::open(&epochs, k.value(), v.value())?.record()?;
                if r.time > limit {
                    return Err(Error::Conflict("some of these records are too new"));
                }
                hash = r.hash;
            }
            let first = base.seq + 1;
            let new_base = Base { seq: end, hash };
            let ctx = ctx.clone();
            self.writer.submit(move |tx| {
                for seq in first..=end {
                    tx.remove(T::Audit, &seq.to_be_bytes());
                }
                let mark = json(&new_base)?;
                tx.put_sealed(T::Meta, row::BASE, &mark)?;
                let event = AuditEvent::new("audit.prune", Outcome::Success)
                    .detail("first", first)
                    .detail("last", end);
                tx.log(&ctx, event);
                Ok(())
            })?;
            removed += end + 1 - first;
        }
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
    let before = seq;
    let mut line = next()?.ok_or(Error::Integrity)?;
    while let Some(following) = next()? {
        let r: AuditRecord = serde_json::from_slice(&line).map_err(|_| Error::Integrity)?;
        if Some(r.seq) != seq.checked_add(1) || r.prev_hash != prev {
            return Err(Error::Integrity);
        }
        (prev, seq) = (r.hash, r.seq);
        sha.update(&line);
        line = following;
    }
    let last: Last = serde_json::from_slice(&line).map_err(|_| Error::Integrity)?;
    let sha256 = hex(sha.finish().as_ref());
    let records = seq - before;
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
    })
}
