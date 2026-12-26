//! Encrypted key-value records for settings, sessions and other data of the server. Rows are stored under
//! random ids; collection and key names are inside the encrypted part and indexed in memory.
//! There is no policy here: the server checks who may read or write.
use crate::{
    crypto::SecretBytes,
    engine::{KvIndex, KvMap, place, rd},
    error::{Error, Result},
    model::*,
    store::{self, T},
    vault::Vault,
};
use std::ops::Bound;
use sv_types::TimeMs;
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_VALUE: usize = 1 << 20;
const PURGE_CHUNK: usize = 10_000;

pub(crate) struct KvRow {
    pub collection: String,
    pub key: String,
    pub revision: u64,
    pub expires_at: Option<TimeMs>,
    pub value: SecretBytes,
}

/// revision | has end | end | length and bytes of collection and key | value
fn encode(r: &KvRow) -> Zeroizing<Vec<u8>> {
    let size = 25 + r.collection.len() + r.key.len() + r.value.expose().len();
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.extend(r.revision.to_be_bytes());
    out.push(u8::from(r.expires_at.is_some()));
    out.extend(r.expires_at.unwrap_or(0).to_be_bytes());
    for part in [&r.collection, &r.key] {
        out.extend((part.len() as u32).to_be_bytes());
        out.extend(part.as_bytes());
    }
    out.extend_from_slice(r.value.expose());
    out
}
pub(crate) fn decode(plain: &[u8]) -> Result<KvRow> {
    let parse = || {
        let (revision, b) = plain.split_first_chunk::<8>()?;
        let (flag, b) = b.split_first()?;
        let (end, mut b) = b.split_first_chunk::<8>()?;
        let mut text = || {
            let (n, rest) = b.split_first_chunk::<4>()?;
            let (t, rest) = rest.split_at_checked(u32::from_be_bytes(*n) as usize)?;
            b = rest;
            Some(std::str::from_utf8(t).ok()?.to_owned())
        };
        let (collection, key) = (text()?, text()?);
        Some(KvRow {
            collection,
            key,
            revision: u64::from_be_bytes(*revision),
            expires_at: (*flag == 1).then(|| i64::from_be_bytes(*end)),
            value: SecretBytes::new(b.to_vec()),
        })
    };
    parse().ok_or(Error::Integrity)
}

/// Bytes that a waiting record holds.
pub(crate) fn size_of_event(e: &AuditEvent) -> usize {
    let texts = [&e.target_id, &e.target_name, &e.reason];
    let texts: usize = texts.into_iter().flatten().map(String::len).sum();
    let details: usize = e.details.iter().map(|(k, v)| k.len() + v.len()).sum();
    e.action.len() + texts + details
}

fn over(end: Option<TimeMs>, now: TimeMs) -> bool {
    end.is_some_and(|t| now >= t)
}
fn check_names(collection: &str, key: &str) -> Result<()> {
    if collection.is_empty() || collection.len() > 64 || key.is_empty() || key.len() > 1024 {
        return Err(Error::Invalid("collection or key"));
    }
    Ok(())
}

impl Vault {
    pub fn kv_get(&self, collection: &str, key: &str) -> Result<Option<KvItem>> {
        self.shared.trusted_ring()?;
        let id = (collection.to_owned(), key.to_owned());
        let index = rd(&self.shared.kv).get(&id).copied();
        match index {
            Some(i) => self.kv_open(&id, i),
            None => Ok(None),
        }
    }
    fn kv_open(&self, id: &(String, String), i: KvIndex) -> Result<Option<KvItem>> {
        self.shared.guarded(|| self.kv_read(id, i))
    }
    fn kv_read(&self, id: &(String, String), i: KvIndex) -> Result<Option<KvItem>> {
        // The transaction first, then the keys: the keys then always cover it.
        let txn = store::begin_read(&self.shared.db)?;
        let ring = self.shared.ring()?;
        let Some(sealed) = store::fetch(&txn, T::Kv, i.row.as_bytes())? else {
            return Ok(None); // deleted in between
        };
        let r = decode(&ring.open_meta(place(T::Kv, i.row.as_bytes()), &sealed)?)?;
        // Revisions only go up, so a lower one is an old row put back while the vault runs.
        if (&r.collection, &r.key) != (&id.0, &id.1) || r.revision < i.revision {
            return Err(Error::Integrity);
        }
        if over(r.expires_at, self.shared.now()) {
            return Ok(None);
        }
        Ok(Some(KvItem {
            key: r.key,
            revision: r.revision,
            value: r.value,
            expires_at: r.expires_at,
        }))
    }

    /// Sorted by key, starting after `after`.
    pub fn kv_list(
        &self,
        collection: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<KvItem>> {
        self.shared.trusted_ring()?;
        let now = self.shared.now();
        let start = (collection.to_owned(), after.unwrap_or_default().to_owned());
        let found: Vec<_> = rd(&self.shared.kv)
            .range((Bound::Excluded(start), Bound::Unbounded))
            .take_while(|((c, _), _)| c == collection)
            .filter(|(_, i)| !over(i.expires_at, now))
            .take(limit.clamp(1, 1000))
            .map(|(id, i)| (id.clone(), *i))
            .collect();
        let mut out = Vec::with_capacity(found.len());
        for (id, i) in found {
            out.extend(self.kv_open(&id, i)?);
        }
        Ok(out)
    }

    /// All or nothing, with the audit records in the same transaction. Returns the new revisions (0 for a delete).
    /// Works also while `set_read_only` is on, because signing in needs it.
    pub fn kv_write(
        &self,
        ctx: &Context,
        ops: Vec<KvOp>,
        events: Vec<AuditEvent>,
    ) -> Result<Vec<u64>> {
        for op in &ops {
            match op {
                KvOp::Put {
                    collection,
                    key,
                    value,
                    ..
                } => {
                    check_names(collection, key)?;
                    if value.expose().len() > MAX_VALUE {
                        return Err(Error::Invalid("value is over 1 MiB"));
                    }
                }
                KvOp::Delete {
                    collection, key, ..
                } => check_names(collection, key)?,
            }
        }
        let ctx = ctx.clone();
        let mut size = events.iter().map(size_of_event).sum();
        for op in &ops {
            if let KvOp::Put { value, .. } = op {
                size += value.expose().len();
            }
        }
        self.writer.submit_sized(&self.shared, size, move |tx| {
            tx.trusted()?;
            let mut out = Vec::with_capacity(ops.len());
            for op in ops {
                let (collection, key, expected, put) = match op {
                    KvOp::Put {
                        collection,
                        key,
                        value,
                        expires_at,
                        expected,
                    } => (collection, key, expected, Some((value, expires_at))),
                    KvOp::Delete {
                        collection,
                        key,
                        expected,
                    } => (collection, key, expected, None),
                };
                let id = (collection, key);
                let old = tx.kv_index(&id);
                let live = old.filter(|i| !over(i.expires_at, tx.now));
                if expected.is_some_and(|e| e != live.map_or(0, |i| i.revision)) {
                    return Err(Error::StaleRevision);
                }
                match put {
                    Some((value, expires_at)) => {
                        // Revisions go on after an expired record, so an old one can never match again.
                        let revision = old.map_or(0, |i| i.revision) + 1;
                        let row = old.map_or_else(Uuid::new_v4, |i| i.row);
                        let r = KvRow {
                            collection: id.0.clone(),
                            key: id.1.clone(),
                            revision,
                            expires_at,
                            value,
                        };
                        tx.put_sealed(T::Kv, row.as_bytes(), &encode(&r))?;
                        let index = KvIndex {
                            row,
                            revision,
                            expires_at,
                        };
                        tx.set_kv_index(id, Some(index));
                        out.push(revision);
                    }
                    None => {
                        if let Some(i) = old {
                            tx.remove(T::Kv, i.row.as_bytes());
                            tx.set_kv_index(id, None);
                        }
                        out.push(0);
                    }
                }
            }
            for e in events {
                tx.log(&ctx, e);
            }
            Ok(out)
        })
    }

    /// Removes expired records of every collection.
    pub fn kv_purge_expired(&self) -> Result<u64> {
        let mut removed = 0;
        loop {
            self.shared.trusted_ring()?;
            let now = self.shared.now();
            let old: Vec<_> = expired(&rd(&self.shared.kv), now);
            if old.is_empty() {
                return Ok(removed);
            }
            removed += self.writer.submit_urgent(move |tx| {
                let mut n = 0;
                for id in old {
                    // It may have been written again in between.
                    if let Some(i) = tx.kv_index(&id).filter(|i| over(i.expires_at, now)) {
                        tx.remove(T::Kv, i.row.as_bytes());
                        tx.set_kv_index(id, None);
                        n += 1;
                    }
                }
                Ok(n)
            })?;
        }
    }
}
fn expired(kv: &KvMap, now: TimeMs) -> Vec<(String, String)> {
    kv.iter()
        .filter(|(_, i)| over(i.expires_at, now))
        .take(PURGE_CHUNK)
        .map(|(id, _)| id.clone())
        .collect()
}
