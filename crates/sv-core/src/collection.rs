//! Encrypted key-value records for settings, sessions and other data of the server. Rows are stored under
//! random ids; collection and key names are inside the encrypted part and indexed in memory.
//! There is no policy here: the server checks who may read or write.
//!
//! A row without an end (settings, accounts, machines) lasts: every change of it is marked in the audit chain,
//! as it is for grants and secrets, so the owner sees after a recovery whether a row is an older one.
//! Every such row is off then until he confirms it. A row with an end (sessions, codes) has no mark and does
//! not survive a recovery.
//!
//! A lasting row that is damaged or gone in the file is not the same as one that was never set: see `lost`.
use crate::{
    access::parse_id,
    crypto::SecretBytes,
    engine::{KvIndex, KvMap, Tx, place, rd},
    error::{Error, Result},
    model::*,
    store::{self, T, row},
    vault::Vault,
};
use std::{collections::BTreeSet, ops::Bound, sync::Arc};
use sv_types::*;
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
    /// Set by a recovery: nothing proves the row, so it is not used until an owner confirms it.
    pub unproven: Option<ChainSays>,
}
/// Such a row in memory.
pub(crate) struct KvOff {
    pub collection: String,
    pub key: String,
}

/// The first bit of the flags: has an end. The two after it: why nothing proves the row, or 0.
const ENDS: u8 = 1;
fn flags(r: &KvRow) -> u8 {
    let why = match r.unproven {
        None => 0,
        Some(ChainSays::Nothing) => 1,
        Some(ChainSays::Changed) => 2,
        Some(ChainSays::Removed) => 3,
    };
    u8::from(r.expires_at.is_some()) | why << 1
}
/// revision | flags | end | length and bytes of collection and key | value
pub(crate) fn encode(r: &KvRow) -> Zeroizing<Vec<u8>> {
    let size = 25 + r.collection.len() + r.key.len() + r.value.expose().len();
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.extend(r.revision.to_be_bytes());
    out.push(flags(r));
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
        let unproven = match flag >> 1 {
            0 => None,
            1 => Some(ChainSays::Nothing),
            2 => Some(ChainSays::Changed),
            3 => Some(ChainSays::Removed),
            _ => return None,
        };
        Some(KvRow {
            collection,
            key,
            revision: u64::from_be_bytes(*revision),
            expires_at: (flag & ENDS == ENDS).then(|| i64::from_be_bytes(*end)),
            value: SecretBytes::new(b.to_vec()),
            unproven,
        })
    };
    parse().ok_or(Error::Integrity)
}

/// The record that names a row. The key of the row is in it, never its value.
pub(crate) fn describe(action: &str, id: &Uuid, r: &KvRow, outcome: Outcome) -> AuditEvent {
    let name = format!("{}/{}", r.collection, r.key);
    AuditEvent::new(action, outcome).target(&id.to_string(), Some(&name))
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

impl Tx<'_> {
    /// The schema of the file goes up together with the data that needs it, and never down.
    pub(crate) fn raise(&mut self, n: u32) -> Result<()> {
        if let Some(new) = store::raised(self.get(T::Meta, row::SCHEMA)?, n)? {
            self.put(T::Meta, row::SCHEMA, new.to_vec());
        }
        Ok(())
    }
}

impl Vault {
    /// None: there is no such row, and that is proven. `Integrity`: the row is damaged or gone in the file, so
    /// nobody can say what it held. The owner finds it in `unproven_collection`.
    pub fn kv_get(&self, collection: &str, key: &str) -> Result<Option<KvItem>> {
        self.shared.trusted_ring()?;
        let id = (collection.to_owned(), key.to_owned());
        // First: while the vault runs a lost row can only come back.
        let hidden = rd(&self.shared.cache).kv_lost.hides(&id);
        let index = rd(&self.shared.kv).get(&id).copied();
        match index {
            Some(i) => self.kv_open(&id, i),
            None if hidden => Err(Error::Integrity),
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
        let named = (&r.collection, &r.key) == (&id.0, &id.1);
        if !named || r.revision < i.revision || r.unproven.is_some() {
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

    /// Sorted by key, starting after `after`. `Integrity` when a row of the collection is damaged or gone in
    /// the file: a shorter list would hide that. The other rows still answer to `kv_get`.
    pub fn kv_list(
        &self,
        collection: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<KvItem>> {
        self.shared.trusted_ring()?;
        if rd(&self.shared.cache).kv_lost.hides_in(collection) {
            return Err(Error::Integrity);
        }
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
    ///
    /// Without an event of the caller a change of a lasting row gets a record of its own, "collection.write".
    /// Collection and key of a lasting row can come into the audit chain, so a key must not be a secret.
    pub fn kv_write(
        &self,
        ctx: &Context,
        ops: Vec<KvOp>,
        events: Vec<AuditEvent>,
    ) -> Result<Vec<u64>> {
        self.kv_write_at(ctx, ops, events, None)
    }

    /// As [`Vault::kv_write`], for a machine with limits or a trusted issuer. An older version would drop them, so
    /// from this write on it refuses the file and its backups (ADR 0008).
    pub fn kv_write_identity(
        &self,
        ctx: &Context,
        ops: Vec<KvOp>,
        events: Vec<AuditEvent>,
    ) -> Result<Vec<u64>> {
        self.kv_write_at(ctx, ops, events, Some(store::WITH_IDENTITY))
    }

    fn kv_write_at(
        &self,
        ctx: &Context,
        ops: Vec<KvOp>,
        events: Vec<AuditEvent>,
        schema: Option<u32>,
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
            size += match op {
                KvOp::Put {
                    collection,
                    key,
                    value,
                    ..
                } => collection.len() + key.len() + value.expose().len(),
                KvOp::Delete {
                    collection, key, ..
                } => collection.len() + key.len(),
            };
        }
        self.writer.submit_sized(&self.shared, size, move |tx| {
            tx.trusted()?;
            if let Some(n) = schema {
                tx.raise(n)?;
            }
            let mut out = Vec::with_capacity(ops.len());
            let mut lasting = BTreeSet::new();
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
                let lasts = matches!(put, Some((_, None)));
                let live = old.filter(|i| !over(i.expires_at, tx.now));
                let lost = tx.cache.kv_lost.clone();
                if expected.is_some() && live.is_none() {
                    // The caller would learn that nothing is there, or that somebody changed it.
                    if lost.hides(&id) || (lasts && lost.unnamed()) {
                        return Err(Error::Integrity);
                    }
                }
                // Without a condition the write takes the place of a lost row.
                let lost = lost.row_of(&id).filter(|_| old.is_none());
                if let Some(row) = &lost {
                    Arc::make_mut(&mut tx.cache.kv_lost).remove(row);
                }
                let lasted = lost.is_some() || old.is_some_and(|i| i.expires_at.is_none());
                let row = old.map(|i| i.row).or(lost);
                if expected.is_some_and(|e| e != live.map_or(0, |i| i.revision)) {
                    return Err(Error::StaleRevision);
                }
                match put {
                    Some((value, expires_at)) => {
                        // Revisions go on after an expired record, so an old one can never match again.
                        let revision = old.map_or(0, |i| i.revision) + 1;
                        let row = row.unwrap_or_else(Uuid::new_v4);
                        let r = KvRow {
                            collection: id.0.clone(),
                            key: id.1.clone(),
                            revision,
                            expires_at,
                            value,
                            unproven: None,
                        };
                        let plain = encode(&r);
                        tx.put_sealed(T::Kv, row.as_bytes(), &plain)?;
                        if lasts || lasted {
                            lasting.insert(r.collection);
                            tx.mark(row, Some(id.clone()), lasts.then_some(plain));
                        }
                        let index = KvIndex {
                            row,
                            revision,
                            expires_at,
                        };
                        tx.set_kv_index(id, Some(index));
                        out.push(revision);
                    }
                    None => {
                        if let Some(row) = row {
                            tx.remove(T::Kv, row.as_bytes());
                            if lasted {
                                lasting.insert(id.0.clone());
                                tx.mark(row, Some(id.clone()), None);
                            }
                            tx.set_kv_index(id, None);
                        }
                        out.push(0);
                    }
                }
            }
            if events.is_empty() && !lasting.is_empty() {
                let names: Vec<_> = lasting.into_iter().collect();
                let event = AuditEvent::new("collection.write", Outcome::Success);
                tx.log(&ctx, event.list("collections", &names));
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

/// Rows that came through a recovery without proof.
impl Vault {
    /// Every lasting row that a recovery switched off, with what it says, so that the server can show people
    /// what it is. Then the rows that are damaged or gone (`lost`): only their name is known, at most.
    /// Owner or system.
    pub fn unproven_collection(&self, ctx: &Context) -> Result<Vec<UnprovenRow>> {
        self.authorize(ctx, &[SystemRole::Owner], "vault.unproven")?;
        let view = self.shared.view()?;
        let (off, lost) = (view.kv_off, view.kv_lost);
        self.shared.guarded(|| {
            let txn = store::begin_read(&self.shared.db)?;
            let ring = self.shared.ring()?;
            let mut out = Vec::with_capacity(off.len());
            for id in off.keys() {
                let Some(sealed) = store::fetch(&txn, T::Kv, id.as_bytes())? else {
                    continue; // removed in between
                };
                let r = decode(&ring.open_meta(place(T::Kv, id.as_bytes()), &sealed)?)?;
                // None: confirmed in between.
                out.extend(r.unproven.map(|chain| UnprovenRow {
                    id: id.to_string(),
                    chain,
                    lost: false,
                    collection: r.collection,
                    item: KvItem {
                        key: r.key,
                        revision: r.revision,
                        value: r.value,
                        expires_at: None,
                    },
                }));
            }
            out.extend(lost.rows().iter().map(|(id, name)| {
                let (collection, key) = name.clone().unwrap_or_default();
                UnprovenRow {
                    id: id.to_string(),
                    chain: ChainSays::Changed,
                    lost: true,
                    collection,
                    item: KvItem {
                        key,
                        revision: 0,
                        value: SecretBytes::new(Vec::new()),
                        expires_at: None,
                    },
                }
            }));
            Ok(out)
        })
    }

    /// Refuses a row of `unproven_collection`: it is removed. For a lost row this says that the owner knows of
    /// it: from then on, also after a restart, its name counts as never set. Owner or system.
    pub fn remove_unproven_row(&self, ctx: &Context, id: &str) -> Result<()> {
        let id = parse_id(id)?;
        let ctx = ctx.clone();
        self.writer.submit_urgent(move |tx| {
            tx.trusted()?;
            tx.need_role(&ctx, &[SystemRole::Owner], "vault.remove_unproven")?;
            let off = tx.cache.kv_off.get(&id);
            let off = off.map(|r| Some((r.collection.clone(), r.key.clone())));
            let name = off.or_else(|| tx.cache.kv_lost.rows().get(&id).cloned());
            let name = name.ok_or(Error::NotFound)?;
            tx.remove(T::Kv, id.as_bytes());
            Arc::make_mut(&mut tx.cache.kv_off).remove(&id);
            Arc::make_mut(&mut tx.cache.kv_lost).remove(&id);
            let text = name.as_ref().map(|(c, k)| format!("{c}/{k}"));
            tx.mark(id, name, None);
            let event = AuditEvent::new("collection.remove", Outcome::Success);
            tx.log(&ctx, event.target(&id.to_string(), text.as_deref()));
            Ok(())
        })
    }
}
/// Uses the row again. A newer one under the same name is never replaced: it has to go first.
pub(crate) fn confirm(tx: &mut Tx<'_>, ctx: &Context, id: Uuid) -> Result<()> {
    let sealed = tx.get(T::Kv, id.as_bytes())?.ok_or(Error::NotFound)?;
    let mut r = decode(&tx.ring.open_meta(place(T::Kv, id.as_bytes()), &sealed)?)?;
    let name = (r.collection.clone(), r.key.clone());
    if let Some(i) = tx.kv_index(&name) {
        if !over(i.expires_at, tx.now) {
            return Err(Error::Conflict("the name is taken"));
        }
        tx.remove(T::Kv, i.row.as_bytes());
    }
    r.unproven = None;
    r.revision += 1;
    let plain = encode(&r);
    tx.put_sealed(T::Kv, id.as_bytes(), &plain)?;
    tx.mark(id, Some(name.clone()), Some(plain));
    let index = KvIndex {
        row: id,
        revision: r.revision,
        expires_at: None,
    };
    tx.set_kv_index(name, Some(index));
    Arc::make_mut(&mut tx.cache.kv_off).remove(&id);
    tx.log(
        ctx,
        describe("collection.confirm", &id, &r, Outcome::Success),
    );
    Ok(())
}

fn expired(kv: &KvMap, now: TimeMs) -> Vec<(String, String)> {
    kv.iter()
        .filter(|(_, i)| over(i.expires_at, now))
        .take(PURGE_CHUNK)
        .map(|(id, _)| id.clone())
        .collect()
}
