//! The audit chain: building records, group commit, checkpoints, and the spool for sealed time.
//! The head row also carries the root of the state tree (see `state.rs`), so both move together.
//! hash = HMAC-SHA-256(audit key, previous hash || canonical JSON). The stored row keeps the exact JSON
//! bytes that were hashed, encrypted, because names must not be on disk in clear.
use crate::{
    crypto::{Key, KeyRing, box_epoch, hex, open_box, seal_box, unhex},
    engine::{Engine, place},
    error::{Error, Result},
    gaps::Gap,
    lost::Name,
    model::*,
    state::{Mac, State},
    store::{self, T, border, row},
};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use redb::{ReadTransaction, ReadableTable, ReadableTableMetadata, WriteTransaction};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};
use sv_types::*;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Keys of the records from `from_seq` on. A new root key starts a new epoch; the older audit keys
/// stay, encrypted under the new root key, so the old part can still be verified.
#[derive(Clone)]
pub(crate) struct AuditEpoch {
    pub epoch: u32,
    pub from_seq: u64,
    audit: Key,
    boxed: Key,
    rows: Key,
    sign_seed: Key,
}
impl AuditEpoch {
    /// With a new random signing key. It does not follow from the audit key or the root key and is stored
    /// only in the encrypted key row.
    pub fn new(epoch: u32, from_seq: u64, audit: &Key) -> Result<Self> {
        Self::with_signer(epoch, from_seq, audit, Key::random()?)
    }
    fn with_signer(epoch: u32, from_seq: u64, audit: &Key, sign_seed: Key) -> Result<Self> {
        Ok(Self {
            epoch,
            from_seq,
            boxed: audit.derive(b"", b"sv/v1/audit/box")?,
            rows: audit.derive(b"", b"sv/v1/audit/row")?,
            sign_seed,
            audit: audit.clone(),
        })
    }
    pub fn signer(&self) -> Result<Ed25519KeyPair> {
        Ed25519KeyPair::from_seed_unchecked(self.sign_seed.bytes()).map_err(|_| Error::Crypto)
    }
    pub fn public_key(&self) -> Result<String> {
        Ok(hex(self.signer()?.public_key().as_ref()))
    }
    pub fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        self.audit.mac(parts)
    }
    /// Names the content of a stored row. The table has a fixed length, and so has the id.
    pub fn row_mac(&self, table: T, id: &Uuid, plain: &[u8]) -> String {
        hex(&self.rows.mac(&[&[table as u8], id.as_bytes(), plain]))
    }
}
pub(crate) fn epoch_of(epochs: &[AuditEpoch], seq: u64) -> Result<&AuditEpoch> {
    let mut newest_first = epochs.iter().rev();
    newest_first
        .find(|e| e.from_seq <= seq)
        .ok_or(Error::Integrity)
}

/// A row that a job wrote (its text before encryption) or removed.
pub(crate) struct RowChange {
    pub table: T,
    pub id: Uuid,
    /// Rows of the collection: what to miss when the row is gone.
    pub name: Option<Name>,
    pub plain: Option<Zeroizing<Vec<u8>>>,
}
impl RowChange {
    /// Grants and secrets. The collection adds its own, because only it knows which rows last.
    pub fn of(table: T, key: &[u8], plain: Option<Zeroizing<Vec<u8>>>) -> Option<Self> {
        let id = Uuid::from_slice(key).ok()?;
        matches!(table, T::Grants | T::Secrets).then_some(Self {
            table,
            id,
            name: None,
            plain,
        })
    }
}
/// What a record holds about a row: a mark of its content after the change, or that it was removed.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct RowMark {
    pub table: u8,
    pub id: String,
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<Name>,
}

/// The record before the oldest one still stored.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Base {
    pub seq: u64,
    pub hash: Mac,
}

#[derive(Clone)]
pub(crate) struct Chain {
    pub seq: u64,
    pub hash: Mac,
    pub cp_index: u64,
    pub cp_seq: u64,
    pub cp_time: TimeMs,
    pub base: Base,
    /// Last record that an export covered.
    pub exported: u64,
    /// Newest time seen: end dates never look at an older one.
    pub latest: TimeMs,
    /// Why the stored state is not trusted. Stays until somebody accepts it with shares.
    pub recovery: Option<String>,
    /// Damaged parts that somebody accepted with shares. They stay in this list for ever.
    pub gaps: Arc<Vec<Gap>>,
    pub epochs: Arc<Vec<AuditEpoch>>,
}

/// Newest state of the chain, rewritten with every commit.
#[derive(Serialize, Deserialize)]
pub(crate) struct Head {
    pub seq: u64,
    pub hash: String,
    pub cp_index: u64,
    pub cp_seq: u64,
    pub cp_time: TimeMs,
    pub base_seq: u64,
    pub base_hash: String,
    pub exported: u64,
    pub latest: TimeMs,
    /// Root of the state tree.
    pub root: String,
    pub recovery: Option<String>,
    #[serde(default)]
    pub gaps: Vec<Gap>,
}
impl Head {
    pub fn root(&self) -> Option<Mac> {
        mac_of(&self.root).ok()
    }
    pub fn base(&self) -> Result<Base> {
        Ok(Base {
            seq: self.base_seq,
            hash: mac_of(&self.base_hash)?,
        })
    }
    /// Reads the head of one snapshot. A row that does not open counts as missing.
    pub fn read(txn: &ReadTransaction, ring: &KeyRing) -> Result<Option<Self>> {
        let sealed = store::fetch(txn, T::Meta, row::HEAD)?;
        Ok(sealed
            .and_then(|s| ring.open_meta(place(T::Meta, row::HEAD), &s).ok())
            .and_then(|p| serde_json::from_slice(&p).ok()))
    }
}
fn mac_of(text: &str) -> Result<Mac> {
    unhex(text)?.try_into().map_err(|_| Error::Integrity)
}

/// The hashed part of a record. Field order is the canonical order: never change it, only append.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Body {
    pub seq: u64,
    pub time: TimeMs,
    pub actor_kind: ActorKind,
    pub actor_id: String,
    pub actor_display: String,
    pub method: Option<AuthMethod>,
    pub source_ip: Option<String>,
    pub session_id: Option<String>,
    pub request_id: String,
    pub action: String,
    pub target_id: Option<String>,
    pub target_name: Option<String>,
    pub outcome: Outcome,
    pub reason: Option<String>,
    pub details: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rows: Vec<RowMark>,
}

/// Recovery without a head row: nobody can tell whether the newest records are still there.
pub(crate) const HEAD_LOST: &str = "audit_head";

const EPOCH_ROW: usize = 4 + 8 + 32 + 32;
/// Longest text in a record: callers outside control some of them.
const MAX_TEXT: usize = 1024;
const MAX_DETAILS: usize = 32;

/// Cuts texts and remembers that it did.
#[derive(Default)]
struct Clamp(std::cell::Cell<bool>);
impl Clamp {
    fn text(&self, s: &str) -> String {
        match s.char_indices().nth(MAX_TEXT) {
            Some((end, _)) => {
                self.0.set(true);
                s[..end].to_owned()
            }
            None => s.to_owned(),
        }
    }
    fn opt(&self, s: &Option<String>) -> Option<String> {
        s.as_deref().map(|s| self.text(s))
    }
}

impl Body {
    fn new(ctx: &Context, e: &AuditEvent, seq: u64, time: TimeMs) -> Self {
        let c = Clamp::default();
        let left_out = e.details.len().saturating_sub(MAX_DETAILS);
        let kept = e.details.iter().take(MAX_DETAILS);
        let mut body = Self {
            seq,
            time,
            actor_kind: ctx.actor.kind,
            actor_id: c.text(&ctx.actor.id),
            actor_display: c.text(&ctx.actor.display),
            method: ctx.actor.method,
            source_ip: c.opt(&ctx.source_ip),
            session_id: c.opt(&ctx.session_id),
            request_id: c.text(&ctx.request_id),
            action: c.text(&e.action),
            target_id: c.opt(&e.target_id),
            target_name: c.opt(&e.target_name),
            outcome: e.outcome,
            reason: c.opt(&e.reason),
            details: kept.map(|(k, v)| (c.text(k), c.text(v))).collect(),
            rows: Vec::new(),
        };
        // Never cut in silence.
        if left_out > 0 || c.0.get() {
            let what = format!("texts: {}, details left out: {left_out}", c.0.get());
            body.details.insert("truncated".into(), what);
        }
        body
    }
    pub fn record(self, prev: &[u8], hash: &[u8]) -> AuditRecord {
        AuditRecord {
            seq: self.seq,
            time: self.time,
            actor_kind: self.actor_kind,
            actor_id: self.actor_id,
            actor_display: self.actor_display,
            method: self.method,
            source_ip: self.source_ip,
            session_id: self.session_id,
            request_id: self.request_id,
            action: self.action,
            target_id: self.target_id,
            target_name: self.target_name,
            outcome: self.outcome,
            reason: self.reason,
            details: self.details,
            prev_hash: hex(prev),
            hash: hex(hash),
        }
    }
}

/// A decrypted row: previous hash, own hash and the hashed bytes.
pub(crate) struct Row(Zeroizing<Vec<u8>>);
impl Row {
    pub fn open(epochs: &[AuditEpoch], key: &[u8], sealed: &[u8]) -> Result<Self> {
        let seq = seq_of(key)?;
        let plain = open_box(&epoch_of(epochs, seq)?.boxed, place(T::Audit, key), sealed)?;
        if plain.len() < 64 {
            return Err(Error::Integrity);
        }
        Ok(Self(plain))
    }
    pub fn prev(&self) -> &[u8] {
        &self.0[..32]
    }
    pub fn hash(&self) -> &[u8] {
        &self.0[32..64]
    }
    pub fn json(&self) -> &[u8] {
        &self.0[64..]
    }
    pub fn body(&self) -> Result<Body> {
        serde_json::from_slice(self.json()).map_err(|_| Error::Integrity)
    }
    pub fn record(&self) -> Result<AuditRecord> {
        Ok(self.body()?.record(self.prev(), self.hash()))
    }
}
pub(crate) fn seq_of(key: &[u8]) -> Result<u64> {
    Ok(u64::from_be_bytes(
        key.try_into().map_err(|_| Error::Integrity)?,
    ))
}

/// Signed state of the chain. In clear: it holds only a number, a hash and a time.
#[derive(Serialize, Deserialize)]
pub(crate) struct Checkpoint {
    pub index: u64,
    pub seq: u64,
    pub hash: String,
    pub time: TimeMs,
    pub public_key: String,
    pub signature: String,
}
impl Checkpoint {
    fn message(&self) -> Vec<u8> {
        let mut m = b"sv/v1/audit/checkpoint".to_vec();
        m.extend(self.index.to_be_bytes());
        m.extend(self.seq.to_be_bytes());
        m.extend(self.time.to_be_bytes());
        m.extend(self.hash.as_bytes());
        m
    }
    /// Checks against the key of the epoch, not against the key written in the row.
    pub fn verify(&self, epochs: &[AuditEpoch]) -> Result<()> {
        let key = epoch_of(epochs, self.seq)?.public_key()?;
        if key != self.public_key {
            return Err(Error::Integrity);
        }
        verify_signature(&key, &self.message(), &self.signature)
    }
}
pub(crate) fn verify_signature(public_key: &str, message: &[u8], signature: &str) -> Result<()> {
    UnparsedPublicKey::new(&ED25519, unhex(public_key)?)
        .verify(message, &unhex(signature)?)
        .map_err(|_| Error::Integrity)
}

impl Chain {
    pub fn new(epochs: Vec<AuditEpoch>, now: TimeMs) -> Self {
        Self {
            seq: 0,
            hash: [0; 32],
            cp_index: 0,
            cp_seq: 0,
            cp_time: now,
            base: Base {
                seq: 0,
                hash: [0; 32],
            },
            exported: 0,
            latest: now,
            recovery: None,
            gaps: Arc::default(),
            epochs: Arc::new(epochs),
        }
    }
    pub fn anchor(&self) -> AuditAnchor {
        AuditAnchor {
            seq: self.seq,
            hash: hex(&self.hash),
        }
    }

    /// Adds one record and returns its row.
    pub fn append(
        &mut self,
        ctx: &Context,
        event: &AuditEvent,
        time: TimeMs,
    ) -> Result<(u64, Vec<u8>)> {
        self.append_body(Body::new(ctx, event, self.seq + 1, time))
    }
    /// The same, with what it did to stored rows.
    pub fn append_with(
        &mut self,
        ctx: &Context,
        event: &AuditEvent,
        time: TimeMs,
        changes: &[RowChange],
    ) -> Result<(u64, Vec<u8>)> {
        let mut body = Body::new(ctx, event, self.seq + 1, time);
        let epochs = self.epochs.clone();
        let keys = epoch_of(&epochs, body.seq)?;
        let mark = |c: &RowChange| RowMark {
            table: c.table as u8,
            id: c.id.to_string(),
            name: c.name.clone(),
            mac: c.plain.as_ref().map(|p| keys.row_mac(c.table, &c.id, p)),
        };
        body.rows = changes.iter().map(mark).collect();
        self.append_body(body)
    }
    /// The records of one job. Each changed row goes to the record that names it, otherwise to the last one,
    /// so no change is without a record.
    pub fn append_changes(
        &mut self,
        mut events: Vec<(Context, AuditEvent)>,
        mut changes: Vec<RowChange>,
        time: TimeMs,
    ) -> Result<Vec<(u64, Vec<u8>)>> {
        if events.is_empty() && !changes.is_empty() {
            let event = AuditEvent::new("store.changed", Outcome::Success);
            events.push((Context::system("store"), event));
        }
        let mut rows = Vec::with_capacity(events.len());
        for (at, (ctx, event)) in events.iter().enumerate() {
            let last = at + 1 == events.len();
            let named = |c: &mut RowChange| {
                last || (event.outcome == Outcome::Success
                    && event.target_id.as_ref() == Some(&c.id.to_string()))
            };
            let mine: Vec<_> = changes.extract_if(.., named).collect();
            rows.push(self.append_with(ctx, event, time, &mine)?);
        }
        Ok(rows)
    }
    fn append_body(&mut self, mut body: Body) -> Result<(u64, Vec<u8>)> {
        let seq = self.seq + 1;
        body.seq = seq;
        let json = serde_json::to_vec(&body).map_err(|_| Error::Crypto)?;
        let epochs = self.epochs.clone();
        let keys = epoch_of(&epochs, seq)?;
        let hash = keys.mac(&[&self.hash, &json]);
        let mut plain = Vec::with_capacity(64 + json.len());
        plain.extend(self.hash);
        plain.extend(hash);
        plain.extend(json);
        let key = seq.to_be_bytes();
        let sealed = seal_box(&keys.boxed, keys.epoch, place(T::Audit, &key), &plain)?;
        self.seq = seq;
        self.hash = hash;
        Ok((seq, sealed))
    }

    pub fn checkpoint_due(&self, now: TimeMs, options: &Options) -> bool {
        let new = self.seq - self.cp_seq;
        // abs: a clock that was set back must not stop the checkpoints.
        new > 0
            && (new >= options.checkpoint_records
                || now.abs_diff(self.cp_time) >= options.checkpoint_ms.unsigned_abs())
    }

    /// Writes the rows of this commit, a checkpoint when it is asked for and there is something new, and the head.
    pub fn finish(
        &mut self,
        txn: &WriteTransaction,
        ring: &KeyRing,
        state: &mut State,
        rows: Vec<(u64, Vec<u8>)>,
        now: TimeMs,
        checkpoint: bool,
    ) -> Result<()> {
        {
            let mut table = txn.open_table(T::Audit.def())?;
            for (seq, sealed) in &rows {
                table.insert(seq.to_be_bytes().as_slice(), sealed.as_slice())?;
            }
        }
        if checkpoint && self.seq > self.cp_seq {
            let keys = epoch_of(&self.epochs, self.seq)?;
            let signer = keys.signer()?;
            let mut cp = Checkpoint {
                index: self.cp_index + 1,
                seq: self.seq,
                hash: hex(&self.hash),
                time: now,
                public_key: hex(signer.public_key().as_ref()),
                signature: String::new(),
            };
            cp.signature = hex(signer.try_sign(&cp.message())?.as_ref());
            let json = serde_json::to_vec(&cp).map_err(|_| Error::Crypto)?;
            store::write(
                txn,
                T::Checkpoints,
                &cp.index.to_be_bytes(),
                Some(json.as_slice()),
            )?;
            self.cp_index = cp.index;
            self.cp_seq = cp.seq;
            self.cp_time = now;
        }
        self.latest = self.latest.max(now);
        self.write_head(txn, ring, &state.root())
    }

    fn write_head(&self, txn: &WriteTransaction, ring: &KeyRing, root: &Mac) -> Result<()> {
        let head = Head {
            seq: self.seq,
            hash: hex(&self.hash),
            cp_index: self.cp_index,
            cp_seq: self.cp_seq,
            cp_time: self.cp_time,
            base_seq: self.base.seq,
            base_hash: hex(&self.base.hash),
            exported: self.exported,
            latest: self.latest,
            root: hex(root),
            recovery: self.recovery.clone(),
            gaps: self.gaps.to_vec(),
        };
        let json = serde_json::to_vec(&head).map_err(|_| Error::Crypto)?;
        let sealed = ring.seal_meta(place(T::Meta, row::HEAD), &json)?;
        store::write(txn, T::Meta, row::HEAD, Some(&sealed))
    }

    /// epoch (4) | first record (8) | audit key (32) | signing key (32), repeated; encrypted as one row.
    pub fn write_epochs(
        &self,
        txn: &WriteTransaction,
        ring: &KeyRing,
        state: &mut State,
    ) -> Result<()> {
        let mut plain = Zeroizing::new(Vec::with_capacity(self.epochs.len() * EPOCH_ROW));
        for e in self.epochs.iter() {
            plain.extend(e.epoch.to_be_bytes());
            plain.extend(e.from_seq.to_be_bytes());
            plain.extend_from_slice(e.audit.bytes());
            plain.extend_from_slice(e.sign_seed.bytes());
        }
        let sealed = ring.seal_meta(place(T::Meta, row::EPOCHS), &plain)?;
        state.put(txn, T::Meta, row::EPOCHS, Some(&sealed))
    }

    fn read_epochs(
        txn: &ReadTransaction,
        ring: &KeyRing,
        proven: impl Fn(&[u8]) -> bool,
    ) -> Result<Option<Vec<AuditEpoch>>> {
        let parse = |plain: &[u8]| -> Result<Vec<AuditEpoch>> {
            let (parts, rest) = plain.as_chunks::<EPOCH_ROW>();
            if parts.is_empty() || !rest.is_empty() {
                return Err(Error::Integrity);
            }
            let one = |p: &[u8; EPOCH_ROW]| {
                let epoch = u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
                let (audit, sign) = (Key::from_slice(&p[12..44])?, Key::from_slice(&p[44..])?);
                AuditEpoch::with_signer(epoch, seq_of(&p[4..12])?, &audit, sign)
            };
            parts.iter().map(one).collect()
        };
        let sealed = store::fetch(txn, T::Meta, row::EPOCHS)?;
        Ok(sealed
            .filter(|s| proven(s))
            .and_then(|s| ring.open_meta(place(T::Meta, row::EPOCHS), &s).ok())
            .and_then(|p| parse(&p).ok())
            .filter(|e| e.last().is_some_and(|e| e.epoch == ring.current.epoch)))
    }

    /// The chain as stored. A damaged head or key row must not lock everybody out: it is built again
    /// from the records and the root key, and the chain is marked until somebody accepts it.
    /// `proven` tells whether the key row is the newest one.
    pub fn load(
        txn: &ReadTransaction,
        ring: &KeyRing,
        head: Option<Head>,
        proven: impl Fn(&[u8]) -> bool,
    ) -> Result<Loaded> {
        let table = txn.open_table(T::Audit.def())?;
        let last = table.last()?.map_or(Ok(0), |(k, _)| seq_of(k.value()))?;
        let mut recovery = None;
        let mut keys_lost = false;
        let epochs = match Self::read_epochs(txn, ring, proven)? {
            Some(e) => e,
            None => {
                (keys_lost, recovery) = (true, Some("audit_keys"));
                let now = ring.current.epoch;
                let mut from = last + 1;
                for item in table.iter()?.rev() {
                    let (k, v) = item?;
                    if box_epoch(v.value()) != Some(now) {
                        break;
                    }
                    from = seq_of(k.value())?;
                }
                vec![AuditEpoch::new(now, from, &ring.current.audit)?]
            }
        };
        let head = head.and_then(|h| Some((mac_of(&h.hash).ok()?, h.base().ok()?, h)));
        let mut chain = Self::new(epochs, 0);
        let head_good = match head {
            // A head older than the records would write over them.
            Some((hash, base, h)) if h.seq >= last => {
                chain = Self {
                    seq: h.seq,
                    hash,
                    cp_index: h.cp_index,
                    cp_seq: h.cp_seq,
                    cp_time: h.cp_time,
                    base,
                    exported: h.exported,
                    latest: h.latest,
                    recovery: h.recovery,
                    gaps: Arc::new(h.gaps),
                    ..chain
                };
                true
            }
            _ => {
                // Named also when the key row is lost too: without the head the end may have been cut off.
                recovery = Some(HEAD_LOST);
                chain.seq = last;
                let open = |k: &[u8], v: &[u8]| Row::open(&chain.epochs, k, v).ok();
                let base = table.first()?.map(|(k, v)| {
                    let hash = open(k.value(), v.value()).and_then(|r| r.prev().try_into().ok());
                    Ok::<_, Error>(Base {
                        seq: seq_of(k.value())?.saturating_sub(1),
                        hash: hash.unwrap_or_default(),
                    })
                });
                let end = table.last()?.and_then(|(k, v)| open(k.value(), v.value()));
                chain.base = base.transpose()?.unwrap_or(chain.base);
                if let Some(r) = end {
                    chain.hash = r.hash().try_into().map_err(|_| Error::Integrity)?;
                    chain.latest = r.body().map_or(0, |b| b.time);
                }
                false
            }
        };
        if !keys_lost && !head_good {
            store::scan(txn, T::Checkpoints, |k, v| {
                chain.cp_index = seq_of(k)?;
                if let Ok(cp) = serde_json::from_slice::<Checkpoint>(v) {
                    (chain.cp_seq, chain.cp_time) = (cp.seq.min(last), cp.time);
                }
                Ok(())
            })?;
        }
        if keys_lost {
            (chain.cp_index, chain.cp_seq) = (0, 0);
        }
        if let Some(why) = recovery {
            chain.recovery.get_or_insert_with(|| why.to_owned());
        }
        Ok(Loaded {
            chain,
            head_good,
            keys_lost,
        })
    }
}

/// See `Chain::load`.
pub(crate) struct Loaded {
    pub chain: Chain,
    /// The head row was good, so the root of the state tree in it counts.
    pub head_good: bool,
    /// The key row was built again: checkpoints of the lost signing key cannot be checked any more.
    pub keys_lost: bool,
}

/// Detail of a record that came from the spool. It proves nothing about stored rows.
pub(crate) const SPOOLED: &str = "spooled";
/// Events of one kind that get a row of their own while the vault is sealed.
const SPOOL_EACH: u64 = 20;
/// Number of events per action and outcome, and the row that stands for the rest.
#[derive(Default)]
pub(crate) struct Spooled(BTreeMap<(String, Outcome), (u64, Option<u64>)>);

impl Engine {
    /// Keeps an event while there are no keys. Many of one kind are merged, because everybody on the
    /// network can cause them and must not push out the others.
    pub fn spool(&mut self, ctx: &Context, event: AuditEvent) -> Result<()> {
        self.make_room()?;
        let kind = (event.action.clone(), event.outcome);
        let (n, merged) = self.spooled.0.entry(kind).or_default();
        *n += 1;
        let write = || {
            let txn = self.shared.db.begin_write()?;
            let mut body = Body::new(ctx, &event, 0, self.shared.seen());
            // In clear, so names, display texts and reasons are left out.
            body.actor_display = String::new();
            body.target_name = None;
            body.reason = None;
            if *n > SPOOL_EACH {
                body.details
                    .insert("merged".into(), (*n - SPOOL_EACH).to_string());
            }
            let json = serde_json::to_vec(&body).map_err(|_| Error::Crypto)?;
            {
                let mut spool = txn.open_table(T::Spool.def())?;
                let next = spool.last()?.map_or(Ok(0), |(k, _)| seq_of(k.value()))? + 1;
                let old = merged.filter(|_| *n > SPOOL_EACH);
                if old.is_some() || spool.len()? < self.shared.options.max_spool {
                    let key = old.unwrap_or(next);
                    spool.insert(key.to_be_bytes().as_slice(), json.as_slice())?;
                    if *n > SPOOL_EACH {
                        *merged = Some(key);
                    }
                } else {
                    drop(spool);
                    let lost = dropped(store::read(&txn, T::Meta, row::SPOOL_DROPPED)?);
                    let lost = lost.saturating_add(1).to_be_bytes();
                    store::write(&txn, T::Meta, row::SPOOL_DROPPED, Some(&lost))?;
                }
            }
            Ok(txn.commit()?)
        };
        let done = border(write);
        if done.is_err() {
            self.fail();
        }
        done.map_err(Error::of_storage)
    }
}

fn dropped(stored: Option<Vec<u8>>) -> u64 {
    // The row is plain; a damaged number must not block the unseal.
    stored.and_then(|v| seq_of(&v).ok()).unwrap_or(0)
}

/// Moves the spool into the chain, in the transaction of the unseal. Returns the rows to write.
pub(crate) fn absorb_spool(
    txn: &WriteTransaction,
    chain: &mut Chain,
    now: TimeMs,
) -> Result<Vec<(u64, Vec<u8>)>> {
    let mut rows = Vec::new();
    let mut damaged = 0u64;
    {
        let mut spool = txn.open_table(T::Spool.def())?;
        for item in spool.iter()? {
            let (_, v) = item?;
            match serde_json::from_slice::<Body>(v.value()) {
                Ok(mut b) => {
                    // The spool was not protected: say so in the record.
                    b.details.insert(SPOOLED.into(), "true".into());
                    b.rows.clear();
                    rows.push(chain.append_body(b)?);
                }
                Err(_) => damaged += 1,
            }
        }
        spool.retain(|_, _| false)?;
    }
    let lost = dropped(store::read(txn, T::Meta, row::SPOOL_DROPPED)?);
    if lost + damaged > 0 {
        let event = AuditEvent::new("audit.spool_lost", Outcome::Failure)
            .detail("over_limit", lost)
            .detail("damaged", damaged);
        rows.push(chain.append(&Context::system("audit"), &event, now)?);
        store::write(txn, T::Meta, row::SPOOL_DROPPED, None)?;
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_signing_key_does_not_follow_from_the_audit_key() {
        let audit = Key::random().unwrap();
        let [a, b] = [(); 2].map(|()| AuditEpoch::new(1, 1, &audit).unwrap());
        assert_eq!(a.mac(&[b"x"]), b.mac(&[b"x"]));
        assert_ne!(a.public_key().unwrap(), b.public_key().unwrap());
        let sig = a.signer().unwrap().sign(b"m");
        let sig = hex(sig.as_ref());
        assert!(verify_signature(&a.public_key().unwrap(), b"m", &sig).is_ok());
        assert!(verify_signature(&b.public_key().unwrap(), b"m", &sig).is_err());
    }
}
