//! The audit chain: building records, group commit, checkpoints, and the spool for sealed time.
//! hash = HMAC-SHA-256(audit key, previous hash || canonical JSON). The stored row keeps the exact JSON
//! bytes that were hashed, encrypted, because names must not be on disk in clear.
use crate::{
    crypto::{Key, KeyRing, hex, open_box, seal_box, unhex},
    engine::{Engine, place},
    error::{Error, Result},
    model::*,
    store::{self, T, row},
};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use redb::{ReadTransaction, ReadableTable, ReadableTableMetadata, WriteTransaction};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};
use sv_types::*;
use zeroize::Zeroizing;

/// Keys of the records from `from_seq` on. A new root key starts a new epoch; the older audit keys
/// stay, encrypted under the new root key, so the old part can still be verified.
#[derive(Clone)]
pub(crate) struct AuditEpoch {
    pub epoch: u32,
    pub from_seq: u64,
    audit: Key,
    boxed: Key,
    sign_seed: Key,
}
impl AuditEpoch {
    pub fn new(epoch: u32, from_seq: u64, audit: &Key) -> Result<Self> {
        Ok(Self {
            epoch,
            from_seq,
            boxed: audit.derive(b"", b"sv/v1/audit/box")?,
            sign_seed: audit.derive(b"", b"sv/v1/audit/sign")?,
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
}
pub(crate) fn epoch_of(epochs: &[AuditEpoch], seq: u64) -> Result<&AuditEpoch> {
    let mut newest_first = epochs.iter().rev();
    newest_first
        .find(|e| e.from_seq <= seq)
        .ok_or(Error::Integrity)
}

#[derive(Clone)]
pub(crate) struct Chain {
    pub seq: u64,
    pub hash: [u8; 32],
    pub cp_index: u64,
    pub cp_seq: u64,
    pub cp_time: TimeMs,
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
}

/// Longest text in a record: callers outside control some of them.
const MAX_TEXT: usize = 1024;
const MAX_DETAILS: usize = 32;

fn clamp(s: &str) -> String {
    match s.char_indices().nth(MAX_TEXT) {
        Some((end, _)) => s[..end].to_owned(),
        None => s.to_owned(),
    }
}
fn clamp_opt(s: &Option<String>) -> Option<String> {
    s.as_deref().map(clamp)
}

impl Body {
    fn new(ctx: &Context, e: &AuditEvent, seq: u64, time: TimeMs) -> Self {
        Self {
            seq,
            time,
            actor_kind: ctx.actor.kind,
            actor_id: clamp(&ctx.actor.id),
            actor_display: clamp(&ctx.actor.display),
            method: ctx.actor.method,
            source_ip: clamp_opt(&ctx.source_ip),
            session_id: clamp_opt(&ctx.session_id),
            request_id: clamp(&ctx.request_id),
            action: clamp(&e.action),
            target_id: clamp_opt(&e.target_id),
            target_name: clamp_opt(&e.target_name),
            outcome: e.outcome,
            reason: clamp_opt(&e.reason),
            details: e
                .details
                .iter()
                .take(MAX_DETAILS)
                .map(|(k, v)| (clamp(k), clamp(v)))
                .collect(),
        }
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

    /// Writes the rows of this commit, a checkpoint when it is due, and the head.
    pub fn finish(
        &mut self,
        txn: &WriteTransaction,
        ring: &KeyRing,
        rows: Vec<(u64, Vec<u8>)>,
        now: TimeMs,
        options: &Options,
        force: bool,
    ) -> Result<()> {
        {
            let mut table = txn.open_table(T::Audit.def())?;
            for (seq, sealed) in &rows {
                table.insert(seq.to_be_bytes().as_slice(), sealed.as_slice())?;
            }
        }
        if self.checkpoint_due(now, options) || (force && self.seq > self.cp_seq) {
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
        self.write_head(txn, ring)
    }

    pub fn write_head(&self, txn: &WriteTransaction, ring: &KeyRing) -> Result<()> {
        let head = Head {
            seq: self.seq,
            hash: hex(&self.hash),
            cp_index: self.cp_index,
            cp_seq: self.cp_seq,
            cp_time: self.cp_time,
        };
        let json = serde_json::to_vec(&head).map_err(|_| Error::Crypto)?;
        let sealed = ring.seal_meta(place(T::Meta, row::HEAD), &json)?;
        store::write(txn, T::Meta, row::HEAD, Some(&sealed))
    }

    /// epoch (4) | first record (8) | audit key (32), repeated; encrypted as one row.
    pub fn write_epochs(&self, txn: &WriteTransaction, ring: &KeyRing) -> Result<()> {
        let mut plain = Zeroizing::new(Vec::with_capacity(self.epochs.len() * 44));
        for e in self.epochs.iter() {
            plain.extend(e.epoch.to_be_bytes());
            plain.extend(e.from_seq.to_be_bytes());
            plain.extend_from_slice(e.audit.bytes());
        }
        let sealed = ring.seal_meta(place(T::Meta, row::EPOCHS), &plain)?;
        store::write(txn, T::Meta, row::EPOCHS, Some(&sealed))
    }

    pub fn load(txn: &ReadTransaction, ring: &KeyRing) -> Result<Self> {
        let open = |key: &'static [u8]| -> Result<Zeroizing<Vec<u8>>> {
            let sealed = store::fetch(txn, T::Meta, key)?.ok_or(Error::Integrity)?;
            ring.open_meta(place(T::Meta, key), &sealed)
        };
        let head: Head = serde_json::from_slice(&open(row::HEAD)?).map_err(|_| Error::Integrity)?;
        let plain = open(row::EPOCHS)?;
        let (parts, rest) = plain.as_chunks::<44>();
        if parts.is_empty() || !rest.is_empty() {
            return Err(Error::Integrity);
        }
        let mut epochs = Vec::new();
        for p in parts {
            let epoch = u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
            epochs.push(AuditEpoch::new(
                epoch,
                seq_of(&p[4..12])?,
                &Key::from_slice(&p[12..])?,
            )?);
        }
        Ok(Self {
            seq: head.seq,
            hash: unhex(&head.hash)?
                .try_into()
                .map_err(|_| Error::Integrity)?,
            cp_index: head.cp_index,
            cp_seq: head.cp_seq,
            cp_time: head.cp_time,
            epochs: Arc::new(epochs),
        })
    }
}

impl Engine {
    /// Keeps an event while there are no keys.
    pub fn spool(&mut self, ctx: &Context, event: AuditEvent) -> Result<()> {
        let write = || {
            let txn = self.shared.db.begin_write()?;
            spool_event(&txn, ctx, &event, self.shared.now(), &self.shared.options)?;
            Ok(txn.commit()?)
        };
        let done = write();
        self.guard(done)
    }
}

/// In clear, so names, display texts and reasons are left out.
pub(crate) fn spool_event(
    txn: &WriteTransaction,
    ctx: &Context,
    event: &AuditEvent,
    now: TimeMs,
    options: &Options,
) -> Result<()> {
    let mut body = Body::new(ctx, event, 0, now);
    body.actor_display = String::new();
    body.target_name = None;
    body.reason = None;
    let json = serde_json::to_vec(&body).map_err(|_| Error::Crypto)?;
    let mut spool = txn.open_table(T::Spool.def())?;
    if spool.len()? < options.max_spool {
        let last = spool.last()?.map_or(Ok(0), |(k, _)| seq_of(k.value()))?;
        spool.insert((last + 1).to_be_bytes().as_slice(), json.as_slice())?;
        return Ok(());
    }
    let n = dropped(store::read(txn, T::Meta, row::SPOOL_DROPPED)?).saturating_add(1);
    store::write(txn, T::Meta, row::SPOOL_DROPPED, Some(&n.to_be_bytes()[..]))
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
                    b.details.insert("spooled".into(), "true".into());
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
