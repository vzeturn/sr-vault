//! Changing the keys: automatic unseal, new shares, new root key.
use crate::{
    audit::{AuditEpoch, Chain},
    crypto::{Key, SecretBytes, box_epoch, hex, split_value},
    engine::{Engine, Tx, place, rd, wr},
    error::{Error, Result},
    model::*,
    seal::{self, SealConfig},
    state::{self, State},
    store::{T, row},
    unlock::ring_of,
    vault::Vault,
};
use redb::{ReadableTable, WriteTransaction};
use std::{ops::Bound, sync::Arc};
use sv_types::*;
use zeroize::Zeroizing;

/// Tables that hold rows under the root key. Audit records have their own keys (see `AuditEpoch`).
const TABLES: [T; 6] = [
    T::Meta,
    T::Secrets,
    T::Grants,
    T::Approvals,
    T::Kv,
    T::Versions,
];

fn put_config(tx: &mut Tx<'_>, config: &SealConfig) -> Result<()> {
    let json = serde_json::to_vec(config).map_err(|_| Error::Crypto)?;
    tx.put(T::Meta, row::SEAL, json);
    Ok(())
}

/// Lets the machine seal a root key. A blob that does not open again would only be noticed after the next
/// restart, so it is opened at once.
pub(crate) fn sealed_by(auto: &dyn AutoUnseal, root: &Key) -> Result<String> {
    let blob = auto.seal(root.bytes()).map_err(|_| Error::AutoUnseal)?;
    let back = auto.unseal(&blob).map_err(|_| Error::AutoUnseal)?;
    match back == SecretBytes::new(root.bytes().to_vec()) {
        true => Ok(hex(&blob)),
        false => Err(Error::AutoUnseal),
    }
}

impl Vault {
    /// Owner or system.
    pub fn enable_auto_unseal(&self, ctx: &Context, auto: &dyn AutoUnseal) -> Result<()> {
        self.authorize(ctx, &[SystemRole::Owner], "vault.auto_unseal")?;
        let ring = self.shared.ring()?;
        let mut blobs = Vec::new();
        for k in std::iter::once(&ring.current).chain(&ring.older) {
            blobs.push((k.epoch, sealed_by(auto, &k.root)?));
        }
        self.set_auto(ctx, blobs, "enabled")
    }
    /// Owner or system.
    pub fn disable_auto_unseal(&self, ctx: &Context) -> Result<()> {
        self.authorize(ctx, &[SystemRole::Owner], "vault.auto_unseal")?;
        self.set_auto(ctx, Vec::new(), "disabled")
    }
    fn set_auto(&self, ctx: &Context, blobs: Vec<(u32, String)>, what: &'static str) -> Result<()> {
        let off = blobs.is_empty();
        let ctx = ctx.clone();
        let change = move |e: &mut Engine| {
            let mut config = e.config()?;
            if !blobs.is_empty() && blobs.len() != config.roots.len() {
                return Err(Error::Conflict("the root key was just changed"));
            }
            for r in &mut config.roots {
                let blob = blobs.iter().find(|(epoch, _)| *epoch == r.epoch);
                if blob.is_none() && !blobs.is_empty() {
                    return Err(Error::Conflict("the root key was just changed"));
                }
                r.by_auto = blob.map(|(_, b)| b.clone());
            }
            let event =
                AuditEvent::new("vault.auto_unseal", Outcome::Success).detail("state", what);
            e.save_config(ctx, config, event)
        };
        // Switching it off takes a way in away: also on a full disk.
        match off {
            true => self.writer.alone_urgent(change),
            false => self.writer.alone(change),
        }
    }

    /// Makes a new set of shares. Needs enough old shares. Owner only. The old set stays the valid one, also
    /// after a restart, until enough new shares came back through `confirm_share`. Calling it again
    /// replaces a set that was not confirmed.
    pub fn rekey_shares(
        &self,
        ctx: &Context,
        shares: &[&str],
        options: ShareOptions,
    ) -> Result<Vec<Share>> {
        seal::check_options(options)?;
        let shares = own(shares);
        let ctx = ctx.clone();
        self.writer.alone(move |e| {
            let action = "vault.rekey_shares";
            let mut config = e.config()?;
            if !config.confirmed {
                return Err(Error::SharesNotConfirmed);
            }
            e.only_one_root(&config)?;
            let (_, roots) = e.prove(&ctx, &config, &shares, action)?;
            let roots: Vec<_> = roots.iter().map(|(n, root)| (*n, root, None)).collect();
            let (new, printed) = seal::new_config(config.vault_id.clone(), options, &roots)?;
            config.pending = Some(Box::new(new));
            let event = AuditEvent::new(action, Outcome::Success)
                .detail("state", "waiting for the new shares")
                .detail("shares", options.shares)
                .detail("threshold", options.threshold);
            e.save_config(ctx, config, event)?;
            Ok(printed)
        })
    }

    /// Starts a new root key. Needs enough shares, Owner only. Then call `root_rotation_step` until
    /// `finished`; it may be stopped and resumed at any point, also after a restart. Give `auto` when
    /// automatic unseal is on, otherwise it is switched off. New shares that were not confirmed are dropped.
    pub fn start_root_rotation(
        &self,
        ctx: &Context,
        shares: &[&str],
        auto: Option<&dyn AutoUnseal>,
    ) -> Result<()> {
        self.authorize(ctx, &[SystemRole::Owner], "vault.root_rotation")?;
        let root = Key::random()?;
        let blob = auto.map(|a| sealed_by(a, &root)).transpose()?;
        let shares = own(shares);
        let ctx = ctx.clone();
        self.writer.alone(move |e| {
            let action = "vault.root_rotation";
            let mut config = e.config()?;
            if !config.confirmed {
                return Err(Error::SharesNotConfirmed);
            }
            e.only_one_root(&config)?;
            let (unseal, _) = e.prove(&ctx, &config, &shares, action)?;
            config.pending = None;
            let event = AuditEvent::new(action, Outcome::Success);
            e.begin_rotation(ctx, config, &unseal, root, blob, event)
        })
    }

    /// Moves up to `max_rows` rows to the new key in one transaction.
    pub fn root_rotation_step(&self, max_rows: usize) -> Result<RotationProgress> {
        self.writer.alone(move |e| e.rotation_step(max_rows.max(1)))
    }
}

pub(crate) fn own(shares: &[&str]) -> Vec<Zeroizing<String>> {
    shares
        .iter()
        .map(|s| Zeroizing::new((*s).to_owned()))
        .collect()
}

impl Engine {
    /// The seal record, for key work on a proven state.
    pub fn config(&self) -> Result<SealConfig> {
        self.shared.trusted_ring()?;
        rd(&self.shared.config).clone().ok_or(Error::NotInitialised)
    }
    fn only_one_root(&self, config: &SealConfig) -> Result<()> {
        match config.roots.len() {
            1 => Ok(()),
            _ => Err(Error::Conflict(
                "a root key rotation is running, finish it first",
            )),
        }
    }
    pub fn save_config(
        &mut self,
        ctx: Context,
        config: SealConfig,
        event: AuditEvent,
    ) -> Result<()> {
        let new = config.clone();
        self.run_now(move |tx| {
            put_config(tx, &new)?;
            tx.log(&ctx, event);
            Ok(())
        })?;
        *wr(&self.shared.config) = Some(config);
        Ok(())
    }

    /// Owner with enough right shares. Both refusals are recorded.
    pub fn prove(
        &mut self,
        ctx: &Context,
        config: &SealConfig,
        shares: &[Zeroizing<String>],
        action: &'static str,
    ) -> Result<(Key, Vec<(u32, Key)>)> {
        let c = ctx.clone();
        self.run_now(move |tx| tx.need_role(&c, &[SystemRole::Owner], action))?;
        let texts: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
        let opened = config.open_texts(&texts);
        if let Err(e) = opened {
            let event = AuditEvent::new(action, Outcome::Denied).detail("why", e.code());
            let c = ctx.clone();
            self.run_now(move |tx| Ok(tx.log(&c, event)))?;
        }
        opened
    }

    /// Adds a new root key. `config` holds one root key, and `unseal` is the key that its shares give. The
    /// seal record, the proofs and the audit keys change in one transaction; the rows follow in steps.
    pub fn begin_rotation(
        &mut self,
        ctx: Context,
        mut config: SealConfig,
        unseal: &Key,
        root: Key,
        by_auto: Option<String>,
        event: AuditEvent,
    ) -> Result<()> {
        let shared = self.shared.clone();
        let old = shared.trusted_ring()?;
        let epoch = old.current.epoch.checked_add(1);
        let epoch = epoch.ok_or(Error::Conflict("no key number left"))?;
        if by_auto.is_none() {
            config.roots.iter_mut().for_each(|r| r.by_auto = None);
        }
        config.add_root(unseal, epoch, &root, by_auto)?;
        let json = serde_json::to_vec(&config).map_err(|_| Error::Crypto)?;
        let ring = ring_of(vec![
            (old.current.epoch, old.current.root.clone()),
            (epoch, root),
        ])?;

        let event = event.detail("state", "started").detail("key", epoch);
        self.run_now(move |tx| Ok(tx.log(&ctx, event)))?;
        // The last record under the old audit key gets its signature.
        self.checkpoint()?;

        let now = shared.now();
        let (chain, state) = self.transact(|e, txn| {
            let (mut chain, old) = e.parts()?;
            let mut state = old.with_key(txn, &ring.current.state)?;
            let mut epochs = chain.epochs.as_ref().clone();
            epochs.push(AuditEpoch::new(epoch, chain.seq + 1, &ring.current.audit)?);
            chain.epochs = Arc::new(epochs);
            state.put(txn, T::Meta, row::SEAL, Some(&json))?;
            chain.write_epochs(txn, &ring, &mut state)?;
            let due = chain.checkpoint_due(now, &shared.options);
            chain.finish(txn, &ring, &mut state, Vec::new(), now, due)?;
            Ok((chain, state))
        })?;
        *wr(&shared.config) = Some(config);
        self.set_keys(ring, chain, state);
        Ok(())
    }

    /// Takes chain and state tree out for a transaction. Whoever takes them puts them back.
    pub fn parts(&mut self) -> Result<(Chain, State)> {
        self.chain
            .take()
            .zip(self.state.take())
            .ok_or(Error::Sealed)
    }

    /// One pass over all tables is enough: everything written since the start uses the new key.
    /// The place in the pass is only in memory; after a restart the pass starts again and skips finished rows.
    fn rotation_step(&mut self, max_rows: usize) -> Result<RotationProgress> {
        let shared = self.shared.clone();
        let ring = shared.trusted_ring()?;
        let mut config = self.config()?;
        if ring.older.is_none() {
            return Ok(RotationProgress {
                finished: true,
                changed: 0,
            });
        }
        let new_epoch = ring.current.epoch;
        config.roots.retain(|r| r.epoch == new_epoch);
        let json = serde_json::to_vec(&config).map_err(|_| Error::Crypto)?;
        let only_new = ring_of(vec![(new_epoch, ring.current.root.clone())])?;
        let mut cursor = self.cursor.clone();
        let (now, seen) = (shared.now(), shared.seen());

        let (chain, state, changed) = self.transact(|e, txn| {
            let (mut chain, mut state) = e.parts()?;
            let mut work = Vec::new();
            while cursor.0 < TABLES.len() && work.len() < max_rows {
                next_rows(txn, &mut cursor, new_epoch, max_rows, &mut work)?;
            }
            let mut damaged = 0u64;
            for (t, key, old) in &work {
                let good = match state::covered(*t, key) {
                    true => state.check(*t, key, old),
                    false => Ok(()),
                };
                let new = good.and_then(|()| match t {
                    T::Versions => key
                        .split_last_chunk::<4>()
                        .ok_or(Error::Integrity)
                        .and_then(|(id, n)| ring.rewrap_value(id, u32::from_be_bytes(*n), old)),
                    _ => ring
                        .open_meta(place(*t, key), old)
                        .and_then(|plain| ring.seal_meta(place(*t, key), &plain)),
                });
                match new {
                    Ok(new) => state.put(txn, *t, key, Some(&new))?,
                    Err(Error::Integrity) => {
                        // It is not the row that was written here, so nothing is lost by leaving it.
                        tracing::error!(table = t.name(), row = %hex(key), "a stored record failed its integrity check");
                        damaged += 1;
                    }
                    Err(e) => return Err(e),
                }
            }
            let mut events = Vec::new();
            if damaged > 0 {
                events.push(
                    AuditEvent::new("store.damaged_row", Outcome::Failure)
                        .detail("found_by", "root key rotation")
                        .detail("rows", damaged),
                );
            }
            if cursor.0 == TABLES.len() {
                state.put(txn, T::Meta, row::SEAL, Some(&json))?;
                events.push(
                    AuditEvent::new("vault.root_rotation", Outcome::Success)
                        .detail("state", "finished"),
                );
            }
            let by = Context::system("root_rotation");
            let rows = events.iter().map(|e| chain.append(&by, e, seen));
            let rows = rows.collect::<Result<Vec<_>>>()?;
            let due = chain.checkpoint_due(now, &shared.options);
            chain.finish(txn, &ring, &mut state, rows, now, due)?;
            Ok((chain, state, work.len() as u64 - damaged))
        })?;
        let finished = cursor.0 == TABLES.len();
        if finished {
            *wr(&shared.config) = Some(config);
            self.set_keys(only_new, chain, state);
        } else {
            *wr(&shared.head) = Some(chain.clone());
            (self.chain, self.state, self.cursor) = (Some(chain), Some(state), cursor);
        }
        Ok(RotationProgress { finished, changed })
    }
}

type Work = Vec<(T, Vec<u8>, Vec<u8>)>;

/// Adds rows of one table that are still under the old key. Moves to the next table at its end.
fn next_rows(
    txn: &WriteTransaction,
    cursor: &mut (usize, Vec<u8>),
    new_epoch: u32,
    max_rows: usize,
    work: &mut Work,
) -> Result<()> {
    let t = TABLES[cursor.0];
    let table = txn.open_table(t.def())?;
    let after = cursor.1.clone();
    let from = match after.is_empty() {
        true => Bound::Unbounded,
        false => Bound::Excluded(after.as_slice()),
    };
    for item in table.range((from, Bound::Unbounded))? {
        let (k, v) = item?;
        if work.len() == max_rows {
            return Ok(());
        }
        cursor.1 = k.value().to_vec();
        if t == T::Meta && !row::ENCRYPTED.contains(&k.value()) {
            continue;
        }
        let sealed = match t {
            T::Versions => split_value(v.value()).map_or(&[][..], |(key, _)| key),
            _ => v.value(),
        };
        if box_epoch(sealed) != Some(new_epoch) {
            work.push((t, k.value().to_vec(), v.value().to_vec()));
        }
    }
    *cursor = (cursor.0 + 1, Vec::new());
    Ok(())
}
