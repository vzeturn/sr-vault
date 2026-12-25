//! Changing the keys: automatic unseal, new shares, new root key.
use crate::{
    audit::{AuditEpoch, epoch_of},
    crypto::{Key, box_epoch, hex, split_value},
    engine::{Engine, Tx, place, rd, wr},
    error::{Error, Result},
    model::*,
    seal::{self, SealConfig},
    store::{self, T, row},
    vault::{Vault, ring_of},
};
use redb::ReadableTable;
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

impl Vault {
    /// Owner or system.
    pub fn enable_auto_unseal(&self, ctx: &Context, auto: &dyn AutoUnseal) -> Result<()> {
        self.authorize(ctx, &[SystemRole::Owner], "vault.auto_unseal")?;
        let ring = self.shared.ring()?;
        let mut blobs = Vec::new();
        for k in std::iter::once(&ring.current).chain(&ring.older) {
            let blob = auto.seal(k.root.bytes()).map_err(|_| Error::AutoUnseal)?;
            // A blob that does not open again would only be noticed after the next restart.
            let back = auto.unseal(&blob).map_err(|_| Error::AutoUnseal)?;
            if back != crate::crypto::SecretBytes::new(k.root.bytes().to_vec()) {
                return Err(Error::AutoUnseal);
            }
            blobs.push((k.epoch, hex(&blob)));
        }
        self.set_auto(ctx, blobs, "enabled")
    }
    /// Owner or system.
    pub fn disable_auto_unseal(&self, ctx: &Context) -> Result<()> {
        self.authorize(ctx, &[SystemRole::Owner], "vault.auto_unseal")?;
        self.set_auto(ctx, Vec::new(), "disabled")
    }
    fn set_auto(&self, ctx: &Context, blobs: Vec<(u32, String)>, what: &'static str) -> Result<()> {
        let ctx = ctx.clone();
        self.writer.alone(move |e| {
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
        })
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
            let old = e.config()?;
            let (_, roots) = e.prove(&ctx, &old, &shares, action)?;
            let roots: Vec<_> = roots
                .iter()
                .zip(&old.roots)
                .map(|((epoch, root), r)| (*epoch, root, r.by_auto.clone()))
                .collect();
            let (config, printed) = seal::new_config(old.vault_id.clone(), options, &roots)?;
            let event = AuditEvent::new(action, Outcome::Success)
                .detail("shares", options.shares)
                .detail("threshold", options.threshold);
            e.save_config(ctx, config, event)?;
            Ok(printed)
        })
    }

    /// Starts a new root key. Needs enough shares, Owner only. Then call `root_rotation_step` until
    /// `finished`; it may be stopped and resumed at any point, also after a restart. Give `auto` when
    /// automatic unseal is on, otherwise it is switched off.
    pub fn start_root_rotation(
        &self,
        ctx: &Context,
        shares: &[&str],
        auto: Option<&dyn AutoUnseal>,
    ) -> Result<()> {
        self.authorize(ctx, &[SystemRole::Owner], "vault.root_rotation")?;
        let root = Key::random()?;
        let blob = match auto {
            Some(a) => Some(hex(&a.seal(root.bytes()).map_err(|_| Error::AutoUnseal)?)),
            None => None,
        };
        let shares = own(shares);
        let ctx = ctx.clone();
        self.writer.alone(move |e| {
            let done = e.start_rotation(ctx, &shares, root, blob);
            e.guard(done)
        })
    }

    /// Moves up to `max_rows` rows to the new key in one transaction.
    pub fn root_rotation_step(&self, max_rows: usize) -> Result<RotationProgress> {
        self.writer.alone(move |e| {
            let done = e.rotation_step(max_rows.max(1));
            e.guard(done)
        })
    }
}

fn own(shares: &[&str]) -> Vec<Zeroizing<String>> {
    shares
        .iter()
        .map(|s| Zeroizing::new((*s).to_owned()))
        .collect()
}

impl Engine {
    fn config(&self) -> Result<SealConfig> {
        self.shared.ring()?;
        rd(&self.shared.config).clone().ok_or(Error::NotInitialised)
    }
    fn save_config(&mut self, ctx: Context, config: SealConfig, event: AuditEvent) -> Result<()> {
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
    fn prove(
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

    fn start_rotation(
        &mut self,
        ctx: Context,
        shares: &[Zeroizing<String>],
        root: Key,
        by_auto: Option<String>,
    ) -> Result<()> {
        let action = "vault.root_rotation";
        let mut config = self.config()?;
        if config.roots.len() != 1 {
            return Err(Error::Conflict("a root key rotation is already running"));
        }
        let (unseal, mut roots) = self.prove(&ctx, &config, shares, action)?;
        let epoch = roots[0]
            .0
            .checked_add(1)
            .ok_or(Error::Conflict("no key number left"))?;
        if by_auto.is_none() {
            config.roots[0].by_auto = None;
        }
        config.add_root(&unseal, epoch, &root, by_auto)?;
        roots.push((epoch, root));

        let event = AuditEvent::new(action, Outcome::Success).detail("state", "started");
        self.run_now(move |tx| Ok(tx.log(&ctx, event)))?;
        // The last record under the old audit key gets its signature.
        self.checkpoint()?;

        let ring = ring_of(roots)?;
        let mut chain = self.chain.clone().ok_or(Error::Sealed)?;
        let mut epochs = chain.epochs.as_ref().clone();
        epochs.push(AuditEpoch::new(epoch, chain.seq + 1, &ring.current.audit)?);
        chain.epochs = Arc::new(epochs);
        let json = serde_json::to_vec(&config).map_err(|_| Error::Crypto)?;
        let shared = self.shared.clone();
        let txn = shared.db.begin_write()?;
        store::write(&txn, T::Meta, row::SEAL, Some(&json))?;
        chain.write_epochs(&txn, &ring)?;
        chain.write_head(&txn, &ring)?;
        txn.commit()?;
        *wr(&shared.config) = Some(config);
        self.set_keys(ring, chain);
        Ok(())
    }

    /// One pass over all tables is enough: everything written since the start uses the new key.
    /// The place in the pass is only in memory; after a restart the pass starts again and skips finished rows.
    fn rotation_step(&mut self, max_rows: usize) -> Result<RotationProgress> {
        let shared = self.shared.clone();
        let ring = shared.ring()?;
        let mut chain = self.chain.clone().ok_or(Error::Sealed)?;
        if ring.older.is_none() {
            return Ok(RotationProgress {
                finished: true,
                changed: 0,
            });
        }
        let new_epoch = ring.current.epoch;
        let txn = shared.db.begin_write()?;
        let mut cursor = self.cursor.clone();
        let mut rows: Vec<(T, Vec<u8>, Vec<u8>)> = Vec::new();
        while cursor.0 < TABLES.len() && rows.len() < max_rows {
            let t = TABLES[cursor.0];
            let table = txn.open_table(t.def())?;
            let from = match cursor.1.is_empty() {
                true => Bound::Unbounded,
                false => Bound::Excluded(cursor.1.as_slice()),
            };
            let mut at_end = true;
            for item in table.range((from, Bound::Unbounded))? {
                let (k, v) = item?;
                if rows.len() == max_rows {
                    at_end = false;
                    break;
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
                    rows.push((t, k.value().to_vec(), v.value().to_vec()));
                }
            }
            if at_end {
                cursor = (cursor.0 + 1, Vec::new());
            }
        }
        let mut damaged = 0u64;
        for (t, key, old) in &rows {
            let new = match t {
                T::Versions => key
                    .split_last_chunk::<4>()
                    .ok_or(Error::Integrity)
                    .and_then(|(id, n)| ring.rewrap_value(id, u32::from_be_bytes(*n), old)),
                _ => ring
                    .open_meta(place(*t, key), old)
                    .and_then(|plain| ring.seal_meta(place(*t, key), &plain)),
            };
            match new {
                Ok(new) => store::write(&txn, *t, key, Some(&new))?,
                Err(Error::Integrity) => {
                    // It opens under no key, so nothing is lost by leaving it.
                    tracing::error!(table = t.name(), row = %hex(key), "a stored record failed its integrity check");
                    damaged += 1;
                }
                Err(e) => return Err(e),
            }
        }
        let changed = rows.len() as u64 - damaged;
        if damaged > 0 {
            let event = AuditEvent::new("store.damaged_row", Outcome::Failure)
                .detail("found_by", "root key rotation")
                .detail("rows", damaged);
            self.append_now(&mut chain, &txn, &ring, &event)?;
        }
        if cursor.0 < TABLES.len() {
            txn.commit()?;
            self.cursor = cursor;
            *wr(&shared.head) = Some(chain.clone());
            self.chain = Some(chain);
            return Ok(RotationProgress {
                finished: false,
                changed,
            });
        }

        let mut config = self.config()?;
        config.roots.retain(|r| r.epoch == new_epoch);
        let json = serde_json::to_vec(&config).map_err(|_| Error::Crypto)?;
        store::write(&txn, T::Meta, row::SEAL, Some(&json))?;
        let event =
            AuditEvent::new("vault.root_rotation", Outcome::Success).detail("state", "finished");
        self.append_now(&mut chain, &txn, &ring, &event)?;
        txn.commit()?;
        *wr(&shared.config) = Some(config);
        let only_new = ring_of(vec![(new_epoch, ring.current.root.clone())])?;
        self.set_keys(only_new, chain);
        Ok(RotationProgress {
            finished: true,
            changed,
        })
    }

    fn append_now(
        &self,
        chain: &mut crate::audit::Chain,
        txn: &redb::WriteTransaction,
        ring: &crate::crypto::KeyRing,
        event: &AuditEvent,
    ) -> Result<()> {
        let now = self.shared.now();
        debug_assert!(epoch_of(&chain.epochs, chain.seq + 1).is_ok());
        let rows = vec![chain.append(&Context::system("root_rotation"), event, now)?];
        chain.finish(txn, ring, rows, now, &self.shared.options, false)
    }
}
