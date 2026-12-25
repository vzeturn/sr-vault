//! Opening, first setup, sealing and unsealing. The other parts of the API are in their own modules.
use crate::{
    audit::{AuditEpoch, Chain, absorb_spool},
    collection,
    crypto::{Key, KeyRing, SecretBytes, Subkeys, unhex},
    engine::{Cache, Collected, Engine, KvIndex, KvMap, Map, Shared, Writer, lock, place, rd, wr},
    error::{Error, Result},
    model::*,
    seal::{self, RawShare, SealConfig},
    store::{self, T, row},
};
use redb::ReadTransaction;
use serde::de::DeserializeOwned;
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex, RwLock, atomic::Ordering},
};
use uuid::Uuid;

/// Half given sets of shares are forgotten after this time.
const SHARES_KEPT: i64 = 15 * 60_000;

/// The open database with its writer thread. Dropping it wipes the keys and closes the file.
pub struct Vault {
    // Order matters: the writer ends before the file is closed.
    pub(crate) writer: Writer,
    pub(crate) shared: Arc<Shared>,
}

impl Vault {
    /// Opens or creates the file (mode 0600). A second open of the same file fails.
    pub fn open(path: &Path, options: Options) -> Result<Self> {
        Self::from_database(store::open_file(path)?, options)
    }

    /// For special storage and for tests that inject disk failures.
    pub fn from_database(db: redb::Database, options: Options) -> Result<Self> {
        store::prepare(&db)?;
        let config = match store::fetch(&store::begin_read(&db)?, T::Meta, row::SEAL)? {
            Some(v) => Some(serde_json::from_slice(&v).map_err(|_| Error::Integrity)?),
            None => None,
        };
        let shared = Arc::new(Shared {
            db,
            options,
            cache: RwLock::default(),
            kv: RwLock::default(),
            keys: RwLock::default(),
            config: RwLock::new(config),
            collected: Mutex::default(),
            head: RwLock::default(),
            read_only: false.into(),
            failed: false.into(),
        });
        Ok(Self {
            writer: Writer::start(shared.clone())?,
            shared,
        })
    }

    pub fn status(&self) -> SealStatus {
        let s = &self.shared;
        let config = rd(&s.config);
        let c = config.as_ref();
        let given = lock(&s.collected);
        let fresh = s.now() - given.since < SHARES_KEPT;
        SealStatus {
            initialised: c.is_some(),
            sealed: rd(&s.keys).is_none(),
            shares_needed: c.map_or(0, |c| c.threshold),
            shares_given: if fresh { given.shares.len() as u8 } else { 0 },
            auto_unseal: c.is_some_and(SealConfig::auto),
            root_rotation: c.is_some_and(|c| c.roots.len() > 1),
            failed: s.failed.load(Ordering::Acquire),
            shares_confirmed: false,
            new_shares_waiting: false,
            recovery: None,
            space: Space::Enough,
            outside_copy: OutsideCopy::NotCompared,
            clock_behind_ms: 0,
        }
    }

    /// First setup. The vault is unsealed afterwards. The shares exist only in this answer, so nothing
    /// secret can be stored before enough of them came back through `confirm_share` (or opened the vault
    /// after a restart). Until then `init` may be called again and starts from nothing.
    /// Next step of the server: `put_grant` for the first owner, with `Context::system`.
    pub fn init(&self, ctx: &Context, options: ShareOptions) -> Result<Vec<Share>> {
        seal::check_options(options)?;
        let ctx = ctx.clone();
        self.writer.alone(move |e| {
            let done = e.init(&ctx, options);
            e.guard(done)
        })
    }

    /// Gives one share. Unseals when enough are given. Shares are collected per `Context::session_id`
    /// (none is one set of its own), so a forged share spoils only its own set: holders at different
    /// places must work under one session id. After `WrongShares` this set must be given again. Half
    /// given sets are forgotten after 15 minutes. The answer counts the shares of this set.
    pub fn unseal_share(&self, ctx: &Context, share: &str) -> Result<SealStatus> {
        let share = RawShare::parse(share);
        let ctx = ctx.clone();
        self.writer.alone(move |e| {
            let done = e.unseal_share(&ctx, share);
            e.guard(done)
        })?;
        Ok(self.status())
    }

    /// Unseals with the machine bound key. On failure the shares still work.
    pub fn unseal_auto(&self, ctx: &Context, auto: &dyn AutoUnseal) -> Result<()> {
        let config = rd(&self.shared.config).clone();
        let config = config.ok_or(Error::NotInitialised)?;
        let open = |r: &seal::WrappedRoot| {
            let blob = unhex(r.by_auto.as_ref().ok_or(Error::AutoUnseal)?)?;
            let root = auto.unseal(&blob).map_err(|_| Error::AutoUnseal)?;
            let root = Key::from_slice(root.expose()).map_err(|_| Error::AutoUnseal)?;
            Ok((r.epoch, root))
        };
        let roots: Result<Vec<_>> = config.roots.iter().map(open).collect();
        let ctx = ctx.clone();
        self.writer.alone(move |e| {
            if e.chain.is_some() {
                return Err(Error::AlreadyUnsealed);
            }
            // Data that does not open means that the machine gave back a wrong key.
            let done = roots.and_then(|r| e.unlock(&ctx, r, "auto")).map_err(|e| {
                if e == Error::Integrity {
                    Error::AutoUnseal
                } else {
                    e
                }
            });
            let done = e.guard(done);
            if let Err(why) = done {
                let event = AuditEvent::new("vault.unseal", sv_types::Outcome::Failure)
                    .detail("how", "auto")
                    .detail("why", why.code());
                e.spool(&ctx, event)?;
            }
            done
        })
    }

    /// Wipes the keys. They are wiped even when the audit record cannot be written (then an error is
    /// returned). Not checked against roles: use `authorize` first for people.
    pub fn seal(&self, ctx: &Context) -> Result<()> {
        let ctx = ctx.clone();
        self.writer.alone(move |e| {
            let event = AuditEvent::new("vault.seal", sv_types::Outcome::Success);
            let logged = e.run_now(move |tx| Ok(tx.log(&ctx, event)));
            e.wipe();
            logged.map(|_| ())
        })
    }

    /// Subkey `sv/v1/session` for the server (CSRF, tickets). Changes with the root key.
    pub fn session_key(&self) -> Result<SecretBytes> {
        let ring = self.shared.ring()?;
        Ok(SecretBytes::new(ring.current.session.bytes().to_vec()))
    }

    /// Refuses changes of secrets, grants and approvals (disk almost full). Reveals, audit, the
    /// key-value collection and everything that frees space still work.
    pub fn set_read_only(&self, on: bool) {
        self.shared.read_only.store(on, Ordering::Release);
    }
}

/// Keys from the root keys of one or two epochs, newest last.
pub(crate) fn ring_of(mut roots: Vec<(u32, Key)>) -> Result<KeyRing> {
    roots.sort_by_key(|(epoch, _)| *epoch);
    let mut keys = roots
        .into_iter()
        .rev()
        .map(|(epoch, root)| Subkeys::new(epoch, root));
    Ok(KeyRing {
        current: keys.next().ok_or(Error::Integrity)??,
        older: keys.next().transpose()?,
    })
}

struct Loaded {
    cache: Cache,
    kv: KvMap,
    /// Rows that did not open: they are left out and named in the audit chain.
    damaged: Vec<String>,
}

/// Decrypts all metadata. One damaged row must not lock everybody out of the other secrets. A damaged
/// grant or approval that is left out only takes rights away.
fn load(txn: &ReadTransaction, ring: &KeyRing) -> Result<Loaded> {
    let mut damaged = Vec::new();
    let mut cache = Cache {
        secrets: load_table(
            txn,
            ring,
            T::Secrets,
            |r: &crate::secrets::SecretRec| &r.id,
            &mut damaged,
        )?,
        grants: load_table(
            txn,
            ring,
            T::Grants,
            |g: &sv_types::Grant| &g.id,
            &mut damaged,
        )?,
        approvals: load_table(
            txn,
            ring,
            T::Approvals,
            |a: &ApprovalRecord| &a.id,
            &mut damaged,
        )?,
        ..Cache::default()
    };
    let names = cache.secrets.iter().map(|(id, r)| (r.name.clone(), *id));
    cache.names = Arc::new(names.collect());
    let mut kv = KvMap::new();
    store::scan(txn, T::Kv, |k, v| {
        let row = Uuid::from_slice(k).ok();
        let open = || collection::decode(&ring.open_meta(place(T::Kv, k), v)?);
        match (row, open()) {
            (Some(row), Ok(r)) => {
                let index = KvIndex {
                    row,
                    revision: r.revision,
                    expires_at: r.expires_at,
                };
                kv.insert((r.collection, r.key), index);
            }
            _ => damaged.push(format!("{} {}", T::Kv.name(), crate::crypto::hex(k))),
        }
        Ok(())
    })?;
    Ok(Loaded { cache, kv, damaged })
}

fn load_table<R: DeserializeOwned>(
    txn: &ReadTransaction,
    ring: &KeyRing,
    t: T,
    id_of: impl Fn(&R) -> &String,
    damaged: &mut Vec<String>,
) -> Result<Map<Uuid, Arc<R>>> {
    let mut out = BTreeMap::new();
    store::scan(txn, t, |k, v| {
        let id = Uuid::from_slice(k).ok();
        let r = ring
            .open_meta(place(t, k), v)
            .ok()
            .and_then(|p| serde_json::from_slice::<R>(&p).ok());
        match (id, r) {
            (Some(id), Some(r)) if *id_of(&r) == id.to_string() => {
                out.insert(id, Arc::new(r));
            }
            _ => damaged.push(format!("{} {}", t.name(), crate::crypto::hex(k))),
        }
        Ok(())
    })?;
    Ok(Arc::new(out))
}

impl Engine {
    fn init(&mut self, ctx: &Context, options: ShareOptions) -> Result<Vec<Share>> {
        if rd(&self.shared.config).is_some() {
            return Err(Error::AlreadyInitialised);
        }
        let now = self.shared.now();
        let root = Key::random()?;
        let id = Uuid::new_v4().to_string();
        let (config, shares) = seal::new_config(id, options, &[(1, &root, None)])?;
        let ring = ring_of(vec![(1, root)])?;
        let mut chain = Chain::new(vec![AuditEpoch::new(1, 1, &ring.current.audit)?], now);
        let json = serde_json::to_vec(&config).map_err(|_| Error::Crypto)?;

        let shared = self.shared.clone();
        let txn = shared.db.begin_write()?;
        store::write(&txn, T::Meta, row::SEAL, Some(&json))?;
        chain.write_epochs(&txn, &ring)?;
        let mut rows = absorb_spool(&txn, &mut chain, now)?;
        let event = AuditEvent::new("vault.init", sv_types::Outcome::Success)
            .detail("shares", options.shares)
            .detail("threshold", options.threshold);
        rows.push(chain.append(ctx, &event, now)?);
        chain.finish(&txn, &ring, rows, now, &shared.options, false)?;
        txn.commit()?;

        *wr(&shared.config) = Some(config);
        self.publish(ring, chain, Cache::default(), KvMap::new());
        Ok(shares)
    }

    fn unseal_share(&mut self, ctx: &Context, share: Result<RawShare>) -> Result<()> {
        let shared = self.shared.clone();
        let config = rd(&shared.config).clone();
        let config = config.ok_or(Error::NotInitialised)?;
        if self.chain.is_some() {
            return Err(Error::AlreadyUnsealed);
        }
        let now = shared.now();
        let add = || {
            let share = share?;
            let mut given = lock(&shared.collected);
            if now - given.since >= SHARES_KEPT {
                given.shares.clear();
            }
            config.accept(&given.shares, &share)?;
            if given.shares.is_empty() {
                given.since = now;
            }
            given.shares.push(share);
            if given.shares.len() < usize::from(config.threshold) {
                return Ok(None);
            }
            // Right or wrong, these shares are used up now.
            let all = std::mem::take(&mut given.shares);
            config.open(&all).map(|(_, roots)| Some(roots))
        };
        match add() {
            Ok(Some(roots)) => self.unlock(ctx, roots, "shares"),
            Ok(None) => {
                let given = lock(&shared.collected).shares.len();
                let event = AuditEvent::new("vault.unseal_share", sv_types::Outcome::Success)
                    .detail("given", given)
                    .detail("needed", config.threshold);
                self.spool(ctx, event)
            }
            Err(e) => {
                let event = AuditEvent::new("vault.unseal_share", sv_types::Outcome::Denied)
                    .detail("why", e.code());
                self.spool(ctx, event)?;
                Err(e)
            }
        }
    }

    fn unlock(&mut self, ctx: &Context, roots: Vec<(u32, Key)>, how: &str) -> Result<()> {
        let shared = self.shared.clone();
        if shared.failed.load(Ordering::Acquire) {
            return Err(Error::Storage);
        }
        let ring = ring_of(roots)?;
        let txn = store::begin_read(&shared.db)?;
        let mut chain = Chain::load(&txn, &ring)?;
        let loaded = load(&txn, &ring)?;
        drop(txn);

        let now = shared.now();
        let txn = shared.db.begin_write()?;
        let mut rows = absorb_spool(&txn, &mut chain, now)?;
        let event = AuditEvent::new("vault.unseal", sv_types::Outcome::Success)
            .detail("how", how)
            .detail("damaged_rows", loaded.damaged.len());
        rows.push(chain.append(ctx, &event, now)?);
        for d in loaded.damaged.iter().take(100) {
            tracing::error!(row = %d, "a stored record failed its integrity check");
            let event =
                AuditEvent::new("store.damaged_row", sv_types::Outcome::Failure).detail("row", d);
            rows.push(chain.append(&Context::system("store"), &event, now)?);
        }
        chain.finish(&txn, &ring, rows, now, &shared.options, false)?;
        txn.commit()?;
        self.publish(ring, chain, loaded.cache, loaded.kv);
        Ok(())
    }

    fn publish(&mut self, ring: KeyRing, chain: Chain, cache: Cache, kv: KvMap) {
        let s = self.shared.clone();
        *wr(&s.cache) = cache;
        *wr(&s.kv) = kv;
        self.set_keys(ring, chain);
        *lock(&s.collected) = Collected::default();
    }
    /// New keys and chain, same data.
    pub fn set_keys(&mut self, ring: KeyRing, chain: Chain) {
        *wr(&self.shared.head) = Some(chain.clone());
        self.chain = Some(chain);
        self.cursor = (0, Vec::new());
        *wr(&self.shared.keys) = Some(Arc::new(ring));
    }
    fn wipe(&mut self) {
        let s = self.shared.clone();
        *wr(&s.keys) = None;
        *wr(&s.head) = None;
        *wr(&s.cache) = Cache::default();
        *wr(&s.kv) = KvMap::new();
        *lock(&s.collected) = Collected::default();
        self.chain = None;
    }
}

/// Runs vault calls on tokio's blocking pool, at most `parallel` at a time.
#[derive(Clone)]
pub struct AsyncVault {
    vault: Arc<Vault>,
    permits: Arc<tokio::sync::Semaphore>,
}
impl AsyncVault {
    /// `parallel` above `Options::queue` makes no sense; tokio's own limit is 512 blocking threads.
    pub fn new(vault: Arc<Vault>, parallel: usize) -> Self {
        Self {
            vault,
            permits: Arc::new(tokio::sync::Semaphore::new(parallel)),
        }
    }
    pub fn vault(&self) -> &Arc<Vault> {
        &self.vault
    }
    /// Seals without waiting for a place: sealing must work during a flood.
    pub async fn seal(&self, ctx: &Context) -> Result<()> {
        let (vault, ctx) = (self.vault.clone(), ctx.clone());
        tokio::task::spawn_blocking(move || vault.seal(&ctx))
            .await
            .map_err(|_| Error::Storage)?
    }
    /// `Busy` when all places are taken for more than a second. A call that started runs to its end even
    /// when the caller goes away, so its audit record is never lost.
    pub async fn call<R: Send + 'static>(
        &self,
        f: impl FnOnce(&Vault) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        let wait = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            self.permits.clone().acquire_owned(),
        );
        let permit = wait
            .await
            .map_err(|_| Error::Busy)?
            .map_err(|_| Error::Busy)?;
        let vault = self.vault.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f(&vault)
        })
        .await
        .map_err(|_| Error::Storage)?
    }
}
