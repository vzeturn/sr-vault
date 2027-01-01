//! Opening, first setup, sealing and unsealing. The other parts of the API are in their own modules.
use crate::{
    audit::{AuditEpoch, Chain, absorb_spool},
    crypto::{Key, SecretBytes, root_check, unhex},
    engine::{Cache, Engine, KvMap, Shared, Writer, lock, rd, wr},
    error::{Error, Result},
    limits::Room,
    model::*,
    seal::{self, RawShare, SealConfig},
    state::State,
    store::{self, Db, T, border, row},
    unlock::ring_of,
};
use redb::ReadableTableMetadata;
use std::{
    path::Path,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use uuid::Uuid;

/// Sealing waits this long for the audit record. Then the keys go without it.
const SEAL_WAIT: Duration = Duration::from_secs(10);

/// The open database with its writer thread. Dropping it wipes the keys and closes the file.
pub struct Vault {
    // Order matters: the writer ends before the file is closed.
    pub(crate) writer: Writer,
    pub(crate) shared: Arc<Shared>,
}

impl Vault {
    /// Opens or creates the file (mode 0600). A second open of the same file fails. An existing file is
    /// only read, so this works on a full disk.
    pub fn open(path: &Path, options: Options) -> Result<Self> {
        let mut room = Room::new(&options, Some(path));
        room.before_open();
        Self::start(border(|| store::open_file(path))?, options, room)
    }

    /// For special storage and for tests that inject disk failures.
    pub fn from_database(db: redb::Database, options: Options) -> Result<Self> {
        let room = Room::new(&options, None);
        Self::start(db, options, room)
    }

    fn start(db: redb::Database, options: Options, room: Room) -> Result<Self> {
        let db = Db::new(db);
        let config = border(|| {
            store::prepare(&db)?;
            store::fetch(&store::begin_read(&db)?, T::Meta, row::SEAL)
        })?;
        let config = config.map(|v| serde_json::from_slice(&v).map_err(|_| Error::Integrity));
        let shared = Arc::new(Shared::new(db, options, config.transpose()?));
        Ok(Self {
            writer: Writer::start(shared.clone(), room)?,
            shared,
        })
    }

    /// While sealed `shares_given` counts the fullest set of shares for the unseal, afterwards the fullest
    /// set of new shares given back.
    pub fn status(&self) -> SealStatus {
        self.status_for(None)
    }
    pub(crate) fn status_for(&self, ctx: Option<&Context>) -> SealStatus {
        let s = &self.shared;
        let config = rd(&s.config).clone();
        let c = config.as_ref();
        let pending = c.and_then(|c| c.pending.as_deref());
        let now = s.now();
        let sealed = rd(&s.keys).is_none();
        let (sets, needed) = match sealed {
            true => (&s.unsealing, c),
            false => (&s.confirming, pending.or(c)),
        };
        SealStatus {
            initialised: c.is_some(),
            sealed,
            shares_needed: needed.map_or(0, |c| c.threshold),
            shares_given: lock(sets).given(ctx, now),
            auto_unseal: c.is_some_and(SealConfig::auto),
            root_rotation: c.is_some_and(|c| c.roots.len() > 1),
            failed: s.failed.load(Ordering::Acquire),
            shares_confirmed: c.is_some_and(|c| c.confirmed),
            new_shares_waiting: pending.is_some(),
            recovery: s.recovery(),
            space: *rd(&s.space),
            outside_copy: *rd(&s.outside_copy),
            clock_behind_ms: (now - s.seen()).max(0),
        }
    }

    /// First setup. The vault is unsealed afterwards. The shares exist only in this answer, so nothing
    /// secret can be stored before enough of them came back through `confirm_share` (or opened the vault
    /// after a restart). Until then `init` may be called again and starts from nothing.
    /// Next step of the server: `put_grant` for the first owner, with `Context::system`.
    pub fn init(&self, ctx: &Context, options: ShareOptions) -> Result<Vec<Share>> {
        seal::check_options(options)?;
        let ctx = ctx.clone();
        self.writer.alone(move |e| e.init(&ctx, options))
    }

    /// Gives one share. Unseals when enough are given. Shares are collected per `Context::session_id`
    /// (none is one set of its own), so a forged share spoils only its own set: holders at different
    /// places must work under one session id. After `WrongShares` this set must be given again. Half
    /// given sets are forgotten after 15 minutes. The answer counts the shares of this set.
    pub fn unseal_share(&self, ctx: &Context, share: &str) -> Result<SealStatus> {
        let share = RawShare::parse(share);
        let c = ctx.clone();
        self.writer
            .alone_urgent(move |e| e.unseal_share(&c, share))?;
        Ok(self.status_for(Some(ctx)))
    }

    /// Unseals with the machine bound key. On failure the shares still work.
    pub fn unseal_auto(&self, ctx: &Context, auto: &dyn AutoUnseal) -> Result<()> {
        let config = rd(&self.shared.config).clone();
        let config = config.ok_or(Error::NotInitialised)?;
        let open = |r: &seal::WrappedRoot| {
            let blob = unhex(r.by_auto.as_ref().ok_or(Error::AutoUnseal)?)?;
            let root = auto.unseal(&blob).map_err(|_| Error::AutoUnseal)?;
            let root = Key::from_slice(root.expose()).map_err(|_| Error::AutoUnseal)?;
            let check =
                SecretBytes::new(root_check(&root, &config.vault_id, r.epoch)?.into_bytes());
            match check == SecretBytes::new(r.check.clone().into_bytes()) {
                true => Ok((r.epoch, root)),
                false => Err(Error::AutoUnseal),
            }
        };
        let roots: Result<Vec<_>> = config.roots.iter().map(open).collect();
        let ctx = ctx.clone();
        self.writer.alone_urgent(move |e| {
            if e.chain.is_some() {
                return Err(Error::AlreadyUnsealed);
            }
            e.make_room()?;
            // Data that does not open means that the machine gave back a wrong key.
            let done = roots.and_then(|r| e.unlock(&ctx, r, false));
            let done = done.map_err(|e| match e {
                Error::Integrity => Error::AutoUnseal,
                e => e,
            });
            if let Err(why) = done {
                let event = AuditEvent::new("vault.unseal", sv_types::Outcome::Failure)
                    .detail("how", "auto")
                    .detail("why", why.code());
                e.spool(&ctx, event)?;
            }
            done
        })
    }

    /// Wipes the keys, whatever else is broken: also when the audit record cannot be written (`DiskFull` when
    /// the disk has no room for it, otherwise `Storage`) or the disk does not answer for 10 seconds
    /// (`Storage`). After these errors the keys are gone and the vault must be opened again.
    /// Not checked against roles: use `authorize` first for people.
    pub fn seal(&self, ctx: &Context) -> Result<()> {
        let ctx = ctx.clone();
        let done = self.writer.alone_within(SEAL_WAIT, move |e| {
            let event = AuditEvent::new("vault.seal", sv_types::Outcome::Success);
            let logged = e.last_record(ctx, event);
            e.watch_last();
            e.wipe();
            logged
        });
        done.unwrap_or_else(|| {
            self.shared.fail();
            Err(Error::Storage)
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

impl Engine {
    fn init(&mut self, ctx: &Context, options: ShareOptions) -> Result<Vec<Share>> {
        let shared = self.shared.clone();
        if shared.failed.load(Ordering::Acquire) {
            return Err(Error::Storage);
        }
        if rd(&shared.config).as_ref().is_some_and(|c| c.confirmed) {
            return Err(Error::AlreadyInitialised);
        }
        // Before the shares are confirmed no secret can be stored. If there is one, the seal record lies.
        let (dropped, secrets) = self.reading(|txn| {
            Ok((
                txn.open_table(T::Audit.def())?.len()?,
                txn.open_table(T::Secrets.def())?.len()?,
            ))
        })?;
        if secrets > 0 {
            return Err(Error::AlreadyInitialised);
        }
        let root = Key::random()?;
        let id = Uuid::new_v4().to_string();
        let (config, shares) = seal::new_config(id, options, &[(1, &root, None)])?;
        let ring = ring_of(vec![(1, root)])?;
        let (now, seen) = (shared.now(), shared.seen());
        let mut chain = Chain::new(vec![AuditEpoch::new(1, 1, &ring.current.audit)?], now);
        let mut state = State::new(&ring.current.state);
        let json = serde_json::to_vec(&config).map_err(|_| Error::Crypto)?;
        let mut event = AuditEvent::new("vault.init", sv_types::Outcome::Success)
            .detail("shares", options.shares)
            .detail("threshold", options.threshold);
        if dropped > 0 {
            event = event.detail("dropped_records", dropped);
        }
        let (chain, state) = self.transact(|_, txn| {
            for t in T::ALL {
                // The spool goes into the new chain.
                let stays = |k: &[u8]| k == row::SCHEMA || k == row::SPOOL_DROPPED;
                if t != T::Spool {
                    txn.open_table(t.def())?
                        .retain(|k, _| t == T::Meta && stays(k))?;
                }
            }
            state.put(txn, T::Meta, row::SEAL, Some(&json))?;
            chain.write_epochs(txn, &ring, &mut state)?;
            let mut rows = absorb_spool(txn, &mut chain, seen)?;
            rows.push(chain.append(ctx, &event, seen)?);
            let due = chain.checkpoint_due(now, &shared.options);
            chain.finish(txn, &ring, &mut state, rows, now, due)?;
            Ok((chain, state))
        })?;
        *wr(&shared.config) = Some(config);
        self.publish(ring, chain, state, Cache::default(), KvMap::new());
        Ok(shares)
    }

    fn unseal_share(&mut self, ctx: &Context, share: Result<RawShare>) -> Result<()> {
        let shared = self.shared.clone();
        let config = rd(&shared.config).clone();
        let config = config.ok_or(Error::NotInitialised)?;
        if self.chain.is_some() {
            return Err(Error::AlreadyUnsealed);
        }
        // Before the share is counted, so that it can be given again.
        self.make_room()?;
        let now = shared.now();
        let add = || {
            let all = lock(&shared.unsealing).add(ctx, now, &config, share?)?;
            all.map(|all| config.open(&all)).transpose()
        };
        let event = |outcome| AuditEvent::new("vault.unseal_share", outcome);
        match add() {
            Ok(Some((_, roots))) => self.unlock(ctx, roots, true),
            Ok(None) => {
                let given = lock(&shared.unsealing).given(Some(ctx), now);
                let event = event(sv_types::Outcome::Success)
                    .detail("given", given)
                    .detail("needed", config.threshold);
                self.spool(ctx, event)
            }
            Err(e) => {
                let event = event(sv_types::Outcome::Denied).detail("why", e.code());
                self.spool(ctx, event)?;
                Err(e)
            }
        }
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
