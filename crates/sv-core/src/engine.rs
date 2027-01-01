//! The single writer. Jobs queue up, run one after the other in one redb transaction, and are answered
//! after the commit reached the disk (group commit). Each job sees the effects of the jobs before it.
//! A job that fails leaves no change, but its audit records stay. When the storage fails or anything
//! panics, the vault goes to a failed state: the keys are wiped and nothing answers until it is reopened.
use crate::{
    access::StoredGrant,
    audit::{Base, Chain, RowChange, Spooled},
    ceremony::Sets,
    collection::KvOff,
    crypto::{KeyRing, Place},
    error::{Error, Result},
    limits::{Counters, Newest, Room, Waiting},
    lost::{Lost, Name},
    model::*,
    seal::SealConfig,
    secrets::SecretRec,
    state::{self, State},
    store::{self, Db, T, border},
};
use redb::WriteTransaction;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError, sync_channel},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
use sv_types::{Grant, Outcome, TimeMs};
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) type Map<K, V> = Arc<BTreeMap<K, V>>;

/// Decrypted metadata, never values. Copies are cheap; a change copies only its own map.
#[derive(Clone, Default)]
pub(crate) struct Cache {
    pub names: Map<String, Uuid>,
    pub secrets: Map<Uuid, Arc<SecretRec>>,
    /// Only grants that count. What nobody confirmed after a recovery is in `off`, so no check can forget it.
    pub grants: Map<Uuid, Arc<Grant>>,
    pub off: Map<Uuid, Arc<StoredGrant>>,
    pub approvals: Map<Uuid, Arc<ApprovalRecord>>,
    /// Rows of the collection that nobody confirmed after a recovery. They are not in the index.
    pub kv_off: Map<Uuid, Arc<KvOff>>,
    /// Lasting rows that are damaged or gone.
    pub kv_lost: Arc<Lost>,
}

#[derive(Clone, Copy)]
pub(crate) struct KvIndex {
    pub row: Uuid,
    pub revision: u64,
    pub expires_at: Option<TimeMs>,
}
pub(crate) type KvMap = BTreeMap<(String, String), KvIndex>;
type KvChanges = BTreeMap<(String, String), Option<KvIndex>>;

pub(crate) struct Shared {
    pub db: Db,
    pub options: Options,
    pub cache: RwLock<Cache>,
    pub kv: RwLock<KvMap>,
    pub keys: RwLock<Option<Arc<KeyRing>>>,
    pub config: RwLock<Option<SealConfig>>,
    /// Shares given to unseal, and new shares given back.
    pub unsealing: Mutex<Sets>,
    pub confirming: Mutex<Sets>,
    /// Last durable audit record.
    pub head: RwLock<Option<Chain>>,
    pub counters: Mutex<Counters>,
    pub watch: Mutex<crate::watch::Watch>,
    pub newest: Mutex<Newest>,
    pub space: RwLock<Space>,
    pub outside_copy: RwLock<OutsideCopy>,
    pub waiting: Arc<AtomicUsize>,
    /// Changes when the keys are wiped, so that long work can stop.
    pub session: AtomicU64,
    pub read_only: AtomicBool,
    pub failed: AtomicBool,
}

// A panic while a lock is held cannot leave these values half changed: each is replaced whole.
pub(crate) fn rd<V>(l: &RwLock<V>) -> RwLockReadGuard<'_, V> {
    l.read().unwrap_or_else(PoisonError::into_inner)
}
pub(crate) fn wr<V>(l: &RwLock<V>) -> RwLockWriteGuard<'_, V> {
    l.write().unwrap_or_else(PoisonError::into_inner)
}
pub(crate) fn lock<V>(l: &Mutex<V>) -> MutexGuard<'_, V> {
    l.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    pub fn new(db: Db, options: Options, config: Option<SealConfig>) -> Self {
        Self {
            db,
            options,
            cache: RwLock::default(),
            kv: RwLock::default(),
            keys: RwLock::default(),
            config: RwLock::new(config),
            unsealing: Mutex::default(),
            confirming: Mutex::default(),
            head: RwLock::default(),
            counters: Mutex::default(),
            watch: Mutex::default(),
            newest: Mutex::default(),
            space: RwLock::default(),
            outside_copy: RwLock::default(),
            waiting: Arc::default(),
            session: AtomicU64::new(0),
            read_only: false.into(),
            failed: false.into(),
        }
    }
    /// The clock as it is, for the time of a record.
    pub fn seen(&self) -> TimeMs {
        (self.options.clock)()
    }
    /// For every decision about an end date: never before the newest time seen.
    pub fn now(&self) -> TimeMs {
        let seen = self.seen();
        lock(&self.newest).now(seen)
    }
    pub fn ring(&self) -> Result<Arc<KeyRing>> {
        if self.failed.load(Ordering::Acquire) {
            return Err(Error::Storage);
        }
        if let Some(k) = rd(&self.keys).as_ref() {
            return Ok(k.clone());
        }
        Err(match rd(&self.config).as_ref() {
            Some(_) => Error::Sealed,
            None => Error::NotInitialised,
        })
    }
    pub fn recovery(&self) -> Option<String> {
        rd(&self.head).as_ref().and_then(|c| c.recovery.clone())
    }
    /// The keys, when the stored state is proven too.
    pub fn trusted_ring(&self) -> Result<Arc<KeyRing>> {
        let ring = self.ring()?;
        match self.recovery() {
            Some(_) => Err(Error::Recovery),
            None => Ok(ring),
        }
    }
    /// Metadata of the last commit. Fails while sealed.
    pub fn view(&self) -> Result<Cache> {
        self.trusted_ring()?;
        Ok(rd(&self.cache).clone())
    }
    /// Takes keys and decrypted data away from everybody, whatever else is broken.
    pub fn wipe(&self) {
        self.session.fetch_add(1, Ordering::AcqRel);
        *wr(&self.keys) = None;
        *wr(&self.head) = None;
        *wr(&self.cache) = Cache::default();
        *wr(&self.kv) = KvMap::new();
        *lock(&self.unsealing) = Sets::default();
        *lock(&self.confirming) = Sets::default();
        *wr(&self.outside_copy) = OutsideCopy::NotCompared;
    }
    /// For work that reads the database on the thread of the caller: a panic of the storage library ends
    /// here, and the vault with it.
    pub fn guarded<R>(&self, f: impl FnOnce() -> Result<R>) -> Result<R> {
        store::caught(f).unwrap_or_else(|| {
            self.fail();
            Err(Error::Storage)
        })
    }
    /// Nothing answers any more until the file is opened again.
    pub fn fail(&self) {
        if !self.failed.swap(true, Ordering::AcqRel) {
            tracing::error!("storage failure: the vault answers nothing until it is opened again");
        }
        self.wipe();
    }
}

/// One job inside the running transaction.
pub(crate) struct Tx<'a> {
    pub txn: &'a WriteTransaction,
    pub shared: &'a Shared,
    pub ring: &'a KeyRing,
    pub state: &'a State,
    pub now: TimeMs,
    pub cache: Cache,
    pub base: Base,
    pub exported: u64,
    recovery: bool,
    staged: BTreeMap<(T, Vec<u8>), Option<Vec<u8>>>,
    /// Lasting rows changed by this job, for its audit records.
    changes: Vec<RowChange>,
    kv_batch: &'a KvChanges,
    kv_staged: KvChanges,
    events: Vec<(Context, AuditEvent)>,
    base_seq: u64,
}

impl Tx<'_> {
    /// The row as this vault wrote it last. An older one put back is an `Integrity` error.
    pub fn get(&self, t: T, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(v) = self.staged.get(&(t, key.to_vec())) {
            return Ok(v.clone());
        }
        let found = store::read(self.txn, t, key)?;
        if state::covered(t, key) {
            match &found {
                Some(v) => self.state.check(t, key, v)?,
                None => self.state.check_absent(t, key)?,
            }
        }
        Ok(found)
    }
    pub fn put(&mut self, t: T, key: &[u8], value: Vec<u8>) {
        self.staged.insert((t, key.to_vec()), Some(value));
    }
    pub fn remove(&mut self, t: T, key: &[u8]) {
        self.changes.extend(RowChange::of(t, key, None));
        self.staged.insert((t, key.to_vec()), None);
    }
    /// Encrypts a metadata record under its table and id.
    pub fn put_record(&mut self, t: T, id: &Uuid, record: &impl Serialize) -> Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(record).map_err(|_| Error::Crypto)?);
        self.put_sealed(t, id.as_bytes(), &plain)?;
        self.changes
            .extend(RowChange::of(t, id.as_bytes(), Some(plain)));
        Ok(())
    }
    /// What the next record says about a row of the collection. None: it is gone, or it does not last.
    pub fn mark(&mut self, id: Uuid, name: Option<Name>, plain: Option<Zeroizing<Vec<u8>>>) {
        let table = T::Kv;
        self.changes.push(RowChange {
            table,
            id,
            name,
            plain,
        });
    }
    pub fn put_sealed(&mut self, t: T, key: &[u8], plain: &[u8]) -> Result<()> {
        let sealed = self.ring.seal_meta(place(t, key), plain)?;
        self.put(t, key, sealed);
        Ok(())
    }
    /// Secrets, grants and approvals are closed while the stored state is not proven.
    pub fn trusted(&self) -> Result<()> {
        match self.recovery {
            true => Err(Error::Recovery),
            false => Ok(()),
        }
    }
    /// Refuses changes while the disk is almost full. Whatever takes rights away does not ask.
    pub fn writable(&self) -> Result<()> {
        self.trusted()?;
        let low = *rd(&self.shared.space) != Space::Enough;
        if low || self.shared.read_only.load(Ordering::Acquire) {
            return Err(Error::ReadOnly);
        }
        Ok(())
    }
    /// Records a refusal. Many of one actor are merged into one record.
    pub fn refused(&mut self, ctx: &Context, event: AuditEvent) {
        if self.shared.refusal(ctx, &event) {
            self.log(ctx, event);
        }
    }
    /// Adds an audit record. It is kept also when the job fails. Returns its number.
    pub fn log(&mut self, ctx: &Context, event: AuditEvent) -> u64 {
        self.events.push((ctx.clone(), event));
        self.base_seq + self.events.len() as u64
    }
    pub fn kv_index(&self, id: &(String, String)) -> Option<KvIndex> {
        self.kv_staged
            .get(id)
            .or_else(|| self.kv_batch.get(id))
            .copied()
            .unwrap_or_else(|| rd(&self.shared.kv).get(id).copied())
    }
    pub fn set_kv_index(&mut self, id: (String, String), index: Option<KvIndex>) {
        self.kv_staged.insert(id, index);
    }
}

pub(crate) fn place(t: T, key: &[u8]) -> Place<'_> {
    Place {
        table: t.name(),
        id: key,
        version: 0,
    }
}

type Finish = Box<dyn FnOnce(Option<Error>) + Send>;
type Run = Box<dyn FnOnce(Result<&mut Tx<'_>>) -> (Option<Error>, Finish) + Send>;
pub(crate) struct Work {
    /// Runs on a full disk too.
    urgent: bool,
    run: Run,
}
impl Work {
    fn refuse(self, why: Error) -> Finish {
        (self.run)(Err(why)).1
    }
}
type Alone = Box<dyn FnOnce(&mut Engine) + Send>;
pub(crate) enum Job {
    /// May share a commit with others.
    Shared(Work),
    /// Runs alone: seal, unseal, key changes.
    Alone(Alone),
}

/// The answer leaves only through the returned receiver, after the commit.
fn wrap<R: Send + 'static>(
    urgent: bool,
    waiting: Option<Waiting>,
    f: impl FnOnce(&mut Tx<'_>) -> Result<R> + Send + 'static,
) -> (Work, Receiver<Result<R>>) {
    let (tx, rx) = sync_channel(1);
    let run: Run = Box::new(move |t| {
        let result = t.and_then(f);
        let error = result.as_ref().err().copied();
        let finish: Finish = Box::new(move |failure| {
            // Before the answer: whoever has it may send the same number of bytes again.
            drop(waiting);
            // The caller may be gone; then the result is dropped and wiped.
            let _ = tx.send(failure.map_or(result, Err));
        });
        (error, finish)
    });
    (Work { urgent, run }, rx)
}

/// What a commit may do on a full disk.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Need {
    /// Can wait: only with the room that is there, never with the reserve.
    Later,
    /// Gives up the reserve, and is refused when that does not help.
    Now,
    /// The record of a seal: the keys go after it anyway, so it is tried also without room.
    Last,
}

fn log_all(tx: &mut Tx<'_>, events: Vec<(Context, AuditEvent)>) -> Result<()> {
    for (ctx, event) in events {
        tx.log(&ctx, event);
    }
    Ok(())
}

pub(crate) struct Engine {
    pub shared: Arc<Shared>,
    pub chain: Option<Chain>,
    pub state: Option<State>,
    pub spooled: Spooled,
    pub room: Room,
    /// Room on the disk as it was recorded last.
    space_told: Space,
    /// Where the root key rotation is: table number and last key.
    pub cursor: (usize, Vec<u8>),
}

impl Engine {
    pub fn wipe(&mut self) {
        self.chain = None;
        self.state = None;
        self.shared.wipe();
    }
    pub fn fail(&mut self) {
        self.shared.fail();
        self.wipe();
    }

    /// Before every write. An error means that nothing was written and nothing is lost.
    pub fn make_room(&mut self) -> Result<()> {
        self.room_for(Need::Now)
    }
    fn room_for(&mut self, need: Need) -> Result<()> {
        self.look_at_space();
        match self.full() && !self.room.make_room(need != Need::Later) && need != Need::Last {
            true => Err(Error::DiskFull),
            false => Ok(()),
        }
    }
    fn full(&self) -> bool {
        *rd(&self.shared.space) == Space::Full
    }

    fn batch(&mut self, mut jobs: Vec<Work>, need: Need) {
        let mut finishes = Vec::with_capacity(jobs.len());
        self.look_at_space();
        // Without keys nothing is written, and `commit` says so.
        if self.full() && self.chain.is_some() {
            // Refused before anything is written, and the reserve stays for the work that frees space.
            let (urgent, others): (Vec<_>, Vec<_>) = jobs.into_iter().partition(|j| j.urgent);
            finishes.extend(others.into_iter().map(|j| j.refuse(Error::DiskFull)));
            jobs = urgent;
            if !jobs.is_empty() && self.room_for(need).is_err() {
                finishes.extend(jobs.drain(..).map(|j| j.refuse(Error::DiskFull)));
            }
        }
        let done = border(|| self.commit(jobs, &mut finishes, false));
        let failed = self.shared.failed.load(Ordering::Acquire);
        if done.is_err() || (failed && self.chain.is_some()) {
            // Also when somebody else gave up on this thread while it waited for the disk.
            self.fail();
        }
        let failure = done.err().map(Error::of_storage);
        for f in finishes {
            f(failure);
        }
    }

    /// An error means: the vault must fail.
    fn commit(
        &mut self,
        jobs: Vec<Work>,
        finishes: &mut Vec<Finish>,
        checkpoint: bool,
    ) -> Result<()> {
        let shared = self.shared.clone();
        let (ring, mut chain, state) = match (shared.ring(), &self.chain, &mut self.state) {
            (Ok(r), Some(c), Some(s)) => (r, c.clone(), s),
            (r, ..) => {
                let e = r.err().unwrap_or(Error::Sealed);
                finishes.extend(jobs.into_iter().map(|j| j.refuse(e)));
                return Ok(());
            }
        };
        if jobs.is_empty() && !checkpoint {
            return Ok(());
        }
        let (now, seen) = (shared.now(), shared.seen());
        let mut cache = rd(&shared.cache).clone();
        let mut kv = KvChanges::new();
        let txn = shared.db.begin_write()?;
        let mut rows = Vec::new();
        let mut changed = false;
        for job in jobs {
            let mut tx = Tx {
                txn: &txn,
                shared: &shared,
                ring: &ring,
                state,
                now,
                cache: cache.clone(),
                base: chain.base,
                exported: chain.exported,
                recovery: chain.recovery.is_some(),
                staged: BTreeMap::new(),
                changes: Vec::new(),
                kv_batch: &kv,
                kv_staged: KvChanges::new(),
                events: Vec::new(),
                base_seq: chain.seq,
            };
            let (error, finish) = (job.run)(Ok(&mut tx));
            finishes.push(finish);
            let Tx {
                cache: new_cache,
                base,
                exported,
                staged,
                mut changes,
                kv_staged,
                events,
                ..
            } = tx;
            match error {
                None => {
                    cache = new_cache;
                    kv.extend(kv_staged);
                    changed |=
                        !staged.is_empty() || (base, exported) != (chain.base, chain.exported);
                    (chain.base, chain.exported) = (base, exported);
                    for ((t, key), value) in staged {
                        state.put(&txn, t, &key, value.as_deref())?;
                    }
                }
                // The pages under this request cannot be read or written: nothing here is safe to go on
                // with. A refusal for want of room was made before, so `DiskFull` comes from the disk.
                Some(e @ (Error::Storage | Error::DiskFull)) => return Err(e),
                Some(_) => changes.clear(),
            }
            rows.extend(chain.append_changes(events, changes, seen)?);
        }
        if !changed && rows.is_empty() && !checkpoint {
            // Nothing to make durable.
            txn.abort()?;
            return Ok(());
        }
        let due = checkpoint || chain.checkpoint_due(now, &shared.options);
        chain.finish(&txn, &ring, state, rows, now, due)?;
        txn.commit()?;
        *wr(&shared.cache) = cache;
        let mut index = wr(&shared.kv);
        for (id, change) in kv {
            match change {
                Some(i) => index.insert(id, i),
                None => index.remove(&id),
            };
        }
        drop(index);
        *wr(&shared.head) = Some(chain.clone());
        self.chain = Some(chain);
        Ok(())
    }

    /// One transaction of key work. Chain and state tree are changed in place, so an error half way
    /// ends in the failed state: what can be refused must be refused before. Want of room is refused here.
    pub fn transact<R>(
        &mut self,
        f: impl FnOnce(&mut Self, &WriteTransaction) -> Result<R>,
    ) -> Result<R> {
        self.make_room()?;
        let shared = self.shared.clone();
        let done = border(|| {
            let txn = shared.db.begin_write()?;
            let out = f(self, &txn)?;
            txn.commit()?;
            Ok(out)
        });
        if done.is_err() {
            self.fail();
        }
        done.map_err(Error::of_storage)
    }

    /// Reads for key work. Only a fault of the storage ends in the failed state.
    pub fn reading<R>(&mut self, f: impl FnOnce(&redb::ReadTransaction) -> Result<R>) -> Result<R> {
        let done = border(|| f(&store::begin_read(&self.shared.db)?));
        if matches!(done, Err(Error::Storage | Error::DiskFull)) {
            self.fail();
        }
        done
    }

    /// Runs one job now, in its own commit. For work that already runs alone.
    pub fn run_now<R: Send + 'static>(
        &mut self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        self.run_with(Need::Now, f)
    }
    pub(crate) fn run_with<R: Send + 'static>(
        &mut self,
        need: Need,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        let (work, answer) = wrap(true, None, f);
        self.batch(vec![work], need);
        answer.recv().map_err(|_| Error::Storage)?
    }

    /// The record of a seal, with everything that waits for a record, in one commit. The caller wipes the
    /// keys whatever comes back.
    pub fn last_record(&mut self, ctx: Context, event: AuditEvent) -> Result<()> {
        self.look_at_space();
        let mut events = self.waiting(true);
        events.push((ctx, event));
        self.run_with(Need::Last, |tx| log_all(tx, events))
    }

    /// Writes a checkpoint now. It never costs the reserve.
    pub fn checkpoint(&mut self) -> Result<()> {
        self.room_for(Need::Later)?;
        let done = border(|| self.commit(Vec::new(), &mut Vec::new(), true));
        if done.is_err() {
            self.fail();
        }
        done
    }

    fn look_at_space(&mut self) {
        let space = self.room.look();
        if *rd(&self.shared.space) != space {
            *wr(&self.shared.space) = space;
        }
    }

    /// Records merged refusals and a change of the free space, and signs what waited long enough.
    fn tick(&mut self) {
        let room = self.room_for(Need::Later);
        if self.chain.is_none() || self.shared.failed.load(Ordering::Acquire) || room.is_err() {
            // Nothing here is lost when it waits for room.
            return;
        }
        let events = self.waiting(false);
        if !events.is_empty() {
            // A failure is kept in `failed` and shown by every later call.
            let _ = self.run_with(Need::Later, |tx| log_all(tx, events));
        }
        let now = self.shared.now();
        let due = |c: &Chain| c.checkpoint_due(now, &self.shared.options);
        if self.chain.as_ref().is_some_and(due) {
            // As above.
            let _ = self.checkpoint();
        }
    }
    /// Merged refusals and a change of the free space, for one commit.
    fn waiting(&mut self, all: bool) -> Vec<(Context, AuditEvent)> {
        let now = self.shared.now();
        let mut events = lock(&self.shared.counters).merged(now, all);
        let space = *rd(&self.shared.space);
        if space != self.space_told {
            self.space_told = space;
            let outcome = match space {
                Space::Enough => Outcome::Success,
                _ => Outcome::Failure,
            };
            let event =
                AuditEvent::new("store.space", outcome).detail("space", format!("{space:?}"));
            events.push((Context::system("store"), event));
        }
        events
    }

    fn run(mut self, jobs: Receiver<Job>) {
        const PAUSE: Duration = Duration::from_millis(500);
        let max = self.shared.options.max_batch.max(1);
        let mut next: Option<Job> = None;
        let mut ticked = Instant::now();
        loop {
            // Also under load: a flood must not hold back signatures and merged records.
            if ticked.elapsed() >= PAUSE {
                self.tick();
                ticked = Instant::now();
            }
            let job = match next.take() {
                Some(j) => j,
                None => match jobs.recv_timeout(PAUSE) {
                    Ok(j) => j,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => return,
                },
            };
            match job {
                Job::Alone(f) => {
                    let done = border(|| {
                        f(&mut self);
                        Ok(())
                    });
                    if done.is_err() {
                        self.fail();
                    }
                }
                Job::Shared(first) => {
                    let mut batch = vec![first];
                    while batch.len() < max {
                        match jobs.try_recv() {
                            Ok(Job::Shared(w)) => batch.push(w),
                            Ok(alone) => {
                                next = Some(alone);
                                break;
                            }
                            Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
                        }
                    }
                    self.batch(batch, Need::Now);
                }
            }
        }
    }
}

/// Handle to the writer thread. Dropping it ends the thread and closes the file.
pub(crate) struct Writer {
    jobs: Option<SyncSender<Job>>,
    thread: Option<JoinHandle<()>>,
}
impl Writer {
    pub fn start(shared: Arc<Shared>, room: Room) -> Result<Self> {
        let (jobs, queue) = sync_channel(shared.options.queue.max(1));
        let engine = Engine {
            shared,
            chain: None,
            state: None,
            spooled: Spooled::default(),
            room,
            space_told: Space::Enough,
            cursor: (0, Vec::new()),
        };
        let thread = std::thread::Builder::new()
            .name("sv-writer".into())
            .spawn(move || engine.run(queue))?;
        Ok(Self {
            jobs: Some(jobs),
            thread: Some(thread),
        })
    }
    fn queue(&self) -> Result<&SyncSender<Job>> {
        self.jobs.as_ref().ok_or(Error::Storage)
    }
    fn send<R: Send + 'static>(
        &self,
        urgent: bool,
        waiting: Option<Waiting>,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        let (work, answer) = wrap(urgent, waiting, f);
        let sent = self.queue()?.try_send(Job::Shared(work));
        sent.map_err(|e| match e {
            TrySendError::Full(_) => Error::Busy,
            TrySendError::Disconnected(_) => Error::Storage,
        })?;
        answer.recv().map_err(|_| Error::Storage)?
    }
    pub fn submit<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        self.send(false, None, f)
    }
    /// For work that frees space or takes rights away: it runs on a full disk too.
    pub fn submit_urgent<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        self.send(true, None, f)
    }
    pub fn submit_if<R: Send + 'static>(
        &self,
        urgent: bool,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        self.send(urgent, None, f)
    }
    /// For work that carries `size` bytes from outside. The bytes that wait are limited too.
    pub fn submit_sized<R: Send + 'static>(
        &self,
        shared: &Shared,
        size: usize,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        let waiting = Waiting::take(&shared.waiting, size, shared.options.queue_bytes)?;
        self.send(false, Some(waiting), f)
    }
    /// Waits for a place in the queue. Refused on a full disk, before anything is written.
    pub fn alone<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Engine) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        self.alone_urgent(move |e| {
            e.look_at_space();
            match e.full() {
                true => Err(Error::DiskFull),
                false => f(e),
            }
        })
    }
    /// For the way out of a full disk. Whatever it writes must ask for room first.
    pub fn alone_urgent<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Engine) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        let (tx, answer) = sync_channel(1);
        let job = Job::Alone(Box::new(move |e| {
            let _ = tx.send(f(e));
        }));
        self.queue()?.send(job).map_err(|_| Error::Storage)?;
        answer.recv().map_err(|_| Error::Storage)?
    }
    /// The same, but gives up after `limit`: None when the thread did not answer.
    pub fn alone_within<R: Send + 'static>(
        &self,
        limit: Duration,
        f: impl FnOnce(&mut Engine) -> R + Send + 'static,
    ) -> Option<R> {
        let start = Instant::now();
        let (tx, answer) = sync_channel(1);
        let mut job = Job::Alone(Box::new(move |e| {
            let _ = tx.send(f(e));
        }));
        let queue = self.queue().ok()?;
        while let Err(e) = queue.try_send(job) {
            job = match e {
                TrySendError::Full(j) if start.elapsed() < limit => j,
                _ => return None,
            };
            std::thread::sleep(Duration::from_millis(2));
        }
        answer
            .recv_timeout(limit.saturating_sub(start.elapsed()))
            .ok()
    }
}
impl Drop for Writer {
    fn drop(&mut self) {
        drop(self.jobs.take());
        if let Some(t) = self.thread.take() {
            // A panic of the thread was already reported by the panic hook.
            let _ = t.join();
        }
    }
}
