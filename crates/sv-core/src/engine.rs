//! The single writer. Jobs queue up, run one after the other in one redb transaction, and are answered
//! after the commit reached the disk (group commit). Each job sees the effects of the jobs before it.
//! A job that fails leaves no change, but its audit records stay.
use crate::{
    audit::Chain,
    crypto::{KeyRing, Place},
    error::{Error, Result},
    model::*,
    seal::{RawShare, SealConfig},
    secrets::SecretRec,
    store::{self, T},
};
use redb::{Database, WriteTransaction};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError, sync_channel},
    },
    thread::JoinHandle,
    time::Duration,
};
use sv_types::{Grant, TimeMs};
use uuid::Uuid;

pub(crate) type Map<K, V> = Arc<BTreeMap<K, V>>;

/// Decrypted metadata, never values. Copies are cheap; a change copies only its own map.
#[derive(Clone, Default)]
pub(crate) struct Cache {
    pub names: Map<String, Uuid>,
    pub secrets: Map<Uuid, Arc<SecretRec>>,
    pub grants: Map<Uuid, Arc<Grant>>,
    pub approvals: Map<Uuid, Arc<ApprovalRecord>>,
}

#[derive(Clone, Copy)]
pub(crate) struct KvIndex {
    pub row: Uuid,
    pub revision: u64,
    pub expires_at: Option<TimeMs>,
}
pub(crate) type KvMap = BTreeMap<(String, String), KvIndex>;
type KvChanges = BTreeMap<(String, String), Option<KvIndex>>;

#[derive(Default)]
pub(crate) struct Collected {
    pub shares: Vec<RawShare>,
    pub since: TimeMs,
}

pub(crate) struct Shared {
    pub db: Database,
    pub options: Options,
    pub cache: RwLock<Cache>,
    pub kv: RwLock<KvMap>,
    pub keys: RwLock<Option<Arc<KeyRing>>>,
    pub config: RwLock<Option<SealConfig>>,
    pub collected: Mutex<Collected>,
    /// Last durable audit record.
    pub head: RwLock<Option<Chain>>,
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
    pub fn now(&self) -> TimeMs {
        (self.options.clock)()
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
    /// Metadata of the last commit. Fails while sealed.
    pub fn view(&self) -> Result<Cache> {
        self.ring()?;
        Ok(rd(&self.cache).clone())
    }
}

/// One job inside the running transaction.
pub(crate) struct Tx<'a> {
    pub txn: &'a WriteTransaction,
    pub shared: &'a Shared,
    pub ring: &'a KeyRing,
    pub now: TimeMs,
    pub cache: Cache,
    staged: BTreeMap<(T, Vec<u8>), Option<Vec<u8>>>,
    kv_batch: &'a KvChanges,
    kv_staged: KvChanges,
    events: Vec<(Context, AuditEvent)>,
    base_seq: u64,
}

impl Tx<'_> {
    pub fn get(&self, t: T, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match self.staged.get(&(t, key.to_vec())) {
            Some(v) => Ok(v.clone()),
            None => store::read(self.txn, t, key),
        }
    }
    pub fn put(&mut self, t: T, key: &[u8], value: Vec<u8>) {
        self.staged.insert((t, key.to_vec()), Some(value));
    }
    pub fn remove(&mut self, t: T, key: &[u8]) {
        self.staged.insert((t, key.to_vec()), None);
    }
    /// Encrypts a metadata record under its table and id.
    pub fn put_record(&mut self, t: T, id: &Uuid, record: &impl Serialize) -> Result<()> {
        let plain = serde_json::to_vec(record).map_err(|_| Error::Crypto)?;
        self.put_sealed(t, id.as_bytes(), &plain)
    }
    pub fn put_sealed(&mut self, t: T, key: &[u8], plain: &[u8]) -> Result<()> {
        let sealed = self.ring.seal_meta(place(t, key), plain)?;
        self.put(t, key, sealed);
        Ok(())
    }
    /// Refuses changes while the disk is almost full.
    pub fn writable(&self) -> Result<()> {
        if self.shared.read_only.load(Ordering::Acquire) {
            return Err(Error::ReadOnly);
        }
        Ok(())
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
type Work = Box<dyn FnOnce(Result<&mut Tx<'_>>) -> (bool, Finish) + Send>;
type Alone = Box<dyn FnOnce(&mut Engine) + Send>;
pub(crate) enum Job {
    /// May share a commit with others.
    Shared(Work),
    /// Runs alone: seal, unseal, key changes.
    Alone(Alone),
}

/// The answer leaves only through the returned receiver, after the commit.
fn wrap<R: Send + 'static>(
    f: impl FnOnce(&mut Tx<'_>) -> Result<R> + Send + 'static,
) -> (Work, Receiver<Result<R>>) {
    let (tx, rx) = sync_channel(1);
    let work: Work = Box::new(move |t| {
        let result = t.and_then(f);
        let ok = result.is_ok();
        let finish: Finish = Box::new(move |failure| {
            // The caller may be gone; then the result is dropped and wiped.
            let _ = tx.send(match failure {
                None => result,
                Some(e) => Err(e),
            });
        });
        (ok, finish)
    });
    (work, rx)
}

pub(crate) struct Engine {
    pub shared: Arc<Shared>,
    pub chain: Option<Chain>,
    /// Where the root key rotation is: table number and last key.
    pub cursor: (usize, Vec<u8>),
}

impl Engine {
    fn batch(&mut self, jobs: Vec<Work>) {
        let mut finishes = Vec::with_capacity(jobs.len());
        let failure = self.commit(jobs, &mut finishes, false).err();
        if failure == Some(Error::Storage) {
            tracing::error!("disk failure: the vault answers nothing until it is opened again");
            self.shared.failed.store(true, Ordering::Release);
        }
        for f in finishes {
            f(failure);
        }
    }

    fn commit(
        &mut self,
        jobs: Vec<Work>,
        finishes: &mut Vec<Finish>,
        checkpoint: bool,
    ) -> Result<()> {
        let shared = self.shared.clone();
        let (ring, old) = match (shared.ring(), &self.chain) {
            (Ok(r), Some(c)) => (r, c.clone()),
            (r, _) => {
                let e = r.err().unwrap_or(Error::Sealed);
                finishes.extend(jobs.into_iter().map(|j| j(Err(e)).1));
                return Ok(());
            }
        };
        let now = shared.now();
        let mut chain = old;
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
                now,
                cache: cache.clone(),
                staged: BTreeMap::new(),
                kv_batch: &kv,
                kv_staged: KvChanges::new(),
                events: Vec::new(),
                base_seq: chain.seq,
            };
            // A fault in one request must not stop the writer. Its sender is dropped: no answer.
            let Ok((ok, finish)) = catch_unwind(AssertUnwindSafe(|| job(Ok(&mut tx)))) else {
                tracing::error!("a request failed inside the writer");
                continue;
            };
            finishes.push(finish);
            let Tx {
                cache: new_cache,
                staged,
                kv_staged,
                events,
                ..
            } = tx;
            if ok {
                cache = new_cache;
                kv.extend(kv_staged);
                changed |= !staged.is_empty();
                for ((t, key), value) in staged {
                    store::write(&txn, t, &key, value.as_deref())?;
                }
            }
            for (ctx, event) in &events {
                rows.push(chain.append(ctx, event, now)?);
            }
        }
        if !changed && rows.is_empty() && !checkpoint {
            // Nothing to make durable, for example a repeated request.
            txn.abort()?;
            return Ok(());
        }
        chain.finish(&txn, &ring, rows, now, &shared.options, checkpoint)?;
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

    /// Remembers a disk failure.
    pub fn guard<R>(&self, done: Result<R>) -> Result<R> {
        if matches!(done, Err(Error::Storage)) {
            self.shared.failed.store(true, Ordering::Release);
        }
        done
    }

    /// Runs one job now, in its own commit. For work that already runs alone.
    pub fn run_now<R: Send + 'static>(
        &mut self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        let (work, answer) = wrap(f);
        self.batch(vec![work]);
        answer.recv().map_err(|_| Error::Storage)?
    }

    /// Writes a checkpoint now.
    pub fn checkpoint(&mut self) -> Result<()> {
        let done = self.commit(Vec::new(), &mut Vec::new(), true);
        self.guard(done)
    }

    fn tick(&mut self) {
        let now = self.shared.now();
        let due = |c: &Chain| c.checkpoint_due(now, &self.shared.options);
        if self.chain.as_ref().is_some_and(due) {
            // A failure is kept in `failed` and shown by every later call.
            let _ = self.checkpoint();
        }
    }

    fn run(mut self, jobs: Receiver<Job>) {
        let max = self.shared.options.max_batch.max(1);
        let mut next: Option<Job> = None;
        loop {
            let job = match next.take() {
                Some(j) => j,
                None => match jobs.recv_timeout(Duration::from_millis(500)) {
                    Ok(j) => j,
                    Err(RecvTimeoutError::Timeout) => {
                        self.tick();
                        continue;
                    }
                    Err(RecvTimeoutError::Disconnected) => return,
                },
            };
            match job {
                Job::Alone(f) => {
                    if catch_unwind(AssertUnwindSafe(|| f(&mut self))).is_err() {
                        // Half done key work: stop answering instead of guessing.
                        self.shared.failed.store(true, Ordering::Release);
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
                    self.batch(batch);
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
    pub fn start(shared: Arc<Shared>) -> Result<Self> {
        let (jobs, queue) = sync_channel(shared.options.queue.max(1));
        let engine = Engine {
            shared,
            chain: None,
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
    pub fn submit<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        let (work, answer) = wrap(f);
        let jobs = self.jobs.as_ref().ok_or(Error::Storage)?;
        jobs.try_send(Job::Shared(work)).map_err(|e| match e {
            TrySendError::Full(_) => Error::Busy,
            TrySendError::Disconnected(_) => Error::Storage,
        })?;
        answer.recv().map_err(|_| Error::Storage)?
    }
    /// Waits for a place in the queue: sealing must work during a flood.
    pub fn alone<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Engine) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        let (tx, answer) = sync_channel(1);
        let jobs = self.jobs.as_ref().ok_or(Error::Storage)?;
        jobs.send(Job::Alone(Box::new(move |e| {
            let _ = tx.send(f(e));
        })))
        .map_err(|_| Error::Storage)?;
        answer.recv().map_err(|_| Error::Storage)?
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
