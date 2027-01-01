//! Limits that keep one caller from filling the disk, the memory or the audit chain, and the clock that
//! never goes back.
use crate::{
    engine::{Shared, lock},
    error::{Error, Result},
    model::*,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use sv_types::*;

/// Refusals of one actor that get a record of their own in one window; the others become one record.
const SINGLE: u64 = 20;
const WINDOW: i64 = 60_000;
/// Different targets that the record of merged refusals names, and the length of each name.
const NAMED: usize = 20;
const NAME: usize = 120;
/// Wrong uses of a request token in one window. Above it the actor is refused without looking.
const CONFLICTS: u64 = 10;
const CONFLICT_WINDOW: i64 = 600_000;
/// Actors that are counted apart. More of them share one count.
const MAX_ACTORS: usize = 10_000;

type Who = (ActorKind, String);
struct Count {
    since: TimeMs,
    n: u64,
    last: Context,
    /// What the merged refusals were about, up to `NAMED` different ones.
    targets: BTreeSet<String>,
    more: bool,
}
#[derive(Default)]
pub(crate) struct Counters {
    refusals: BTreeMap<Who, Count>,
    conflicts: BTreeMap<Who, (TimeMs, u64)>,
}
fn who<V>(map: &BTreeMap<Who, V>, ctx: &Context) -> Who {
    let who = (ctx.actor.kind, ctx.actor.id.clone());
    match map.contains_key(&who) || map.len() < MAX_ACTORS {
        true => who,
        false => (ctx.actor.kind, String::new()),
    }
}
impl Counters {
    /// True when this refusal gets its own record.
    pub fn refusal(&mut self, ctx: &Context, event: &AuditEvent, now: TimeMs) -> bool {
        let who = who(&self.refusals, ctx);
        let c = self.refusals.entry(who).or_insert_with(|| Count {
            since: now,
            n: 0,
            last: ctx.clone(),
            targets: BTreeSet::new(),
            more: false,
        });
        c.n += 1;
        c.last = ctx.clone();
        if c.n <= SINGLE {
            return true;
        }
        let target = event.target_id.as_ref().or(event.target_name.as_ref());
        let what = target.map_or("-", String::as_str);
        let what: String = format!("{} {what}", event.action)
            .chars()
            .take(NAME)
            .collect();
        match c.targets.len() < NAMED || c.targets.contains(&what) {
            true => drop(c.targets.insert(what)),
            false => c.more = true,
        }
        false
    }
    /// One record for the merged refusals of each window that is over, or of all.
    pub fn merged(&mut self, now: TimeMs, all: bool) -> Vec<(Context, AuditEvent)> {
        let mut out = Vec::new();
        self.refusals.retain(|_, c| {
            if !all && now - c.since < WINDOW {
                return true;
            }
            if c.n > SINGLE {
                let e = AuditEvent::new("access.refused", Outcome::Denied)
                    .detail("merged", c.n - SINGLE)
                    .detail("since", c.since)
                    .detail("more_targets", c.more)
                    .list("targets", &c.targets.iter().collect::<Vec<_>>());
                out.push((c.last.clone(), e));
            }
            false
        });
        self.conflicts
            .retain(|_, (since, _)| now - *since < CONFLICT_WINDOW);
        out
    }
    pub fn blocked(&self, ctx: &Context, now: TimeMs) -> bool {
        self.conflicts
            .get(&who(&self.conflicts, ctx))
            .is_some_and(|(since, n)| *n >= CONFLICTS && now - since < CONFLICT_WINDOW)
    }
    pub fn conflict(&mut self, ctx: &Context, now: TimeMs) {
        let who = who(&self.conflicts, ctx);
        let c = self.conflicts.entry(who).or_insert((now, 0));
        if now - c.0 >= CONFLICT_WINDOW {
            *c = (now, 0);
        }
        c.1 += 1;
    }
}

/// End dates look at the newest time seen, also over a restart. A clock that is set back makes nothing
/// valid again; the time then goes on from the newest one.
#[derive(Default)]
pub(crate) struct Newest {
    latest: TimeMs,
    behind: Option<(Instant, TimeMs)>,
}
impl Newest {
    pub fn now(&mut self, clock: TimeMs) -> TimeMs {
        if clock >= self.latest {
            (self.latest, self.behind) = (clock, None);
            return clock;
        }
        let (since, from) = *self.behind.get_or_insert((Instant::now(), self.latest));
        let passed = i64::try_from(since.elapsed().as_millis()).unwrap_or(i64::MAX);
        self.latest = self.latest.max(from.saturating_add(passed));
        self.latest
    }
    pub fn at_least(&mut self, t: TimeMs) {
        self.latest = self.latest.max(t);
    }
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Bytes that wait for the disk. Counted until the job is done.
pub(crate) struct Waiting(Arc<AtomicUsize>, usize);
impl Waiting {
    pub fn take(all: &Arc<AtomicUsize>, size: usize, limit: usize) -> Result<Self> {
        let old = all.fetch_add(size, Ordering::AcqRel);
        let this = Self(all.clone(), size);
        match size > 0 && old.saturating_add(size) > limit {
            true => Err(Error::Busy),
            false => Ok(this),
        }
    }
}
impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::AcqRel);
    }
}

/// A backup, export or verification: ends with the seal and after a time limit.
pub(crate) struct LongJob<'a> {
    shared: &'a Shared,
    session: u64,
    start: Instant,
    stop: Option<&'a (dyn Fn() -> bool + Sync)>,
}
impl Shared {
    /// Take it before the keys.
    pub fn long_job(&self) -> LongJob<'_> {
        LongJob {
            shared: self,
            session: self.session.load(Ordering::Acquire),
            start: Instant::now(),
            stop: None,
        }
    }
    /// True when this refusal gets its own record.
    pub fn refusal(&self, ctx: &Context, event: &AuditEvent) -> bool {
        let now = self.now();
        lock(&self.counters).refusal(ctx, event, now)
    }
}
impl<'a> LongJob<'a> {
    /// Also ends when `stop` says so: the work is on a copy, and another vault is sealed.
    pub fn stopped_by(mut self, stop: &'a (dyn Fn() -> bool + Sync)) -> Self {
        self.stop = Some(stop);
        self
    }

    pub fn check(&self) -> Result<()> {
        if self.stop.is_some_and(|stop| stop()) {
            return Err(Error::Sealed);
        }
        if self.shared.session.load(Ordering::Acquire) != self.session {
            return Err(Error::Sealed);
        }
        if self.start.elapsed() > Duration::from_millis(self.shared.options.long_job_ms) {
            return Err(Error::Conflict("the time limit is over"));
        }
        Ok(())
    }
}

/// The file system may need this long to give back the room of a removed file.
const GIVEN_BACK: Duration = Duration::from_secs(3);

/// Watches the free space. The reserve file holds real blocks; giving it up makes room for the audit
/// records of the last work and for the next unseal, export and prune. It is given up only right before
/// a write that needs it: room that is only free can be taken by anything else on the machine.
pub(crate) struct Room {
    size: u64,
    free: Option<FreeSpace>,
    reserve: Option<PathBuf>,
    there: bool,
    tried: Option<Instant>,
    pub last: Space,
}
impl Room {
    pub fn new(options: &Options, db: Option<&Path>) -> Self {
        let reserve = db.map(|p| {
            let mut name = p.as_os_str().to_owned();
            name.push(".reserve");
            PathBuf::from(name)
        });
        let there = reserve.as_ref().is_none_or(|r| {
            // A half written one, left by a crash, is not a reserve.
            r.metadata().is_ok_and(|m| m.len() >= options.reserve_bytes)
        });
        let free = options.free_space.clone().or_else(|| {
            let dir = db?.parent()?.to_owned();
            Some(Arc::new(move || disk_free(&dir)) as FreeSpace)
        });
        Self {
            size: options.reserve_bytes,
            free,
            reserve,
            there,
            tried: None,
            last: Space::Enough,
        }
    }
    /// Before the database is opened: a full disk gets its reserve back. Writes nothing.
    pub fn before_open(&mut self) {
        self.make_room(true);
    }
    /// Before a write: is there room for it? On a full disk only with the reserve (`spend`) or with what is
    /// left after it.
    pub fn make_room(&mut self, spend: bool) -> bool {
        if self.size == 0 || self.free() >= self.size / 4 {
            return true;
        }
        if spend {
            self.give_up();
        }
        self.free() >= self.size / 16
    }
    fn free(&self) -> u64 {
        self.free.as_ref().map_or(u64::MAX, |f| f())
    }
    fn give_up(&mut self) {
        // Also a half written one takes room.
        let Some(file) = self.reserve.as_ref().filter(|f| f.exists()) else {
            self.there &= self.reserve.is_none();
            return;
        };
        if let Err(e) = std::fs::remove_file(file) {
            // It still holds its room, so the next write that needs it tries again.
            tracing::error!(error = %e, "the reserve file cannot be removed");
            return;
        }
        self.there = false;
        tracing::error!("the disk is full: the reserve is used now");
        // Some file systems give blocks back only after the removal is durable, or a little later.
        // The failure is logged where it is made; the free space decides.
        let _ = crate::store::sync_dir(file);
        let start = Instant::now();
        while self.free() < self.size / 4 && start.elapsed() < GIVEN_BACK {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    /// Measures only. Writes a new reserve when there is much room again.
    pub fn look(&mut self) -> Space {
        if self.size == 0 {
            return Space::Enough;
        }
        let mut free = self.free();
        let again = self
            .tried
            .is_none_or(|t| t.elapsed() > Duration::from_secs(60));
        if !self.there && free >= self.size.saturating_mul(3) && again {
            self.tried = Some(Instant::now());
            match self.make() {
                Ok(()) => self.there = true,
                Err(e) => tracing::error!(error = %e, "the reserve file cannot be written"),
            }
            free = self.free();
        }
        self.last = match free {
            f if f < self.size / 4 => Space::Full,
            f if f < self.size || !self.there => Space::Low,
            _ => Space::Enough,
        };
        self.last
    }
    /// Random bytes, so that no file system stores them as a hole or packs them.
    fn make(&self) -> std::io::Result<()> {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let Some(file) = &self.reserve else {
            return Ok(());
        };
        let mut block = vec![0; 1 << 20];
        aws_lc_rs::rand::fill(&mut block).map_err(|_| std::io::Error::other("no random bytes"))?;
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(file)?;
        let write = |out: &mut std::fs::File| {
            let mut left = self.size;
            while left > 0 {
                let n = left.min(block.len() as u64);
                out.write_all(&block[..n as usize])?;
                left -= n;
            }
            out.sync_all()
        };
        write(&mut out).inspect_err(|_| {
            // Half a reserve only takes the room away.
            if let Err(e) = std::fs::remove_file(file) {
                tracing::error!(error = %e, "a half written reserve file stays");
            }
        })
    }
}
/// An unknown amount counts as none.
fn disk_free(dir: &Path) -> u64 {
    let dir = match dir.as_os_str().is_empty() {
        true => Path::new("."),
        false => dir,
    };
    match rustix::fs::statvfs(dir) {
        Ok(s) => s.f_bavail.saturating_mul(s.f_frsize),
        Err(e) => {
            tracing::error!(error = %e, "the free space cannot be read");
            0
        }
    }
}
