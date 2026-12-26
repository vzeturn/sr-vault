//! Findings H5, M8 and L3: damaged pages, a disk that hangs, and sealing while other work runs.
use crate::common::*;
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};
use sv_core::*;
use sv_types::Outcome;

const PAGE: usize = 4096;

fn no_keys(v: &Vault) {
    assert!(v.status().sealed);
    assert!(v.session_key().is_err());
}

/// One changed byte anywhere: an answer or an error, never a panic. The panic of the storage library is
/// printed by the test runner, but it does not reach the caller.
#[test]
fn a_damaged_file_never_stops_the_process() {
    let mut rig = Rig::new();
    let mut ids = Vec::new();
    for n in 0..60 {
        ids.push(rig.secret(&format!("s{n}"), &"x".repeat(3000)).meta.id);
    }
    rig.close();
    let good = std::fs::read(rig.path()).unwrap();
    let pages = good.len() / PAGE;
    for round in 0..160usize {
        let mut bad = good.clone();
        let at = (1 + (round * 7919) % (pages - 1)) * PAGE;
        match round % 3 {
            0 => bad[at + 5] ^= 0x10,
            1 => bad[at..at + 64].fill(0xff),
            _ => bad[at..at + 64].fill(0),
        }
        let file = rig.dir.path().join("bad.db");
        std::fs::write(&file, &bad).unwrap();
        let Ok(v) = Vault::open(&file, rig.options.clone()) else {
            continue;
        };
        let opened = rig.shares[..3]
            .iter()
            .all(|s| v.unseal_share(&sys(), s.expose()).is_ok());
        if opened {
            for id in &ids {
                let _ = v.reveal(&user("ann"), id, &ask(None));
            }
            let _ = v.create_secret(&user("ann"), input("n", Some("v")), None);
            let _ = v.audit_verify(&sys(), None);
            let _ = v.backup(&sys(), &mut std::io::sink());
        }
        let _ = v.seal(&sys());
        no_keys(&v);
    }
}

#[test]
fn damage_while_open_ends_in_the_failed_state_without_keys() {
    let mut broken = 0;
    for round in 0..40usize {
        let options = Options {
            clock: clock().0,
            reserve_bytes: 0,
            ..Options::default()
        };
        let disk = Disk::default();
        let db = redb::Database::builder()
            .set_cache_size(0)
            .create_with_backend(disk.clone())
            .unwrap();
        let v = Vault::from_database(db, options).unwrap();
        set_up(&v);
        let make = |name: String, value: &str| {
            v.create_secret(&user("ann"), input(&name, Some(value)), None)
        };
        let value = "x".repeat(1500);
        let made = (0..20).map(|n| make(format!("s{n}"), &value).unwrap().meta.id);
        let ids: Vec<String> = made.collect();
        disk.damage(round);
        for id in &ids {
            let _ = v.reveal(&user("ann"), id, &ask(None));
        }
        for n in 0..5 {
            let _ = make(format!("n{n}"), "v");
        }
        let event = AuditEvent::new("x", Outcome::Success);
        let writes = v.record(&sys(), event);
        if writes.is_err() {
            broken += 1;
            let st = v.status();
            assert!(st.failed, "round {round}: it must say so");
            no_keys(&v);
        }
        let _ = v.seal(&sys());
        no_keys(&v);
    }
    assert!(broken > 5, "the damage must hit something: {broken}");
}

/// A disk that stops answering, or a storage library that panics in the middle of a commit.
#[derive(Clone, Debug, Default)]
struct Stuck(Disk, Arc<Mutex<How>>, Arc<Condvar>);
#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum How {
    #[default]
    Works,
    Hangs,
    Panics,
    /// An error of the device that is not want of room.
    Fails,
}
impl Stuck {
    fn set(&self, how: How) {
        *self.1.lock().unwrap() = how;
        self.2.notify_all();
    }
}
/// Lets the disk go on when a check fails. Without it the scope waits for ever for the hanging thread, and
/// the test hangs instead of failing.
struct LetGo<'a>(&'a Stuck);
impl Drop for LetGo<'_> {
    fn drop(&mut self) {
        self.0.set(How::Works);
    }
}
impl redb::StorageBackend for Stuck {
    fn len(&self) -> std::result::Result<u64, redb::BackendError> {
        self.0.len()
    }
    fn read(&self, at: u64, out: &mut [u8]) -> std::result::Result<(), redb::BackendError> {
        self.0.read(at, out)
    }
    fn set_len(&self, len: u64) -> std::result::Result<(), redb::BackendError> {
        self.0.set_len(len)
    }
    fn write(&self, at: u64, data: &[u8]) -> std::result::Result<(), redb::BackendError> {
        self.0.write(at, data)
    }
    fn sync_data(&self) -> std::result::Result<(), redb::BackendError> {
        let mut how = self.1.lock().unwrap();
        while *how == How::Hangs {
            how = self.2.wait(how).unwrap();
        }
        let now = *how;
        drop(how);
        assert!(now != How::Panics, "the storage library stops here");
        if now == How::Fails {
            return Err(redb::BackendError::Io(std::io::Error::other("bad disk")));
        }
        self.0.sync_data()
    }
}
fn on(disk: &Stuck) -> Vault {
    let options = Options {
        clock: clock().0,
        reserve_bytes: 0,
        ..Options::default()
    };
    let db = redb::Database::builder().create_with_backend(disk.clone());
    let v = Vault::from_database(db.unwrap(), options).unwrap();
    set_up(&v);
    v
}

/// The record of the seal cannot be written: the answer is `Storage`, and the keys are gone all the same.
#[test]
fn seal_wipes_the_keys_when_it_answers_storage() {
    let disk = Stuck::default();
    let v = on(&disk);
    assert!(v.session_key().is_ok());
    disk.set(How::Fails);
    assert_eq!(v.seal(&sys()).err(), Some(Error::Storage));
    no_keys(&v);
    assert!(v.status().failed);
    disk.set(How::Works);
    no_keys(&v);
}

#[test]
fn seal_works_while_the_disk_hangs() {
    let disk = Stuck::default();
    let v = on(&disk);
    disk.set(How::Hangs);
    std::thread::scope(|s| {
        let _let_go = LetGo(&disk);
        let v = &v;
        let hangs = s.spawn(move || v.record(&sys(), AuditEvent::new("x", Outcome::Success)));
        std::thread::sleep(Duration::from_millis(200));
        let start = Instant::now();
        assert_eq!(v.seal(&sys()).err(), Some(Error::Storage));
        assert!(start.elapsed() < Duration::from_secs(20));
        no_keys(v);
        assert!(v.status().failed);
        // When the disk comes back, the late work brings no key back.
        disk.set(How::Works);
        let _ = hangs.join().unwrap();
        let late = v.record(&sys(), AuditEvent::new("y", Outcome::Success));
        assert!(late.is_err());
        no_keys(v);
    });
}

#[test]
fn a_panic_in_the_storage_library_wipes_the_keys() {
    let disk = Stuck::default();
    let v = on(&disk);
    disk.set(How::Panics);
    let got = v.create_secret(&user("ann"), input("a", Some("x")), None);
    assert_eq!(got.err(), Some(Error::Storage));
    assert!(v.status().failed);
    no_keys(&v);
    let _ = v.seal(&sys());
    no_keys(&v);
}

/// A panic elsewhere in the process while it holds one of the locks.
#[test]
fn a_poisoned_lock_does_not_stop_the_seal() {
    let bad = Arc::new(AtomicBool::new(false));
    let (now, b) = (clock().0, bad.clone());
    let rig = Rig::with(|o| {
        o.clock = Arc::new(move || {
            // Only on the test's own thread: the writer catches its own.
            let mine = std::thread::current().name() == Some("poison");
            assert!(!(mine && b.load(Ordering::SeqCst)), "the clock stops here");
            now()
        });
    });
    let id = rig.secret("a", "x").meta.id;
    bad.store(true, Ordering::SeqCst);
    std::thread::scope(|s| {
        let t = std::thread::Builder::new().name("poison".into());
        let t = t.spawn_scoped(s, || rig.v().now()).unwrap();
        assert!(t.join().is_err());
    });
    assert_eq!(rig.read(&id).unwrap(), "x");
    rig.v().seal(&sys()).unwrap();
    no_keys(rig.v());
}

/// Stops the writer of the backup at one of its writes until the test says go.
struct Gate {
    go: mpsc::Receiver<()>,
    at: mpsc::Sender<()>,
    n: usize,
}
impl std::io::Write for Gate {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.n += 1;
        if self.n == 4 {
            self.at.send(()).unwrap();
            self.go.recv().unwrap();
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_backup_and_an_export_end_with_the_seal() {
    let rig = Rig::new();
    for n in 0..6 {
        rig.secret(&format!("s{n}"), &"x".repeat(60_000));
    }
    let v = rig.v();
    let through = v.audit_head().unwrap().seq;
    type Job<'a> = Box<dyn FnOnce(&mut Gate) -> Option<Error> + Send + 'a>;
    let jobs: [Job<'_>; 2] = [
        Box::new(|out| v.backup(&sys(), out).err()),
        Box::new(|out| v.audit_export(&sys(), through, out).err()),
    ];
    for job in jobs {
        let (go_on, go) = mpsc::channel();
        let (at, reached) = mpsc::channel();
        std::thread::scope(|s| {
            // Ours, so that a check that fails here ends the waiting job too.
            let go_on = go_on;
            let job = s.spawn(move || job(&mut Gate { go, at, n: 0 }));
            reached.recv().unwrap();
            v.seal(&sys()).unwrap();
            // A new session does not bring the old job back.
            unseal(v, &rig.shares);
            go_on.send(()).unwrap();
            assert_eq!(job.join().unwrap(), Some(Error::Sealed));
        });
    }
}

#[test]
fn long_jobs_have_a_time_limit() {
    let rig = Rig::with(|o| o.long_job_ms = 0);
    rig.secret("a", "x");
    let v = rig.v();
    let over = Some(Error::Conflict("the time limit is over"));
    std::thread::sleep(Duration::from_millis(2));
    let through = v.audit_head().unwrap().seq;
    assert_eq!(v.audit_verify(&sys(), None).err(), over);
    assert_eq!(v.audit_export(&sys(), through, &mut Vec::new()).err(), over);
    assert_eq!(v.backup(&sys(), &mut Vec::new()).err(), over);
}

#[test]
fn the_async_facade_seals_while_all_places_are_taken() {
    let rig = Rig::new();
    let file = rig.dir.path().join("two.db");
    let v = Arc::new(Vault::open(&file, rig.options.clone()).unwrap());
    set_up(&v);
    let facade = AsyncVault::new(v.clone(), 2);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (let_go, wait) = mpsc::channel::<()>();
        let wait = Arc::new(Mutex::new(wait));
        let (began, begins) = mpsc::channel();
        let mut taken = Vec::new();
        for _ in 0..2 {
            let (facade, wait, began) = (facade.clone(), wait.clone(), began.clone());
            taken.push(tokio::spawn(async move {
                let job = move |_: &Vault| {
                    began.send(()).unwrap();
                    let _ = wait.lock().unwrap().recv();
                    Ok(())
                };
                facade.call(job).await
            }));
        }
        let both = move || (begins.recv().unwrap(), begins.recv().unwrap());
        tokio::task::spawn_blocking(both).await.unwrap();
        assert_eq!(facade.call(|_| Ok(())).await.err(), Some(Error::Busy));
        facade.seal(&sys()).await.unwrap();
        no_keys(&v);
        drop(let_go);
        for t in taken {
            t.await.unwrap().unwrap();
        }
    });
}
