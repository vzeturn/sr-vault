//! Findings M4 and L5: a disk that fills up, and too many bytes that wait for it.
use crate::common::*;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use sv_core::*;

const MIB: u64 = 1 << 20;

fn make(v: &Vault, name: &str, value: &str) -> Result<String> {
    let s = v.create_secret(&user("ann"), input(name, Some(value)), None)?;
    Ok(s.meta.id)
}
/// What must work on a full disk: seal, unseal, export and prune.
fn way_out(v: &Vault, shares: &[Share], through: u64) {
    v.seal(&sys()).unwrap();
    unseal(v, shares);
    let info = v
        .audit_export(&sys(), through, &mut std::io::sink())
        .unwrap();
    let end = info.last_seq;
    let old = v.audit_since(&sys(), 1, 1).unwrap()[0].seq;
    assert_eq!(v.audit_prune(&sys(), end, 7 * DAY).unwrap(), end + 1 - old);
    assert!(!v.status().failed);
}

#[test]
fn changes_stop_first_then_everything_but_the_way_out() {
    let free = Arc::new(AtomicU64::new(100 * MIB));
    let f = free.clone();
    let mut rig = Rig::with(move |o| {
        o.reserve_bytes = MIB;
        o.free_space = Some(Arc::new(move || f.load(Ordering::SeqCst)));
    });
    let reserve = rig.dir.path().join("vault.db.reserve");
    let id = rig.secret("a", "x").meta.id;
    assert_eq!(rig.v().status().space, Space::Enough);
    assert_eq!(std::fs::metadata(&reserve).unwrap().len(), MIB);

    free.store(MIB / 2, Ordering::SeqCst);
    assert_eq!(make(rig.v(), "b", "y").err(), Some(Error::ReadOnly));
    let new = NewVersion {
        values: one("password", "z"),
        ..NewVersion::default()
    };
    let put = rig.v().put_version(&user("ann"), &id, new, None);
    assert_eq!(put.err(), Some(Error::ReadOnly));
    assert_eq!(rig.read(&id).unwrap(), "x");
    assert_eq!(rig.v().status().space, Space::Low);
    assert!(reserve.exists());

    let old = rig.v().audit_head().unwrap().seq;
    rig.pass(8 * DAY);
    free.store(MIB / 8, Ordering::SeqCst);
    assert_eq!(rig.read(&id).err(), Some(Error::DiskFull));
    assert!(reserve.exists(), "a refusal does not cost it");
    assert_eq!(rig.v().status().space, Space::Full);
    // Refused before anything is written, so nothing is lost and nothing fails.
    let seq = rig.v().audit_head().unwrap().seq;
    for _ in 0..50 {
        assert_eq!(rig.read(&id).err(), Some(Error::DiskFull));
    }
    assert!(rig.v().audit_head().unwrap().seq <= seq + 1);
    way_out(rig.v(), &rig.shares, old);
    assert!(!reserve.exists(), "given up");
    rig.reopen();
    assert_eq!(rig.read(&id).err(), Some(Error::DiskFull));

    free.store(100 * MIB, Ordering::SeqCst);
    rig.reopen();
    assert_eq!(rig.read(&id).unwrap(), "x");
    make(rig.v(), "b", "y").unwrap();
    assert!(reserve.exists());
    let told: Vec<String> = rig
        .log("store.space")
        .iter()
        .map(|r| r.details["space"].clone())
        .collect();
    assert!(told.contains(&"Full".to_owned()), "{told:?}");
    assert!(rig.check().ok);
}

/// A disk with a size. As on a real one, a page takes room when it is written first, not when the file gets
/// longer.
#[derive(Debug, Clone)]
struct Small {
    disk: Disk,
    size: Arc<AtomicU64>,
    writes: Arc<AtomicU64>,
    used: Arc<Mutex<BTreeSet<u64>>>,
}
const PAGE: u64 = 4096;
impl Small {
    fn new(size: u64) -> Self {
        Self {
            disk: Disk::default(),
            size: Arc::new(AtomicU64::new(size)),
            writes: Arc::default(),
            used: Arc::default(),
        }
    }
    fn used(&self) -> u64 {
        self.used.lock().unwrap().len() as u64 * PAGE
    }
    fn open(&self, reserve: u64) -> Vault {
        let mut options = Options {
            clock: clock().0,
            reserve_bytes: reserve,
            ..Options::default()
        };
        let mine = self.clone();
        options.free_space = Some(Arc::new(move || {
            mine.size.load(Ordering::SeqCst).saturating_sub(mine.used())
        }));
        let db = redb::Database::builder().create_with_backend(self.clone());
        Vault::from_database(db.unwrap(), options).unwrap()
    }
}
type Answer<T> = std::result::Result<T, redb::BackendError>;
impl redb::StorageBackend for Small {
    fn len(&self) -> Answer<u64> {
        self.disk.len()
    }
    fn read(&self, at: u64, out: &mut [u8]) -> Answer<()> {
        self.disk.read(at, out)
    }
    fn set_len(&self, len: u64) -> Answer<()> {
        self.used.lock().unwrap().retain(|p| p * PAGE < len);
        self.disk.set_len(len)
    }
    fn write(&self, at: u64, data: &[u8]) -> Answer<()> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        let mut used = self.used.lock().unwrap();
        let pages = at / PAGE..(at + data.len() as u64).div_ceil(PAGE);
        let more = pages.clone().filter(|p| !used.contains(p)).count() as u64;
        if more > 0 && (used.len() as u64 + more) * PAGE > self.size.load(Ordering::SeqCst) {
            let full = std::io::Error::from(std::io::ErrorKind::StorageFull);
            return Err(redb::BackendError::Io(full));
        }
        used.extend(pages);
        drop(used);
        self.disk.write(at, data)
    }
    fn sync_data(&self) -> Answer<()> {
        self.disk.sync_data()
    }
}

/// Opening an existing file must not need any room: the vault writes nothing, only the storage library
/// marks its own header.
#[test]
fn opening_writes_nothing() {
    let small = Small::new(u64::MAX);
    let v = small.open(0);
    set_up(&v);
    drop(v);
    let count = |open: &dyn Fn()| {
        let before = small.writes.load(Ordering::SeqCst);
        open();
        small.writes.load(Ordering::SeqCst) - before
    };
    let library = || drop(redb::Database::builder().create_with_backend(small.clone()));
    let library = count(&library);
    let vault = count(&|| drop(small.open(0)));
    assert_eq!(vault, library);
    // No new byte is asked for.
    small.size.store(small.used(), Ordering::SeqCst);
    assert!(small.open(0).status().initialised);
}

/// The disk is really full in the end: the vault stops in time, and it opens again.
#[test]
fn the_vault_stops_before_the_disk_is_full() {
    let small = Small::new(24 * MIB);
    let v = small.open(4 * MIB);
    let shares = set_up(&v);
    let value = "x".repeat(60_000);
    let mut n = 0;
    let end = loop {
        match make(&v, &format!("s{n}"), &value) {
            Ok(_) => n += 1,
            Err(e) => break e,
        }
    };
    assert_eq!(end, Error::ReadOnly);
    let name = SecretRef::Name("s0".into());
    let reveal = |v: &Vault| v.read_for_app(&sys(), &name, &VersionSelector::Current);
    for _ in 0..500 {
        reveal(&v).unwrap();
    }
    // Something else on the machine takes the room, all but a part of the last quarter of the reserve.
    small.size.store(small.used() + MIB / 2, Ordering::SeqCst);
    assert_eq!(reveal(&v).err(), Some(Error::DiskFull));
    assert!(!v.status().failed);
    assert_eq!(v.status().space, Space::Full);
    drop(v);
    // Closing the file gave some room back; that is taken too.
    small.size.store(small.used() + MIB / 2, Ordering::SeqCst);
    let v = small.open(4 * MIB);
    unseal(&v, &shares);
    assert_eq!(reveal(&v).err(), Some(Error::DiskFull));
    let through = v.audit_head().unwrap().seq;
    v.audit_export(&sys(), through, &mut std::io::sink())
        .unwrap();
    assert!(!v.status().failed);
}

#[test]
fn more_waiting_bytes_than_allowed_are_refused_at_once() {
    let rig = Rig::with(|o| o.queue_bytes = 50_000);
    let ok = "x".repeat(40_000);
    make(rig.v(), "a", &ok).unwrap();
    make(rig.v(), "b", &ok).unwrap();
    assert_eq!(
        make(rig.v(), "c", &"x".repeat(60_000)).err(),
        Some(Error::Busy)
    );
    let put = |size: usize| {
        let put = KvOp::Put {
            collection: "c".into(),
            key: "k".into(),
            value: SecretBytes::new(vec![1; size]),
            expires_at: None,
            expected: None,
        };
        rig.v().kv_write(&sys(), vec![put], vec![])
    };
    assert_eq!(put(60_000).err(), Some(Error::Busy));
    put(1000).unwrap();
    // Names, descriptions and tags wait in the memory too.
    let rig = Rig::with(|o| o.queue_bytes = 2_000);
    let mut long = input("d", None);
    long.description = "x".repeat(1_900);
    long.tags = [("k".to_owned(), "v".repeat(100))].into();
    let made = rig.v().create_secret(&user("ann"), long.clone(), None);
    assert_eq!(made.err(), Some(Error::Busy));
    let id = make(rig.v(), "e", "x").unwrap();
    let by = user("ann");
    let changed = rig.v().update_secret(&by, &id, long, None);
    assert_eq!(changed.err(), Some(Error::Busy));
    assert!(rig.check().ok);
}

/// On a real small file system: set SV_SMALL_DISK to an empty directory on one of 80 MiB or more, which is
/// filled completely, once under the running vault and once while it is closed.
#[test]
#[ignore = "needs a small file system in SV_SMALL_DISK"]
fn a_really_full_disk() {
    for closed in [false, true] {
        let dir = std::env::var("SV_SMALL_DISK").unwrap();
        let dir = Path::new(&dir).join(format!("closed-{closed}"));
        std::fs::create_dir(&dir).unwrap();
        fill_up(&dir, closed);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
/// Something else on the machine takes the rest, to the last block, and goes on trying for longer than the
/// vault looks at the free space: it also gets every block that is given back in this time.
fn take_all(filler: &Path) {
    use std::io::Write;
    let end = std::time::Instant::now() + std::time::Duration::from_millis(1500);
    while std::time::Instant::now() < end {
        // On a full disk even this may be refused.
        let open = std::fs::File::options()
            .append(true)
            .create(true)
            .open(filler);
        if let Ok(mut f) = open {
            for size in [1 << 20, 4096, 512, 1] {
                while f.write_all(&vec![7; size]).is_ok() {}
            }
            let _ = f.sync_all();
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
fn fill_up(dir: &Path, closed: bool) {
    let (now, time) = clock();
    let disk = rustix::fs::statvfs(dir).unwrap();
    let options = Options {
        clock: now,
        // A reserve is made only when three times its size is free. A quarter of it is more than a file system
        // may call free and still refuse to give.
        reserve_bytes: (disk.f_bavail * disk.f_frsize / 4).min(24 * MIB),
        ..Options::default()
    };
    let open = || Vault::open(&dir.join("vault.db"), options.clone());
    let reserve = dir.join("vault.db.reserve");
    let filler = dir.join("filler");
    let mut v = open().unwrap();
    let shares = set_up(&v);
    let id = make(&v, "first", "x").unwrap();
    assert_eq!(v.status().space, Space::Enough);
    let value = "x".repeat(100_000);
    let mut n = 0;
    let end = loop {
        match make(&v, &format!("s{n}"), &value) {
            Ok(_) => n += 1,
            Err(e) => break e,
        }
    };
    assert_eq!(end, Error::ReadOnly);
    assert!(n > 50, "only {n} secrets before the end");
    assert_ne!(v.status().space, Space::Enough);
    let old = v.audit_head().unwrap().seq;
    time.fetch_add(8 * DAY, Ordering::SeqCst);
    assert!(reserve.exists());
    if closed {
        drop(v);
        take_all(&filler);
        v = open().unwrap();
        unseal(&v, &shares);
    } else {
        take_all(&filler);
        let got = v.reveal(&user("ann"), &id, &ask(None)).map(|_| ());
        assert_eq!(got, Err(Error::DiskFull));
        assert!(reserve.exists(), "nobody took it");
    }
    way_out(&v, &shares, old);
    assert!(!reserve.exists(), "given up");
    drop(v);

    // Something takes the reserve that was given up too: now anything may be refused, nothing may be lost.
    take_all(&filler);
    if let Ok(v) = open() {
        for s in &shares[..3] {
            let _ = v.unseal_share(&sys(), s.expose());
        }
        let was_open = !v.status().sealed;
        let _ = v.reveal(&user("ann"), &id, &ask(None));
        // Recorded when the last blocks were enough for it. Otherwise it says why not; the keys go anyway.
        match v.seal(&sys()) {
            Ok(()) => assert!(was_open),
            Err(Error::Sealed) => assert!(!was_open),
            Err(e) => assert!(matches!(e, Error::DiskFull | Error::Storage), "{e}"),
        }
        assert!(v.status().sealed);
        assert!(v.session_key().is_err());
    }
    std::fs::remove_file(&filler).unwrap();
    let v = open().unwrap();
    unseal(&v, &shares);
    let got = v.reveal(&user("ann"), &id, &ask(None)).unwrap();
    assert_eq!(password(&got), "x");
    assert!(v.audit_verify(&sys(), None).unwrap().ok);
}
