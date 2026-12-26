//! Finding M4: "no space" at every single write, a reserve that is not taken by others, and no room at all.
use crate::common::*;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::Duration;
use sv_core::*;

const MIB: u64 = 1 << 20;
type Answer<T> = std::result::Result<T, redb::BackendError>;

/// A disk that refuses write number n and all after it. A file that gets longer counts as a write.
#[derive(Clone, Debug)]
struct NoRoom {
    disk: Disk,
    left: Arc<AtomicU64>,
    refused: Arc<AtomicBool>,
}
impl NoRoom {
    fn new(image: Vec<u8>) -> Self {
        Self {
            disk: Disk::from_image(image),
            left: Arc::new(AtomicU64::new(u64::MAX)),
            refused: Arc::default(),
        }
    }
    fn vault(&self, cache: usize, options: Options) -> Vault {
        let mut db = redb::Database::builder();
        let db = db.set_cache_size(cache).create_with_backend(self.clone());
        Vault::from_database(db.unwrap(), options).unwrap()
    }
    fn take(&self) -> Answer<()> {
        let one = |n: u64| n.checked_sub(1);
        if self
            .left
            .try_update(Ordering::SeqCst, Ordering::SeqCst, one)
            .is_ok()
        {
            return Ok(());
        }
        self.refused.store(true, Ordering::SeqCst);
        let full = std::io::Error::from(std::io::ErrorKind::StorageFull);
        Err(redb::BackendError::Io(full))
    }
}
impl redb::StorageBackend for NoRoom {
    fn len(&self) -> Answer<u64> {
        self.disk.len()
    }
    fn read(&self, at: u64, out: &mut [u8]) -> Answer<()> {
        self.disk.read(at, out)
    }
    fn set_len(&self, len: u64) -> Answer<()> {
        if len > self.disk.len()? {
            self.take()?;
        }
        self.disk.set_len(len)
    }
    fn write(&self, at: u64, data: &[u8]) -> Answer<()> {
        self.take()?;
        self.disk.write(at, data)
    }
    fn sync_data(&self) -> Answer<()> {
        self.disk.sync_data()
    }
}

fn no_keys(v: &Vault, id: &str) {
    assert!(v.status().sealed);
    assert!(v.session_key().is_err());
    assert!(v.reveal(&user("ann"), id, &ask(None)).is_err());
    let name = SecretRef::Name("a".into());
    assert!(v.get_secret(&user("ann"), &name).is_err());
}

/// Unseal, reveal, a change, export, prune, reveal, seal: the disk is full from write n on, for every n.
fn full_from_every_write(cache: usize) {
    let (now, time) = clock();
    let options = Options {
        clock: now,
        reserve_bytes: 0,
        checkpoint_records: 5,
        ..Options::default()
    };
    let first = NoRoom::new(Vec::new());
    let v = first.vault(cache, options.clone());
    let shares = set_up(&v);
    let made = v.create_secret(&user("ann"), input("a", Some("x")), None);
    let id = made.unwrap().meta.id;
    let through = v.audit_head().unwrap().seq;
    drop(v);
    time.fetch_add(8 * DAY, Ordering::SeqCst);
    let image = first.disk.synced();
    let mut n = 0;
    loop {
        let disk = NoRoom::new(image.clone());
        let v = disk.vault(cache, options.clone());
        disk.left.store(n, Ordering::SeqCst);
        let mut errors = Vec::new();
        let mut done = |r: Result<()>| {
            errors.extend(r.err());
            r.is_ok()
        };
        for s in &shares[..3] {
            done(v.unseal_share(&sys(), s.expose()).map(|_| ()));
        }
        let reveal = || v.reveal(&user("ann"), &id, &ask(None));
        let mut reveals = 0;
        reveals += usize::from(done(reveal().map(|o| assert_eq!(password(&o), "x"))));
        let new = v.create_secret(&user("ann"), input("b", Some("y")), None);
        let created = done(new.map(|_| ()));
        let info = v.audit_export(&sys(), through, &mut std::io::sink());
        done(info.map(|i| assert!(i.last_seq > 0)));
        done(v.audit_prune(&sys(), through, 7 * DAY).map(|_| ()));
        reveals += usize::from(done(reveal().map(|_| ())));
        let sealed = done(v.seal(&sys()));
        // Whatever happened before, the keys are gone now.
        no_keys(&v, &id);
        let refused = disk.refused.load(Ordering::SeqCst);
        assert_eq!(errors.is_empty(), !refused, "write {n}: {errors:?}");
        assert_eq!(v.status().failed, refused, "write {n}");
        if refused {
            // The first answer names the cause, the later ones say that the vault must be opened again.
            assert_eq!(errors[0], Error::DiskFull, "write {n}: {errors:?}");
            let later = |e: &Error| matches!(e, Error::Storage | Error::Sealed);
            assert!(errors[1..].iter().all(later), "write {n}: {errors:?}");
        }
        drop(v);

        // There is room again. What was answered is on the disk, also after a power loss.
        let v = NoRoom::new(disk.disk.synced()).vault(cache, options.clone());
        unseal(&v, &shares);
        let count = |action| log_of(&v, action).len();
        assert!(count("secret.reveal") >= reveals, "write {n}");
        assert!(count("vault.seal") >= usize::from(sealed), "write {n}");
        let name = SecretRef::Name("b".into());
        let b = v.read_for_app(&sys(), &name, &VersionSelector::Current);
        assert!(b.is_ok() || !created, "write {n}");
        let got = v.reveal(&user("ann"), &id, &ask(None)).unwrap();
        assert_eq!(password(&got), "x");
        let chain = v.audit_verify(&sys(), None).unwrap();
        assert!(chain.ok, "write {n}: {}", chain.message);
        if !refused {
            assert_eq!((reveals, sealed, created), (2, true, true));
            break;
        }
        n += 1;
    }
    assert!(n > 50, "only {n} writes");
}
#[test]
fn full_from_every_write_on() {
    full_from_every_write(64 << 20);
}
/// Without a cache the library writes in the middle of the work too, not only at the commit.
#[test]
fn full_from_every_write_on_without_a_cache() {
    full_from_every_write(0);
}

/// The free space as a file system tells it: what others left, and the room of the reserve when it is gone.
fn with_reserve(others: &Arc<AtomicU64>) -> Rig {
    let others = others.clone();
    let file = Arc::new(std::sync::OnceLock::<std::path::PathBuf>::new());
    let f = file.clone();
    let mut rig = Rig::empty(|o| {
        o.free_space = Some(Arc::new(move || {
            let gone = f.get().is_some_and(|f| !f.exists());
            others.load(Ordering::SeqCst) + if gone { MIB } else { 0 }
        }));
    });
    file.set(rig.dir.path().join("vault.db.reserve")).unwrap();
    rig.options.reserve_bytes = MIB;
    rig.open();
    rig.shares = set_up(rig.v());
    rig
}

/// The cause of the storage error from `seal`: the reserve was given up by the clock, long before anything
/// needed it, and whatever was filling the disk took that room too.
#[test]
fn the_reserve_is_kept_until_the_way_out_needs_it() {
    let others = Arc::new(AtomicU64::new(100 * MIB));
    let rig = with_reserve(&others);
    let reserve = rig.dir.path().join("vault.db.reserve");
    let id = rig.secret("a", "x").meta.id;
    assert!(reserve.is_file());
    others.store(0, Ordering::SeqCst);
    // More than two rounds of the regular work.
    std::thread::sleep(Duration::from_millis(1300));
    assert_eq!(rig.v().status().space, Space::Full);
    assert_eq!(rig.read(&id).err(), Some(Error::DiskFull));
    let event = AuditEvent::new("x", sv_types::Outcome::Success);
    assert_eq!(rig.v().record(&sys(), event).err(), Some(Error::DiskFull));
    let new = rig.v().root_rotation_step(1);
    assert_eq!(new.err(), Some(Error::DiskFull));
    assert!(reserve.is_file(), "nothing needed it yet");
    rig.v().seal(&sys()).unwrap();
    assert!(!reserve.exists(), "given up for the record of the seal");
    unseal(rig.v(), &rig.shares);
    assert!(!rig.v().status().failed);
    assert!(rig.check().ok);
    assert_eq!(rig.log("vault.seal").len(), 1);
}

/// The reserve cannot be removed: it is tried again, and until then everything is refused without loss.
#[test]
fn a_reserve_that_cannot_be_removed_is_tried_again() {
    let others = Arc::new(AtomicU64::new(100 * MIB));
    let rig = with_reserve(&others);
    let reserve = rig.dir.path().join("vault.db.reserve");
    let id = rig.secret("a", "x").meta.id;
    rig.v().seal(&sys()).unwrap();
    // A folder with something in it: `remove_file` fails for every user, also for root.
    std::fs::remove_file(&reserve).unwrap();
    std::fs::create_dir_all(reserve.join("x")).unwrap();
    others.store(0, Ordering::SeqCst);
    let share = |n: usize| rig.v().unseal_share(&sys(), rig.shares[n].expose());
    for _ in 0..3 {
        // Refused before it is counted: the same share can be given again.
        assert_eq!(share(0).err(), Some(Error::DiskFull));
    }
    assert!(!rig.v().status().failed);
    assert_eq!(rig.v().status().shares_given, 0);
    std::fs::remove_dir_all(&reserve).unwrap();
    std::fs::write(&reserve, vec![1; MIB as usize]).unwrap();
    unseal(rig.v(), &rig.shares);
    assert!(!reserve.exists());
    others.store(100 * MIB, Ordering::SeqCst);
    assert_eq!(rig.read(&id).unwrap(), "x");
}

/// No reserve, no room at all: refused before anything is written. Only a seal is tried, and wipes the keys.
#[test]
fn without_any_room_nothing_fails_and_the_seal_wipes() {
    let room = Arc::new(AtomicU64::new(100 * MIB));
    let (now, time) = clock();
    let r = room.clone();
    let options = Options {
        clock: now,
        reserve_bytes: MIB,
        free_space: Some(Arc::new(move || r.load(Ordering::SeqCst))),
        ..Options::default()
    };
    let disk = NoRoom::new(Vec::new());
    let v = disk.vault(1 << 20, options.clone());
    let shares = set_up(&v);
    let made = v.create_secret(&user("ann"), input("a", Some("x")), None);
    let id = made.unwrap().meta.id;
    let through = v.audit_head().unwrap().seq;
    time.fetch_add(8 * DAY, Ordering::SeqCst);
    room.store(0, Ordering::SeqCst);
    disk.left.store(0, Ordering::SeqCst);
    let full = Some(Error::DiskFull);
    assert_eq!(v.reveal(&user("ann"), &id, &ask(None)).err(), full);
    let export = v.audit_export(&sys(), through, &mut std::io::sink());
    assert_eq!(export.err(), full);
    // The regular work waits too, although a signature is due.
    std::thread::sleep(Duration::from_millis(1300));
    assert!(!v.status().failed);
    assert!(!v.status().sealed);
    assert!(!disk.refused.load(Ordering::SeqCst), "no write was tried");
    assert_eq!(v.seal(&sys()).err(), full);
    no_keys(&v, &id);
    assert!(v.status().failed);
    assert_eq!(v.seal(&sys()).err(), Some(Error::Storage));
    drop(v);

    // Opened again while the disk is still full: sealed, whole, and waiting for room.
    let disk = NoRoom::new(disk.disk.synced());
    let v = disk.vault(1 << 20, options);
    let share = |n: usize| v.unseal_share(&sys(), shares[n].expose()).err();
    assert_eq!(share(0), full);
    assert!(!v.status().failed);
    assert_eq!(v.seal(&sys()).err(), Some(Error::Sealed));
    room.store(100 * MIB, Ordering::SeqCst);
    unseal(&v, &shares);
    let got = v.reveal(&user("ann"), &id, &ask(None)).unwrap();
    assert_eq!(password(&got), "x");
    assert!(v.audit_verify(&sys(), None).unwrap().ok);
}
