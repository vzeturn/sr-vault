use crate::common::*;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};
use sv_core::*;
use sv_types::Outcome;

fn on_disk(images: bool) -> (Disk, Vault, Vec<Share>, Options) {
    let disk = Disk::default();
    let options = Options {
        clock: clock().0,
        checkpoint_records: 7,
        ..Options::default()
    };
    let v = disk.vault(options.clone()).unwrap();
    let shares = v.init(&sys(), ShareOptions::default()).unwrap();
    first_grants(&v);
    if images {
        disk.0.lock().unwrap().images = Some(Vec::new());
    }
    (disk, v, shares, options)
}
fn make(v: &Vault, name: &str, value: &str) -> Result<String> {
    let s = v.create_secret(&user("ann"), input(name, Some(value)), None)?;
    Ok(s.meta.id)
}
fn successes(v: &Vault, action: &str) -> usize {
    let log = log_of(v, action);
    log.iter().filter(|r| r.outcome == Outcome::Success).count()
}

#[test]
fn power_loss_at_every_sync() {
    let (disk, v, shares, options) = on_disk(true);
    let count = || disk.0.lock().unwrap().images.as_ref().unwrap().len();
    // For every image: how many operations had been acknowledged before it.
    let mut marks = Vec::new();
    for n in 0..12 {
        let id = make(&v, &format!("s{n}"), &format!("v{n}")).unwrap();
        marks.push((count(), n, 0));
        v.reveal(&user("ann"), &id, &ask(None)).unwrap();
        marks.push((count(), n, 1));
    }
    drop(v);
    let images = disk.0.lock().unwrap().images.take().unwrap();
    assert!(images.len() >= 48, "two images per commit at least");
    for (at, image) in images.into_iter().enumerate() {
        // An operation counts when its answer was given before this moment.
        let done: Vec<_> = marks.iter().filter(|(end, ..)| *end <= at + 1).collect();
        let v = Disk::from_image(image).vault(options.clone()).unwrap();
        unseal(&v, &shares);
        for (_, n, _) in done.iter().filter(|(.., what)| *what == 0) {
            let name = SecretRef::Name(format!("s{n}"));
            let got = v.read_for_app(&sys(), &name, &VersionSelector::Current);
            assert_eq!(password(&got.unwrap()), format!("v{n}"), "image {at}");
        }
        let reveals = done.iter().filter(|(.., what)| *what == 1).count();
        assert!(successes(&v, "secret.reveal") >= reveals, "image {at}");
        let chain = v.audit_verify(&sys(), None).unwrap();
        assert!(chain.ok, "image {at}: {}", chain.message);
    }
}

#[test]
fn a_reveal_is_on_the_disk_before_the_answer() {
    let (disk, v, shares, options) = on_disk(false);
    let id = make(&v, "a", "x").unwrap();
    for n in 1..=5 {
        v.reveal(&user("ann"), &id, &ask(None)).unwrap();
        // Only what was synced at the moment of the answer.
        let after = Disk::from_image(disk.synced())
            .vault(options.clone())
            .unwrap();
        unseal(&after, &shares);
        assert_eq!(successes(&after, "secret.reveal"), n);
    }
}

#[test]
fn no_audit_record_no_value() {
    let (disk, v, shares, options) = on_disk(false);
    let id = make(&v, "a", "x").unwrap();
    disk.0.lock().unwrap().fail = true;
    let look = || v.reveal(&user("ann"), &id, &ask(None)).err();
    assert_eq!(look(), Some(Error::Storage));
    assert!(v.status().failed);
    // Also when the disk seems well again: nobody knows what it lost.
    disk.0.lock().unwrap().fail = false;
    assert_eq!(look(), Some(Error::Storage));
    let name = SecretRef::Name("a".into());
    let app = v.read_for_app(&sys(), &name, &VersionSelector::Current);
    assert_eq!(app.err(), Some(Error::Storage));
    assert_eq!(make(&v, "b", "y").err(), Some(Error::Storage));
    assert_eq!(
        v.get_secret(&user("ann"), &name).err(),
        Some(Error::Storage)
    );
    assert_eq!(
        v.record(&sys(), AuditEvent::new("x", Outcome::Success))
            .err(),
        Some(Error::Storage)
    );
    // Sealing still wipes the keys, and says that it could not be recorded.
    assert_eq!(v.seal(&sys()).err(), Some(Error::Storage));
    assert!(v.status().sealed);
    drop(v);
    let v = Disk::from_image(disk.synced()).vault(options).unwrap();
    unseal(&v, &shares);
    assert_eq!(
        v.reveal(&user("ann"), &id, &ask(None))
            .unwrap()
            .version
            .version,
        1
    );
    assert!(v.audit_verify(&sys(), None).unwrap().ok);
}

#[test]
fn a_disk_failure_during_unseal_leaves_it_sealed() {
    let (disk, v, shares, options) = on_disk(false);
    drop(v);
    let disk = Disk::from_image(disk.synced());
    let v = disk.vault(options).unwrap();
    v.unseal_share(&sys(), shares[0].expose()).unwrap();
    v.unseal_share(&sys(), shares[1].expose()).unwrap();
    disk.0.lock().unwrap().fail = true;
    assert_eq!(
        v.unseal_share(&sys(), shares[2].expose()).err(),
        Some(Error::Storage)
    );
    assert!(v.status().sealed);
    assert!(v.status().failed);
}

#[test]
fn a_copy_of_the_open_file_has_every_acknowledged_write() {
    let rig = Rig::new();
    let copy = rig.dir.path().join("copy.db");
    let mut ids = Vec::new();
    for n in 0..15 {
        ids.push(rig.secret(&format!("s{n}"), &format!("v{n}")).meta.id);
        rig.read(&ids[n]).unwrap();
        std::fs::copy(rig.path(), &copy).unwrap();
        let v = Vault::open(&copy, rig.options.clone()).unwrap();
        unseal(&v, &rig.shares);
        for (i, id) in ids.iter().enumerate() {
            let got = v.reveal(&user("ann"), id, &ask(None)).unwrap();
            assert_eq!(password(&got), format!("v{i}"));
        }
        assert!(v.audit_verify(&sys(), None).unwrap().ok);
    }
}

#[test]
fn many_threads_make_one_unbroken_chain() {
    let mut rig = Rig::with(|o| o.checkpoint_records = 50);
    let id = rig.secret("shared", "x").meta.id;
    let before = rig.v().audit_head().unwrap().seq;
    let reveals = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for t in 0..16 {
            let (rig, id, reveals) = (&rig, &id, &reveals);
            s.spawn(move || {
                for n in 0..20 {
                    if n % 5 == 0 {
                        rig.secret(&format!("t{t}/s{n}"), "y");
                    }
                    assert_eq!(rig.read(id).unwrap(), "x");
                    reveals.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    let after = rig.v().audit_head().unwrap().seq;
    assert_eq!(after - before, 16 * 24);
    assert_eq!(successes(rig.v(), "secret.reveal"), reveals.into_inner());
    rig.reopen();
    let c = rig.check();
    assert!(c.ok, "{}", c.message);
    assert!(c.last_checkpoint.is_some());
}

#[test]
fn a_full_queue_answers_busy_at_once() {
    let closed = Arc::new(AtomicBool::new(false));
    let gate = closed.clone();
    let held = Arc::new(AtomicBool::new(false));
    let seen = held.clone();
    let rig = Rig::with(|o| {
        o.queue = 2;
        let real = o.clock.clone();
        // The writer asks for the time inside each commit: here it can be held.
        o.clock = Arc::new(move || {
            while gate.load(Ordering::SeqCst) && std::thread::current().name() == Some("sv-writer")
            {
                seen.store(true, Ordering::SeqCst);
                std::thread::yield_now();
            }
            real()
        });
    });
    let id = rig.secret("a", "x").meta.id;
    let results = Mutex::new(Vec::new());
    closed.store(true, Ordering::SeqCst);
    let refused_early = std::thread::scope(|s| {
        let try_it = || {
            let r = rig.read(&id);
            results.lock().unwrap().push(r);
        };
        s.spawn(try_it);
        let limit = Instant::now() + Duration::from_secs(20);
        while !held.load(Ordering::SeqCst) && Instant::now() < limit {
            std::thread::yield_now();
        }
        for _ in 0..12 {
            s.spawn(try_it);
        }
        // Two find a place in the queue; the others are refused while the writer still stands.
        while results.lock().unwrap().len() < 10 && Instant::now() < limit {
            std::thread::yield_now();
        }
        let early = results.lock().unwrap().clone();
        closed.store(false, Ordering::SeqCst);
        early
    });
    assert!(refused_early.len() >= 10);
    assert!(refused_early.iter().all(|r| *r == Err(Error::Busy)));
    let good = results
        .into_inner()
        .unwrap()
        .into_iter()
        .filter(Result::is_ok)
        .count();
    assert!(good >= 2);
    assert_eq!(
        rig.log("secret.reveal").len(),
        good,
        "a refused request did nothing"
    );
}

#[test]
fn the_async_facade_keeps_the_record_of_a_caller_that_left() {
    let rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    let shared =
        Arc::new(Vault::open(&rig.dir.path().join("two.db"), rig.options.clone()).unwrap());
    shared.init(&sys(), ShareOptions::default()).unwrap();
    first_grants(&shared);
    let other = make(&shared, "b", "y").unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let facade = Arc::new(AsyncVault::new(shared.clone(), 4));
    rt.block_on(async {
        let i = other.clone();
        let got = facade
            .call(move |v| v.reveal(&user("ann"), &i, &ask(None)))
            .await;
        assert_eq!(password(&got.unwrap()), "y");
        let (tx, rx) = std::sync::mpsc::channel();
        let i = other.clone();
        let own = facade.clone();
        let call = async move {
            own.call(move |v| {
                tx.send(()).unwrap();
                v.reveal(&user("ann"), &i, &ask(None))
            })
            .await
        };
        // The caller goes away while the call runs.
        let task = tokio::spawn(call);
        tokio::task::spawn_blocking(move || rx.recv().unwrap())
            .await
            .unwrap();
        task.abort();
        let _ = task.await;
    });
    drop(rt); // waits for running blocking calls
    assert_eq!(successes(&shared, "secret.reveal"), 2);
    assert_eq!(rig.read(&id).unwrap(), "x");
}
