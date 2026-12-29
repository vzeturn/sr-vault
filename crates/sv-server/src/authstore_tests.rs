#![allow(clippy::unwrap_used, clippy::panic)]
use super::*;
use std::sync::atomic::{AtomicI64, Ordering};
use sv_core::{AuditFilter, Options, ShareOptions};

const T0: i64 = 1_800_000_000_000;

struct Fixture {
    dir: tempfile::TempDir,
    vault: Arc<Vault>,
    now: Arc<AtomicI64>,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let now = Arc::new(AtomicI64::new(T0));
    let clock = Arc::clone(&now);
    let options = Options {
        clock: Arc::new(move || clock.load(Ordering::SeqCst)),
        ..Options::default()
    };
    let vault = Arc::new(Vault::open(&dir.path().join("v.db"), options).unwrap());
    let shares = ShareOptions::default();
    vault.init(&Context::system("test"), shares).unwrap();
    Fixture { dir, vault, now }
}

/// The time of the vault does not go back with the clock (`clock_was_set` aside). What is made after that lasts as long as
/// it should, no longer, and what had ended does not come back.
#[test]
fn a_record_lasts_its_time_after_the_clock_went_back() {
    const HOUR: i64 = 3_600_000;
    let f = fixture();
    let s = VaultStore::new(f.vault.clone());
    let t = Table::Session;
    assert!(s.insert_new(t, "old", b"1", Some(T0 + HOUR), T0).unwrap());
    let wrong = T0 + 7 * HOUR;
    f.now.store(wrong, Ordering::SeqCst);
    assert!(
        s.insert_new(t, "wrong", b"1", Some(wrong + HOUR), wrong)
            .unwrap()
    );
    f.now.store(T0, Ordering::SeqCst);
    assert!(s.insert_new(t, "new", b"1", Some(T0 + HOUR), T0).unwrap());
    assert!(s.replace(t, "new", b"1", b"2", T0).unwrap());
    assert!(s.get(t, "old", T0).unwrap().is_none());
    assert!(s.get(t, "wrong", T0).unwrap().is_some());
    assert_eq!(s.purge_expired(T0).unwrap(), 1);
    assert_eq!(s.get(t, "new", T0).unwrap().unwrap().as_slice(), b"2");
    // An hour later in the vault nothing of it is left. Made with an end that lies behind it, it was never there.
    f.now.store(wrong + HOUR + 60_000, Ordering::SeqCst);
    assert!(s.get(t, "new", T0 + HOUR).unwrap().is_none());
    assert!(s.get(t, "wrong", T0 + HOUR).unwrap().is_none());
    f.now.store(T0, Ordering::SeqCst);
    assert!(s.insert_new(t, "past", b"1", Some(T0 - 1), T0).unwrap());
    assert!(s.get(t, "past", T0).unwrap().is_none());
}

#[test]
fn behaves_like_the_memory_store() {
    let f = fixture();
    let stores: [Box<dyn Store>; 2] = [
        Box::new(MemoryStore::default()),
        Box::new(VaultStore::new(f.vault.clone())),
    ];
    for s in stores {
        f.now.store(T0, Ordering::SeqCst);
        let t = Table::Session;
        assert!(s.insert_new(t, "a", b"1", Some(T0 + 10), T0).unwrap());
        assert!(!s.insert_new(t, "a", b"2", Some(T0 + 99), T0).unwrap());
        assert!(s.insert_new(Table::Totp, "a", b"other", None, T0).unwrap());
        assert_eq!(s.get(t, "a", T0).unwrap().unwrap().as_slice(), b"1");
        assert!(!s.replace(t, "a", b"wrong", b"3", T0).unwrap());
        assert!(s.replace(t, "a", b"1", b"3", T0).unwrap());
        assert!(!s.replace(t, "none", b"1", b"3", T0).unwrap());
        assert_eq!(s.list(t, T0).unwrap()[0].0, "a");
        assert_eq!(s.count(t).unwrap(), 1);
        // The replaced record keeps its end.
        f.now.store(T0 + 10, Ordering::SeqCst);
        assert!(s.get(t, "a", T0 + 10).unwrap().is_none());
        assert!(!s.replace(t, "a", b"3", b"4", T0 + 10).unwrap());
        assert!(s.take(t, "a", T0 + 10).unwrap().is_none());
        assert!(s.insert_new(t, "a", b"5", Some(T0 + 99), T0 + 10).unwrap());
        assert!(s.insert_new(t, "b", b"6", Some(T0 + 11), T0 + 10).unwrap());
        f.now.store(T0 + 11, Ordering::SeqCst);
        assert_eq!(s.purge_expired(T0 + 11).unwrap(), 1);
        assert_eq!(s.take(t, "a", T0 + 11).unwrap().unwrap().as_slice(), b"5");
        assert!(s.take(t, "a", T0 + 11).unwrap().is_none());
        assert_eq!(s.count(Table::Totp).unwrap(), 1);
    }
}

#[test]
fn of_many_takers_only_one_gets_the_record() {
    let f = fixture();
    let s = VaultStore::new(f.vault.clone());
    for round in 0..5 {
        let key = format!("k{round}");
        s.insert_new(Table::EnrolCode, &key, b"x", Some(T0 + 99), T0)
            .unwrap();
        let won: usize = std::thread::scope(|scope| {
            let all: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| s.take(Table::EnrolCode, &key, T0).unwrap().is_some()))
                .collect();
            all.into_iter()
                .map(|t| usize::from(t.join().unwrap()))
                .sum()
        });
        assert_eq!(won, 1);
    }
}

#[test]
fn list_gives_more_than_one_page() {
    let f = fixture();
    let s = VaultStore::new(f.vault.clone());
    let put = |n: usize| KvOp::Put {
        collection: collection(Table::Session),
        key: row(&n.to_string()),
        value: wrap(&n.to_string(), b"v"),
        expires_at: None,
        expected: None,
    };
    // Few transactions, because each one waits for the disk.
    let all: Vec<usize> = (0..PAGE + 7).collect();
    for part in all.chunks(100) {
        let ops = part.iter().map(|n| put(*n)).collect();
        f.vault
            .kv_write(&Context::system("test"), ops, Vec::new())
            .unwrap();
    }
    assert_eq!(s.count(Table::Session).unwrap(), PAGE + 7);
}

#[test]
fn neither_keys_nor_values_reach_the_disk_in_clear() {
    let f = fixture();
    let s = VaultStore::new(f.vault.clone());
    s.insert_new(
        Table::LocalAccount,
        "planted-name",
        b"planted-value",
        None,
        T0,
    )
    .unwrap();
    let raw = std::fs::read(f.dir.path().join("v.db")).unwrap();
    for planted in ["planted-name", "planted-value", "LocalAccount"] {
        assert!(!raw.windows(planted.len()).any(|w| w == planted.as_bytes()));
    }
}

#[test]
fn a_sealed_vault_answers_with_its_own_code() {
    let f = fixture();
    let s = VaultStore::new(f.vault.clone());
    f.vault.seal(&Context::system("test")).unwrap();
    let e = s.get(Table::Session, "a", T0).unwrap_err();
    assert_eq!(e.0, "sealed");
}

#[test]
fn a_change_has_exactly_one_audit_record() {
    let f = fixture();
    let s = VaultStore::new(f.vault.clone());
    let ctx = Context::system("test");
    let event = |a: &str| AuditEvent::new(a, Outcome::Success);
    let log = |a: &str| {
        let filter = AuditFilter {
            action: Some(a.into()),
            ..AuditFilter::default()
        };
        let all = f.vault.audit_query(&ctx, &filter, None, 10).unwrap().items;
        all.iter().map(|r| r.outcome).collect::<Vec<_>>()
    };
    let denials = Denials::default();
    let machine = Change::Put(Table::Machine);
    // Two writes, one record.
    audited_in(&f.vault, &denials, &ctx, machine, event("t.two"), || {
        s.insert_new(Table::Machine, "a", b"1", None, T0)?;
        s.insert_new(Table::Machine, "b", b"1", None, T0)?;
        Ok::<_, StoreErrorOr>(())
    })
    .unwrap();
    assert_eq!(log("t.two"), [Outcome::Success]);
    // Nothing to write: still recorded.
    audited_in(&f.vault, &denials, &ctx, machine, event("t.none"), || {
        Ok::<_, Fail>(())
    })
    .unwrap();
    assert_eq!(log("t.none"), [Outcome::Success]);
    // Refused: recorded as a failure only.
    let r = audited_in(&f.vault, &denials, &ctx, machine, event("t.bad"), || {
        Err::<(), _>(Fail::conflict())
    });
    assert_eq!(r, Err(Fail::conflict()));
    assert_eq!(log("t.bad"), [Outcome::Failure]);
    // The next write of this thread carries no old record.
    s.insert_new(Table::Machine, "c", b"1", None, T0).unwrap();
    assert_eq!(log("t.bad").len() + log("t.two").len(), 2);
}

/// R8, R9. A write that is not the change never carries its record: here the session of the administrator, whose "last
/// seen" is written on the way.
#[test]
fn another_write_never_carries_the_record() {
    let f = fixture();
    let s = VaultStore::new(f.vault.clone());
    let ctx = Context::system("test");
    let log = |a: &str| {
        let filter = AuditFilter {
            action: Some(a.into()),
            ..AuditFilter::default()
        };
        f.vault.audit_query(&ctx, &filter, None, 10).unwrap().items
    };
    let denials = Denials::default();
    let run = |name: &str, change: &dyn Fn() -> Result<(), StoreErrorOr>| {
        let event = AuditEvent::new(name, Outcome::Success);
        let to = Change::Put(Table::Machine);
        audited_in(&f.vault, &denials, &ctx, to, event, change)
    };
    let stop = || StoreErrorOr(StoreError("test"));
    s.insert_new(Table::Session, "me", b"1", Some(T0 + 99), T0)
        .unwrap();
    s.insert_new(Table::Machine, "old", b"1", None, T0).unwrap();

    // Every other kind of write, and then the change does not happen.
    let r = run("t.stopped", &|| {
        assert!(s.replace(Table::Session, "me", b"1", b"1", T0)?);
        s.insert_new(Table::MachineIndex, "a", b"1", None, T0)?;
        s.take(Table::Machine, "old", T0)?;
        s.purge_expired(T0)?;
        Err(stop())
    });
    assert!(r.is_err());
    let all = log("t.stopped");
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].outcome, Outcome::Failure);
    assert!(!all[0].details.contains_key("changed"));

    // A change that does not find its place wrote nothing.
    let r = run("t.clash", &|| {
        s.insert_new(Table::Machine, "new", b"1", None, T0)?;
        Ok(())
    });
    assert!(r.is_ok());
    let r = run("t.clash", &|| {
        assert!(!s.insert_new(Table::Machine, "new", b"2", None, T0)?);
        Err(stop())
    });
    assert!(r.is_err());
    let all: Vec<_> = log("t.clash").iter().map(|r| r.outcome).collect();
    assert_eq!(all.len(), 2);
    assert!(all.contains(&Outcome::Failure) && all.contains(&Outcome::Success));

    // The change happened, and what belongs to it did not: both are told.
    let r = run("t.partly", &|| {
        s.insert_new(Table::Machine, "half", b"1", None, T0)?;
        Err(stop())
    });
    assert!(r.is_err());
    let all = log("t.partly");
    let partly =
        |r: &&sv_types::AuditRecord| r.details.get("changed").is_some_and(|c| c == "partly");
    assert_eq!(all.len(), 2);
    assert_eq!(all.iter().filter(partly).count(), 1);

    // Nothing stays behind for the next request on this thread, not even after a panic.
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run("t.panic", &|| panic!("made up"))
    }));
    assert!(r.is_err());
    s.insert_new(Table::Machine, "later", b"1", None, T0)
        .unwrap();
    assert_eq!(log("t.panic").len(), 0);
}

struct StoreErrorOr(StoreError);
impl From<StoreError> for StoreErrorOr {
    fn from(e: StoreError) -> Self {
        Self(e)
    }
}
impl From<StoreErrorOr> for Fail {
    fn from(e: StoreErrorOr) -> Self {
        sv_auth::AuthError::Store(e.0).into()
    }
}

fn records(f: &Fixture) -> u64 {
    f.vault.audit_head().unwrap().seq
}
const TOTP: &str = r#"{"secret":"c2VlZA","last_step":7,"wrong":0,"wrong_microsoft":0,"unseen":0,"enrolled_by":null}"#;

#[test]
fn a_used_code_is_kept_beside_the_factor_and_not_in_the_chain() {
    let f = fixture();
    let s = VaultStore::new(f.vault.clone());
    let t = Table::Totp;
    let first = TOTP.as_bytes();
    assert!(s.insert_new(t, "person", first, None, T0).unwrap());
    let before = records(&f);
    let used = TOTP.replace(":7", ":8");
    assert!(s.replace(t, "person", first, used.as_bytes(), T0).unwrap());
    // The code was used: what was read before that is old now.
    assert!(!s.replace(t, "person", first, used.as_bytes(), T0).unwrap());
    assert_eq!(records(&f), before, "a used code is no record of the chain");
    let again = VaultStore::new(f.vault.clone());
    assert_eq!(
        *again.get(t, "person", T0).unwrap().unwrap(),
        used.as_bytes()
    );
    assert_eq!(*again.list(t, T0).unwrap()[0].1, used.as_bytes());

    // A change of the lasting part is a record, and the count comes along.
    let other = used.replace("c2VlZA", "b3RoZXI");
    assert!(
        s.replace(t, "person", used.as_bytes(), other.as_bytes(), T0)
            .unwrap()
    );
    assert_eq!(records(&f), before + 1);
    assert_eq!(*s.get(t, "person", T0).unwrap().unwrap(), other.as_bytes());

    // Both rows go, so a new factor begins with its own count.
    assert_eq!(*s.take(t, "person", T0).unwrap().unwrap(), other.as_bytes());
    assert!(
        f.vault
            .kv_list("auth/Totp.use", None, 9)
            .unwrap()
            .is_empty()
    );
    assert!(s.insert_new(t, "person", first, None, T0).unwrap());
    assert_eq!(*s.get(t, "person", T0).unwrap().unwrap(), first);
}

#[test]
fn a_lost_count_lets_no_old_code_in() {
    let f = fixture();
    let t = Table::Totp;
    let s = VaultStore::new(f.vault.clone());
    assert!(
        s.insert_new(t, "person", TOTP.as_bytes(), None, T0)
            .unwrap()
    );
    let gone = KvOp::Delete {
        collection: "auth/Totp.use".into(),
        key: row("person"),
        expected: None,
    };
    f.vault
        .kv_write(&Context::system("test"), vec![gone], vec![])
        .unwrap();
    let step = format!(":{}", T0 / 30_000 + 1);
    let whole = TOTP.replace(":7", &step);
    // The time goes on, the floor of an open store does not: else a code of now would never work.
    f.now.store(T0 + 90_000, Ordering::SeqCst);
    assert_eq!(*s.get(t, "person", T0).unwrap().unwrap(), whole.as_bytes());
    let used = TOTP.replace(":7", &format!(":{}", T0 / 30_000 + 3));
    assert!(
        s.replace(t, "person", whole.as_bytes(), used.as_bytes(), T0)
            .unwrap()
    );
    assert_eq!(*s.get(t, "person", T0).unwrap().unwrap(), used.as_bytes());
}

#[test]
fn of_two_uses_of_a_code_one_wins() {
    let f = fixture();
    let s = VaultStore::new(f.vault.clone());
    let t = Table::Totp;
    assert!(
        s.insert_new(t, "person", TOTP.as_bytes(), None, T0)
            .unwrap()
    );
    let used = TOTP.replace(":7", ":8");
    let won: usize = std::thread::scope(|scope| {
        let use_it = || {
            s.replace(t, "person", TOTP.as_bytes(), used.as_bytes(), T0)
                .unwrap()
        };
        let all: Vec<_> = (0..8).map(|_| scope.spawn(use_it)).collect();
        all.into_iter()
            .map(|h| usize::from(h.join().unwrap()))
            .sum()
    });
    assert_eq!(won, 1);
}

#[test]
fn a_record_of_an_older_version_moves_at_its_next_use() {
    let f = fixture();
    let t = Table::Totp;
    let old = KvOp::Put {
        collection: collection(t),
        key: row("person"),
        value: wrap("person", TOTP.as_bytes()),
        expires_at: None,
        expected: Some(0),
    };
    f.vault
        .kv_write(&Context::system("test"), vec![old], vec![])
        .unwrap();
    let s = VaultStore::new(f.vault.clone());
    assert_eq!(*s.get(t, "person", T0).unwrap().unwrap(), TOTP.as_bytes());
    let mut now = TOTP.to_owned();
    for step in [8, 9, 10] {
        let next = TOTP.replace(":7", &format!(":{step}"));
        assert!(
            s.replace(t, "person", now.as_bytes(), next.as_bytes(), T0)
                .unwrap()
        );
        assert_eq!(*s.get(t, "person", T0).unwrap().unwrap(), next.as_bytes());
        now = next;
    }
    let main = f
        .vault
        .kv_get(&collection(t), &row("person"))
        .unwrap()
        .unwrap();
    assert_eq!(
        main.revision, 2,
        "only the first use writes the lasting row"
    );
}

/// Requests of a Microsoft sign-in stay in memory, and the ones of a test and of a real sign-in are strangers.
#[test]
fn open_requests_of_microsoft_are_neither_on_the_disk_nor_shared_with_the_test() {
    let f = fixture();
    let real = SplitStore::new(f.vault.clone(), 0);
    let test = real.beside();
    let t = Table::OidcRequest;
    assert!(real.insert_new(t, "a", b"real", Some(T0 + 10), T0).unwrap());
    assert!(test.insert_new(t, "a", b"test", Some(T0 + 10), T0).unwrap());
    assert_eq!(VaultStore::new(f.vault.clone()).count(t).unwrap(), 0);
    assert_eq!(test.take(t, "a", T0).unwrap().unwrap().as_slice(), b"test");
    assert_eq!(real.get(t, "a", T0).unwrap().unwrap().as_slice(), b"real");
    assert_eq!(test.count(t).unwrap(), 0);
    assert!(test.insert_new(t, "b", b"x", Some(T0 + 10), T0).unwrap());
    assert!(test.purge_expired(T0 + 10).unwrap() >= 1);
    // Everything else is the same storage: a test uses the accepted signing keys.
    let kept = Table::OidcKeys;
    assert!(real.insert_new(kept, "k", b"key", None, T0).unwrap());
    assert_eq!(test.get(kept, "k", T0).unwrap().unwrap().as_slice(), b"key");
}

#[test]
fn the_tables_without_an_end_are_named_to_the_vault() {
    let named = crate::state::lasting();
    for t in LASTING {
        assert_eq!(named.iter().filter(|c| **c == collection(t)).count(), 1);
    }
    assert_eq!(named.len(), LASTING.len() + 5);
}

/// Every test that writes such a record would show a table that somebody forgot to name.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "name it in LASTING")]
fn a_record_without_an_end_needs_a_named_table() {
    let s = VaultStore::new(fixture().vault);
    let _ = s.insert_new(Table::EnrolCode, "a", b"1", None, T0);
}
