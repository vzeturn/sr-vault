//! Findings C1 and C2: a lasting row of the collection that is damaged or gone in the file is never given to the
//! caller as "was never set". It is lost, with its name, until it is written again or an owner removes it.
use crate::{common::*, review_recovery::*};
use std::time::Instant;
use sv_core::*;
use sv_types::*;

/// The key and the value of the row that `make` writes.
fn row_of(rig: &mut Rig, key: &str, ends: bool) -> (Vec<u8>, Vec<u8>) {
    let before = table(rig, "kv");
    let op = KvOp::Put {
        collection: "settings".into(),
        key: key.into(),
        value: SecretBytes::new(b"always".to_vec()),
        expires_at: ends.then(|| rig.v().now() + DAY),
        expected: None,
    };
    rig.v().kv_write(&sys(), vec![op], vec![]).unwrap();
    let after = table(rig, "kv");
    after.into_iter().find(|r| !before.contains(r)).unwrap()
}
fn says_nothing_is_set(rig: &Rig, key: &str) {
    let s = rig.v().status();
    assert_eq!(s.recovery, None, "one row does not ask for a recovery");
    assert!(
        !rig.log("store.damaged_row").is_empty(),
        "the core knows it"
    );
    let got = rig.v().kv_get("settings", key).map(|i| i.is_some());
    let list = rig.v().kv_list("settings", None, 10).map(|l| l.len());
    println!("kv_get: {got:?}, kv_list: {list:?}");
    assert_ne!(got, Ok(false), "a lost row is given as: never set");
    assert_ne!(list, Ok(0), "a list without the lost row is given as whole");
}

#[test]
fn a_setting_removed_from_the_file_is_not_the_same_as_none() {
    let mut rig = Rig::new();
    let (k, _) = row_of(&mut rig, "syslog", false);
    rig.attack(|t| put_raw(t, "kv", &k, None));
    says_nothing_is_set(&rig, "syslog");
}
/// No attacker: one wrong bit on the disk.
#[test]
fn a_setting_with_a_wrong_bit_is_not_the_same_as_none() {
    let mut rig = Rig::new();
    let (k, mut v) = row_of(&mut rig, "ldap", false);
    *v.last_mut().unwrap() ^= 1;
    rig.attack(|t| put_raw(t, "kv", &k, Some(&v)));
    says_nothing_is_set(&rig, "ldap");
}
/// Such rows are work that waits: end the sessions of somebody who lost a right. The server writes them without an
/// end, because the core promises this only for lasting rows.
#[test]
fn waiting_work_removed_from_the_file_is_not_the_same_as_done() {
    let mut rig = Rig::new();
    let (k, _) = row_of(&mut rig, "withdrawal", false);
    rig.attack(|t| put_raw(t, "kv", &k, None));
    says_nothing_is_set(&rig, "withdrawal");
}

type Raw = (Vec<u8>, Vec<u8>);
fn put(rig: &Rig, collection: &str, key: &str, expected: Option<u64>) -> Result<u64> {
    let op = KvOp::Put {
        collection: collection.into(),
        key: key.into(),
        value: SecretBytes::new(b"new".to_vec()),
        expires_at: None,
        expected,
    };
    Ok(rig.v().kv_write(&sys(), vec![op], vec![])?[0])
}
fn delete(rig: &Rig, key: &str, expected: Option<u64>) -> Result<()> {
    let (collection, key) = ("settings".into(), key.into());
    let op = KvOp::Delete {
        collection,
        key,
        expected,
    };
    rig.v().kv_write(&sys(), vec![op], vec![]).map(|_| ())
}
fn there(rig: &Rig, collection: &str, key: &str) -> Result<bool> {
    rig.v().kv_get(collection, key).map(|i| i.is_some())
}
fn lost(rig: &Rig) -> Vec<UnprovenRow> {
    let all = rig.v().unproven_collection(&user("owner")).unwrap();
    all.into_iter().filter(|r| r.lost).collect()
}
/// The one lost row is this one, and every call says so.
fn is_lost(rig: &Rig, key: &str) -> Id {
    assert_eq!(rig.v().status().recovery, None);
    let all = lost(rig);
    let names: Vec<_> = all
        .iter()
        .map(|r| (r.collection.as_str(), r.item.key.as_str()))
        .collect();
    assert_eq!(names, [("settings", key)]);
    assert_eq!(there(rig, "settings", key), Err(Error::Integrity));
    let list = rig.v().kv_list("settings", None, 10).err();
    assert_eq!(list, Some(Error::Integrity));
    assert_eq!(put(rig, "settings", key, Some(0)), Err(Error::Integrity));
    assert_eq!(put(rig, "settings", key, Some(1)), Err(Error::Integrity));
    assert_eq!(delete(rig, key, Some(1)), Err(Error::Integrity));
    all[0].id.clone()
}
/// Two settings, and the first one is gone in the file. "owner" has the role.
fn one_gone(rig: &mut Rig) -> Raw {
    rig.v()
        .put_grant(&sys(), role("owner", SystemRole::Owner))
        .unwrap();
    put(rig, "other", "a", Some(0)).unwrap();
    let row = row_of(rig, "syslog", false);
    put(rig, "settings", "ldap", Some(0)).unwrap();
    rig.attack(|t| put_raw(t, "kv", &row.0, None));
    row
}

#[test]
fn a_lost_row_closes_its_name_and_its_list_and_nothing_else() {
    let mut rig = Rig::new();
    one_gone(&mut rig);
    is_lost(&rig, "syslog");
    let named = &rig.log("store.damaged_row")[0];
    assert_eq!(named.target_name.as_deref(), Some("settings/syslog"));
    // The other rows answer, and a new name is free.
    assert_eq!(there(&rig, "settings", "ldap"), Ok(true));
    assert_eq!(there(&rig, "settings", "smtp"), Ok(false));
    assert_eq!(put(&rig, "settings", "smtp", Some(0)), Ok(1));
    assert_eq!(rig.v().kv_list("other", None, 10).unwrap().len(), 1);
    assert_eq!(there(&rig, "other", "b"), Ok(false));
    assert_eq!(put(&rig, "other", "b", Some(0)), Ok(1));
}
#[test]
fn a_lost_row_is_found_again_at_each_start_until_the_owner_removes_it() {
    let mut rig = Rig::new();
    one_gone(&mut rig);
    rig.reopen();
    rig.reopen();
    let id = is_lost(&rig, "syslog");
    // Only the owner, and there is nothing to confirm.
    let got = rig.v().remove_unproven_row(&user("ann"), &id);
    assert_eq!(got, Err(Error::Denied));
    let got = rig.v().confirm_unproven(&user("owner"), &id);
    assert_eq!(got, Err(Error::NotFound));
    is_lost(&rig, "syslog");
    rig.v().remove_unproven_row(&user("owner"), &id).unwrap();
    let event = &rig.log("collection.remove")[0];
    assert_eq!(event.target_name.as_deref(), Some("settings/syslog"));
    for _ in 0..2 {
        assert_eq!(lost(&rig), []);
        assert_eq!(there(&rig, "settings", "syslog"), Ok(false));
        assert_eq!(rig.v().kv_list("settings", None, 10).unwrap().len(), 1);
        rig.reopen();
    }
    assert_eq!(put(&rig, "settings", "syslog", Some(0)), Ok(1));
    let got = rig.v().remove_unproven_row(&user("owner"), &id);
    assert_eq!(got, Err(Error::NotFound), "twice");
}
#[test]
fn a_write_without_a_condition_takes_the_place_of_a_lost_row() {
    for remove in [false, true] {
        let mut rig = Rig::new();
        one_gone(&mut rig);
        match remove {
            true => delete(&rig, "syslog", None).unwrap(),
            false => _ = put(&rig, "settings", "syslog", None).unwrap(),
        }
        for _ in 0..2 {
            assert_eq!(lost(&rig), []);
            assert_eq!(there(&rig, "settings", "syslog"), Ok(!remove));
            assert!(rig.v().kv_list("settings", None, 10).is_ok());
            rig.reopen();
        }
    }
}
#[test]
fn an_old_version_put_back_is_a_lost_row() {
    let mut rig = Rig::new();
    let old = row_of(&mut rig, "syslog", false);
    put(&rig, "settings", "syslog", Some(1)).unwrap();
    rig.attack(|t| put_raw(t, "kv", &old.0, Some(&old.1)));
    assert_eq!(there(&rig, "settings", "syslog"), Err(Error::Integrity));
}
#[test]
fn a_damaged_row_with_an_end_is_left_out_and_harms_nobody() {
    for gone in [false, true] {
        let mut rig = Rig::new();
        let (k, mut v) = row_of(&mut rig, "session", true);
        put(&rig, "settings", "ldap", Some(0)).unwrap();
        *v.last_mut().unwrap() ^= 1;
        rig.attack(|t| put_raw(t, "kv", &k, (!gone).then_some(&v[..])));
        assert!(!rig.log("store.damaged_row").is_empty());
        assert_eq!(rig.v().unproven_collection(&sys()).unwrap(), []);
        assert_eq!(there(&rig, "settings", "session"), Ok(false));
        assert_eq!(rig.v().kv_list("settings", None, 10).unwrap().len(), 1);
        assert_eq!(put(&rig, "settings", "session", Some(0)), Ok(1));
    }
}
#[test]
fn what_the_server_deletes_is_no_loss() {
    let mut rig = Rig::new();
    let (k, v) = row_of(&mut rig, "syslog", false);
    delete(&rig, "syslog", Some(1)).unwrap();
    // A lasting row that got an end and is over.
    put(&rig, "settings", "short", Some(0)).unwrap();
    let op = KvOp::Put {
        collection: "settings".into(),
        key: "short".into(),
        value: SecretBytes::new(Vec::new()),
        expires_at: Some(rig.v().now() + 1000),
        expected: Some(1),
    };
    rig.v().kv_write(&sys(), vec![op], vec![]).unwrap();
    rig.pass(2000);
    rig.v().kv_purge_expired().unwrap();
    rig.reopen();
    let nothing = |rig: &Rig| {
        assert_eq!(rig.v().unproven_collection(&sys()).unwrap(), []);
        assert_eq!(there(rig, "settings", "syslog"), Ok(false));
        assert_eq!(there(rig, "settings", "short"), Ok(false));
        assert_eq!(rig.v().kv_list("settings", None, 10).unwrap().len(), 0);
    };
    nothing(&rig);
    // The deleted row put back into the file is not used and is no loss either.
    rig.attack(|t| put_raw(t, "kv", &k, Some(&v)));
    nothing(&rig);
}
/// The accept makes a new tree, which does not know the row.
#[test]
fn an_accept_does_not_forget_a_lost_row() {
    for gone in [false, true] {
        let mut rig = Rig::new();
        let (k, mut v) = row_of(&mut rig, "syslog", false);
        *v.last_mut().unwrap() ^= 1;
        spoil(&mut rig, |t| {
            put_raw(t, "kv", &k, (!gone).then_some(&v[..]))
        });
        unseal(rig.v(), &rig.shares);
        assert_eq!(accept_owner(&rig).missing, 1);
        is_lost(&rig, "syslog");
        rig.reopen();
        is_lost(&rig, "syslog");
        // A second accept.
        spoil(&mut rig, |_| {});
        unseal(rig.v(), &rig.shares);
        assert_eq!(accept_owner(&rig).missing, 1);
        rig.reopen();
        let id = is_lost(&rig, "syslog");
        rig.v().remove_unproven_row(&user("owner"), &id).unwrap();
        rig.reopen();
        assert_eq!(lost(&rig), []);
        assert_eq!(there(&rig, "settings", "syslog"), Ok(false));
    }
}
/// The version with an end was in the file before the row lasted. A recovery removes rows with an end.
#[test]
fn an_accept_does_not_take_a_lasting_row_for_one_with_an_end() {
    let mut rig = Rig::new();
    let old = row_of(&mut rig, "syslog", true);
    put(&rig, "settings", "syslog", Some(1)).unwrap();
    spoil(&mut rig, |t| put_raw(t, "kv", &old.0, Some(&old.1)));
    unseal(rig.v(), &rig.shares);
    accept_owner(&rig);
    is_lost(&rig, "syslog");
}
/// The record that named the row cannot be read any more.
#[test]
fn a_lost_row_that_nobody_can_name_closes_what_is_not_there() {
    let mut rig = Rig::new();
    rig.v()
        .put_grant(&sys(), role("owner", SystemRole::Owner))
        .unwrap();
    put(&rig, "settings", "ldap", Some(0)).unwrap();
    let ends = row_of(&mut rig, "count", true);
    let before = table(&mut rig, "audit");
    let (k, _) = row_of(&mut rig, "syslog", false);
    let records = table(&mut rig, "audit");
    rig.attack(|t| {
        for (k, v) in records.iter().filter(|r| !before.contains(r)) {
            let mut v = v.clone();
            *v.last_mut().unwrap() ^= 1;
            put_raw(t, "audit", k, Some(&v));
        }
        put_raw(t, "kv", &k, None);
        put_raw(t, "kv", &ends.0, Some(&ends.1));
    });
    let check = |rig: &Rig| {
        assert_eq!(rig.v().status().recovery, None);
        let all = lost(rig);
        assert_eq!(all.len(), 1);
        assert_eq!((&*all[0].collection, &*all[0].item.key), ("", ""));
        // What is there answers: people can sign in, and the owner sees the loss.
        assert_eq!(there(rig, "settings", "ldap"), Ok(true));
        assert_eq!(there(rig, "sessions", "s"), Ok(false));
        assert_eq!(there(rig, "settings", "syslog"), Err(Error::Integrity));
        let list = rig.v().kv_list("settings", None, 10).err();
        assert_eq!(list, Some(Error::Integrity));
        let new = put(rig, "settings", "syslog", Some(0));
        assert_eq!(new, Err(Error::Integrity));
        let new = put(rig, "new", "syslog", Some(0));
        assert_eq!(new, Err(Error::Integrity));
        all[0].id.clone()
    };
    check(&rig);
    rig.reopen();
    let id = check(&rig);
    rig.v().remove_unproven_row(&user("owner"), &id).unwrap();
    for _ in 0..2 {
        assert_eq!(lost(&rig), []);
        assert_eq!(there(&rig, "settings", "syslog"), Ok(false));
        assert_eq!(rig.v().kv_list("settings", None, 10).unwrap().len(), 2);
        rig.reopen();
    }
}
/// Prints times and compares nothing: `cargo test --release -- --ignored --nocapture ten_thousand`.
#[test]
#[ignore = "a measurement"]
fn unseal_with_ten_thousand_lasting_rows() {
    let mut rig = Rig::new();
    for part in 0..100 {
        let op = |n: usize| KvOp::Put {
            collection: "settings".into(),
            key: format!("k{part}-{n}"),
            value: SecretBytes::new(vec![7; 200]),
            expires_at: None,
            expected: None,
        };
        let ops = (0..100).map(op).collect();
        rig.v().kv_write(&sys(), ops, vec![]).unwrap();
    }
    let time = |rig: &mut Rig, what: &str| {
        let mut all: Vec<_> = (0..7)
            .map(|_| {
                rig.open();
                let start = Instant::now();
                unseal(rig.v(), &rig.shares);
                start.elapsed().as_micros()
            })
            .collect();
        all.sort_unstable();
        println!("unseal, 10000 rows, {what}: median {} us", all[3]);
    };
    time(&mut rig, "all good");
    let k = table(&mut rig, "kv")[0].0.clone();
    rig.attack(|t| put_raw(t, "kv", &k, None));
    time(&mut rig, "one gone");
}
