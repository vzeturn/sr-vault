//! Findings N2 and r5 for the key-value collection: settings, accounts and machines follow the same rule as
//! grants. A recovery switches them off and lists them; what has an end does not survive.
use crate::{common::*, review_recovery::*};
use sv_core::*;
use sv_types::*;

fn put(rig: &Rig, collection: &str, key: &str, value: &str, expires_at: Option<i64>) {
    let op = KvOp::Put {
        collection: collection.into(),
        key: key.into(),
        value: SecretBytes::new(value.as_bytes().to_vec()),
        expires_at,
        expected: None,
    };
    rig.v().kv_write(&sys(), vec![op], vec![]).unwrap();
}
fn delete(rig: &Rig, collection: &str, key: &str) {
    let op = KvOp::Delete {
        collection: collection.into(),
        key: key.into(),
        expected: None,
    };
    rig.v().kv_write(&sys(), vec![op], vec![]).unwrap();
}
fn get(rig: &Rig, collection: &str, key: &str) -> Option<String> {
    let item = rig.v().kv_get(collection, key).unwrap()?;
    Some(String::from_utf8(item.value.expose().to_vec()).unwrap())
}
fn off(rig: &Rig) -> Vec<UnprovenRow> {
    rig.v().unproven_collection(&user("owner")).unwrap()
}
fn of_key(rig: &Rig, key: &str) -> UnprovenRow {
    off(rig).into_iter().find(|r| r.item.key == key).unwrap()
}
/// Without the head nobody knows what was cut off: one entry without a name closes what is not there, until
/// the owner has looked and removes it.
fn owner_removes_the_unnamed(rig: &Rig) {
    let all = off(rig).into_iter().filter(|r| r.lost);
    let unnamed: Vec<_> = all.filter(|r| r.item.key.is_empty()).collect();
    assert_eq!(unnamed.len(), 1);
    let none = rig.v().kv_get("settings", "never set").err();
    assert_eq!(none, Some(Error::Integrity));
    rig.v()
        .remove_unproven_row(&user("owner"), &unnamed[0].id)
        .unwrap();
}
/// The raw row that a change just made or changed.
fn row_of(rig: &mut Rig, change: impl FnOnce(&Rig)) -> Row {
    let before = table(rig, "kv");
    change(rig);
    let after = table(rig, "kv");
    after.into_iter().find(|r| !before.contains(r)).unwrap()
}

#[test]
fn a_removed_account_put_back_is_off_and_listed() {
    let mut rig = Rig::new();
    put(&rig, "settings", "ldap", "good", None);
    let (k, old) = row_of(&mut rig, |r| put(r, "accounts", "eve", "hash", None));
    delete(&rig, "accounts", "eve");
    spoil(&mut rig, |t| put_raw(t, "kv", &k, Some(&old)));
    in_recovery(&rig);
    assert_eq!(
        rig.v().kv_get("settings", "ldap").err(),
        Some(Error::Recovery)
    );
    let got = accept_owner(&rig);
    assert_eq!(
        (got.collection_unproven, got.missing, got.unreadable),
        (2, 0, 0)
    );
    for _ in 0..2 {
        assert_eq!(get(&rig, "accounts", "eve"), None);
        assert!(rig.v().kv_list("accounts", None, 10).unwrap().is_empty());
        // Nothing speaks against this one, and it is off all the same.
        assert_eq!(get(&rig, "settings", "ldap"), None);
        assert_eq!(of_key(&rig, "ldap").chain, ChainSays::Nothing);
        assert_eq!(off(&rig).len(), 2);
        let row = of_key(&rig, "eve");
        assert_eq!(
            (row.collection.as_str(), row.chain),
            ("accounts", ChainSays::Removed)
        );
        assert_eq!(
            (row.item.key.as_str(), row.item.value.expose()),
            ("eve", &b"hash"[..])
        );
        let log = rig.log("collection.unproven");
        let of_eve = |r: &&AuditRecord| r.target_id.as_deref() == Some(row.id.as_str());
        let named = log.iter().find(of_eve).unwrap();
        assert_eq!(named.target_name.as_deref(), Some("accounts/eve"));
        assert_eq!(named.details["chain"], "removed later");
        rig.reopen();
    }
    // Another recovery names both again, and still knows what the first one found.
    spoil(&mut rig, |_| ());
    in_recovery(&rig);
    assert_eq!(accept_owner(&rig).collection_unproven, 2);
    assert_eq!((get(&rig, "accounts", "eve"), off(&rig).len()), (None, 2));
    assert_eq!(of_key(&rig, "eve").chain, ChainSays::Removed);

    let owner = user("owner");
    let ldap = of_key(&rig, "ldap").id;
    rig.v().confirm_unproven(&owner, &ldap).unwrap();
    assert_eq!(get(&rig, "settings", "ldap").as_deref(), Some("good"));
    let id = off(&rig)[0].id.clone();
    for nobody in ["ann", "stranger"] {
        let by = user(nobody);
        assert_eq!(rig.v().unproven_collection(&by).err(), Some(Error::Denied));
        assert_eq!(rig.v().confirm_unproven(&by, &id), Err(Error::Denied));
        assert_eq!(rig.v().remove_unproven_row(&by, &id), Err(Error::Denied));
    }
    rig.v().remove_unproven_row(&owner, &id).unwrap();
    assert_eq!(
        rig.v().remove_unproven_row(&owner, &id),
        Err(Error::NotFound)
    );
    assert_eq!(rig.log("collection.remove").len(), 1);
    assert!(off(&rig).is_empty());
    spoil(&mut rig, |t| put_raw(t, "kv", &k, Some(&old)));
    in_recovery(&rig);
    accept_owner(&rig);
    assert_eq!(of_key(&rig, "eve").chain, ChainSays::Removed);
    assert!(rig.check().ok);
}

#[test]
fn an_older_setting_is_off_until_an_owner_confirms_it() {
    let mut rig = Rig::new();
    let (k, old) = row_of(&mut rig, |r| put(r, "settings", "ldap", "old", None));
    put(&rig, "settings", "ldap", "new", None);
    spoil(&mut rig, |t| put_raw(t, "kv", &k, Some(&old)));
    in_recovery(&rig);
    assert_eq!(accept_owner(&rig).collection_unproven, 1);
    assert_eq!(get(&rig, "settings", "ldap"), None);
    let row = off(&rig).remove(0);
    assert_eq!(
        (row.chain, row.item.value.expose()),
        (ChainSays::Changed, &b"old"[..])
    );

    // A newer one under the same name is never replaced.
    put(&rig, "settings", "ldap", "typed again", None);
    let owner = user("owner");
    let taken = rig.v().confirm_unproven(&owner, &row.id);
    assert!(matches!(taken, Err(Error::Conflict(_))));
    assert_eq!(
        get(&rig, "settings", "ldap").as_deref(),
        Some("typed again")
    );
    delete(&rig, "settings", "ldap");
    assert_eq!(off(&rig).len(), 1, "a delete does not touch what is off");
    rig.v().confirm_unproven(&owner, &row.id).unwrap();
    assert_eq!(
        rig.v().confirm_unproven(&owner, &row.id),
        Err(Error::NotFound)
    );
    for _ in 0..2 {
        assert_eq!(get(&rig, "settings", "ldap").as_deref(), Some("old"));
        assert!(off(&rig).is_empty());
        rig.reopen();
    }
    // Another recovery starts again, also for what the owner confirmed.
    spoil(&mut rig, |_| ());
    in_recovery(&rig);
    let got = accept_owner(&rig);
    assert_eq!((got.collection_unproven, got.missing), (1, 0));
    assert_eq!(get(&rig, "settings", "ldap"), None);
}

#[test]
fn an_ended_row_does_not_hold_the_name_of_one_that_is_off() {
    let mut rig = Rig::new();
    put(&rig, "codes", "x", "lasts", None);
    lose_head(&mut rig);
    accept(&rig, Some(&role("owner", SystemRole::Owner))).unwrap();
    put(&rig, "codes", "x", "short", Some(rig.v().now() + MINUTE));
    rig.pass(HOUR);
    let id = off(&rig)[0].id.clone();
    rig.v().confirm_unproven(&sys(), &id).unwrap();
    rig.reopen();
    assert_eq!(get(&rig, "codes", "x").as_deref(), Some("lasts"));
    assert!(rig.check().ok);
}

#[test]
fn with_a_lost_head_every_setting_and_account_is_off() {
    let mut rig = Rig::new();
    put(&rig, "settings", "a", "1", None);
    put(&rig, "accounts", "b", "2", None);
    put(&rig, "sessions", "c", "3", Some(rig.v().now() + DAY));
    // Removed, but the removal is cut off and the row put back only after the accept.
    let (k, old) = row_of(&mut rig, |r| put(r, "accounts", "eve", "4", None));
    let seq = rig.v().audit_head().unwrap().seq;
    delete(&rig, "accounts", "eve");
    rig.close();
    let cut: Vec<_> = rows(&rig.path(), "audit")
        .into_iter()
        .filter(|(k, _)| u64::from_be_bytes(k[..].try_into().unwrap()) > seq)
        .collect();
    raw(&mut rig, |t| {
        put_raw(t, "meta", b"audit_head", None);
        cut.iter().for_each(|(k, _)| put_raw(t, "audit", k, None));
    });
    unseal(rig.v(), &rig.shares);
    let got = accept(&rig, Some(&role("owner", SystemRole::Owner))).unwrap();
    assert_eq!((got.collection_unproven, got.missing), (2, 1));
    assert!(got.lost_unnamed);
    owner_removes_the_unnamed(&rig);
    // The chain that is left knows of "eve" and not of the removal: a lost row.
    let (lost, there): (Vec<_>, Vec<_>) = off(&rig).into_iter().partition(|r| r.lost);
    assert!(there.iter().all(|r| r.chain == ChainSays::Nothing));
    let names: Vec<_> = lost.iter().map(|r| r.item.key.as_str()).collect();
    assert_eq!((there.len(), names), (2, vec!["eve"]));
    let eve = rig.v().kv_get("accounts", "eve");
    assert_eq!(eve.err(), Some(Error::Integrity));
    assert_eq!(
        (get(&rig, "settings", "a"), get(&rig, "accounts", "b")),
        (None, None)
    );
    assert_eq!(get(&rig, "sessions", "c"), None);
    spoil(&mut rig, |t| put_raw(t, "kv", &k, Some(&old)));
    in_recovery(&rig);
    accept_owner(&rig);
    assert_eq!(get(&rig, "accounts", "eve"), None);
    let eve = off(&rig).into_iter().find(|r| r.item.key == "eve").unwrap();
    // The first accept wrote down that the row is lost. What comes back later is not what the chain tells.
    assert_eq!(eve.chain, ChainSays::Changed);
}

/// A session is removed, whatever it says. A lasting row that got an end and one that lost it are judged by
/// what they are now.
#[test]
fn rows_with_an_end_do_not_survive() {
    let mut rig = Rig::new();
    let end = Some(rig.v().now() + DAY);
    let (k, old) = row_of(&mut rig, |r| put(r, "c", "was lasting", "1", None));
    put(&rig, "c", "was lasting", "2", end);
    put(&rig, "c", "had an end", "3", end);
    put(&rig, "c", "had an end", "4", None);
    let (gone, session) = row_of(&mut rig, |r| put(r, "sessions", "s", "5", end));
    delete(&rig, "sessions", "s");
    spoil(&mut rig, |t| put_raw(t, "kv", &gone, Some(&session)));
    in_recovery(&rig);
    let got = accept_owner(&rig);
    assert_eq!((got.collection_unproven, got.missing), (1, 0));
    assert_eq!(
        rig.log("vault.accept_state")[0].details["sessions_removed"],
        "2"
    );
    assert_eq!(
        (get(&rig, "sessions", "s"), get(&rig, "c", "was lasting")),
        (None, None)
    );
    let row = of_key(&rig, "had an end");
    assert_eq!(
        (row.chain, row.item.value.expose()),
        (ChainSays::Nothing, &b"4"[..])
    );
    spoil(&mut rig, |t| put_raw(t, "kv", &k, Some(&old)));
    in_recovery(&rig);
    accept_owner(&rig);
    assert_eq!(of_key(&rig, "was lasting").chain, ChainSays::Removed);
}

/// Every change of a lasting row has a record with the content, whoever wrote it: so two states of the
/// settings never have the same end of the chain, and the copy outside shows an old file.
#[test]
fn an_old_file_with_old_settings_differs_from_the_outside_copy() {
    let mut rig = Rig::new();
    put(&rig, "settings", "syslog", "on", None);
    rig.close();
    let old = std::fs::read(rig.path()).unwrap();
    rig.reopen();
    let same = rig.v().audit_head().unwrap().seq;
    put(&rig, "settings", "syslog", "off", None);
    let made = &rig.log("collection.write")[0];
    assert_eq!(made.details["collections"], "settings");
    let forwarded = rig.v().audit_head().unwrap();
    assert_eq!(forwarded.seq, same + 1);
    rig.close();
    std::fs::write(rig.path(), &old).unwrap();
    rig.reopen();
    assert_eq!(get(&rig, "settings", "syslog").as_deref(), Some("on"));
    // Without a record of the change both ends would have looked the same.
    let event = AuditEvent::new("x", Outcome::Success);
    let now = rig.v().record(&sys(), event).unwrap();
    assert_eq!(now, forwarded.seq);
    let c = rig.v().audit_verify(&sys(), Some(&forwarded)).unwrap();
    assert!(!c.ok && c.compared);
}

#[test]
fn who_writes_an_event_gets_no_second_record_and_sessions_get_none() {
    let rig = Rig::new();
    let seq = || rig.v().audit_head().unwrap().seq;
    let before = seq();
    put(&rig, "sessions", "s", "1", Some(rig.v().now() + DAY));
    delete(&rig, "sessions", "s");
    delete(&rig, "settings", "not there");
    assert_eq!(seq(), before);
    let op = KvOp::Delete {
        collection: "settings".into(),
        key: "a".into(),
        expected: None,
    };
    put(&rig, "settings", "a", "1", None);
    let event = AuditEvent::new("settings.change", Outcome::Success);
    rig.v().kv_write(&sys(), vec![op], vec![event]).unwrap();
    assert_eq!(seq(), before + 2);
    assert_eq!(rig.log("collection.write").len(), 1);
}

/// Without a recovery: one old row is not used, and the accept because of a wrong clock lists it.
#[test]
fn one_old_setting_follows_the_same_rule_without_a_recovery() {
    let mut rig = Rig::new();
    put(&rig, "sessions", "s", "1", Some(rig.v().now() + DAY));
    put(&rig, "settings", "other", "1", None);
    let (k, old) = row_of(&mut rig, |r| put(r, "settings", "a", "old", None));
    put(&rig, "settings", "a", "new", None);
    rig.attack(|t| put_raw(t, "kv", &k, Some(&old)));
    assert_eq!(rig.v().status().recovery, None);
    let a = rig.v().kv_get("settings", "a");
    assert_eq!(a.err(), Some(Error::Integrity));
    assert_eq!(accept_owner(&rig).collection_unproven, 2);
    assert_eq!(of_key(&rig, "a").chain, ChainSays::Changed);
    assert_eq!(of_key(&rig, "other").chain, ChainSays::Nothing);
    assert_eq!(get(&rig, "settings", "other"), None);
    assert_eq!(get(&rig, "sessions", "s"), None);
}

/// The root key changes while a row is off: it stays off and its value moves along.
#[test]
fn a_row_that_is_off_goes_through_a_rotation() {
    let mut rig = Rig::new();
    put(&rig, "settings", "a", "1", None);
    lose_head(&mut rig);
    accept(&rig, Some(&role("owner", SystemRole::Owner))).unwrap();
    owner_removes_the_unnamed(&rig);
    let shares = texts(&rig.shares)[..3].to_vec();
    rig.v()
        .start_root_rotation(&user("owner"), &shares, None)
        .unwrap();
    while !rig.v().root_rotation_step(2).unwrap().finished {}
    rig.reopen();
    assert_eq!(get(&rig, "settings", "a"), None);
    assert_eq!(off(&rig)[0].item.value.expose(), b"1");
    spoil(&mut rig, |_| ());
    in_recovery(&rig);
    accept_owner(&rig);
    assert_eq!((get(&rig, "settings", "a"), off(&rig).len()), (None, 1));
}
