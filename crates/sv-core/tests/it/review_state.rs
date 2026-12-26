//! Findings H1 and M5: rows put back, taken out or damaged by somebody who can write the file.
use crate::{common::*, review_recovery::read_again, seal::FakeTpm};
use sv_core::*;
use sv_types::*;

fn key(id: &str) -> Vec<u8> {
    uuid::Uuid::parse_str(id).unwrap().as_bytes().to_vec()
}
/// The stored row as it is now.
fn row(rig: &mut Rig, table: &'static str, key: &[u8]) -> Vec<u8> {
    rig.close();
    let all = rows(&rig.path(), table);
    rig.reopen();
    all.into_iter().find(|(k, _)| k == key).unwrap().1
}
/// Changes the raw file without opening the vault afterwards.
type Change<'a> = (&'static str, &'a [u8], Option<&'a [u8]>);
fn write_raw(rig: &mut Rig, changes: &[Change<'_>]) {
    rig.close();
    let db = redb::Database::open(rig.path()).unwrap();
    let txn = db.begin_write().unwrap();
    for (table, key, value) in changes {
        put_raw(&txn, table, key, *value);
    }
    txn.commit().unwrap();
}
fn all_rows(rig: &mut Rig, table: &'static str) -> Vec<(Vec<u8>, Vec<u8>)> {
    rig.close();
    let all = rows(&rig.path(), table);
    rig.reopen();
    all
}
/// Table, row and fault of the newest record about a damaged row.
fn fault(rig: &Rig) -> (String, String, String) {
    let log = rig.log("store.damaged_row");
    let d = &log[0].details;
    (d["table"].clone(), d["row"].clone(), d["what"].clone())
}
fn expect_fault(rig: &Rig, table: &str, key: &[u8], what: &str) {
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(fault(rig), (table.to_owned(), hex, what.to_owned()));
    assert_eq!(rig.v().status().recovery, None);
}
fn allow(rig: &Rig, who: &str, caps: &[Capability]) -> Grant {
    let g = grant(SubjectKind::User, who, "erp", caps);
    rig.v().put_grant(&sys(), g).unwrap()
}
fn put_kv(rig: &Rig, key: &str, value: &[u8]) {
    let put = KvOp::Put {
        collection: "settings".into(),
        key: key.into(),
        value: SecretBytes::new(value.to_vec()),
        expires_at: None,
        expected: None,
    };
    rig.v().kv_write(&sys(), vec![put], vec![]).unwrap();
}

#[test]
fn a_removed_grant_put_back_gives_nothing() {
    let mut rig = Rig::new();
    let id = rig.secret("erp/sa", "x").meta.id;
    let g = allow(&rig, "eve", &[Capability::Reveal]);
    let k = key(&g.id);
    let old = row(&mut rig, "grants", &k);
    rig.v().delete_grant(&sys(), &g.id).unwrap();
    rig.attack(|t| put_raw(t, "grants", &k, Some(&old)));
    let got = rig.v().reveal(&user("eve"), &id, &ask(None));
    assert_eq!(got.err(), Some(Error::NotFound));
    expect_fault(&rig, "grants", &k, "unknown");
    // The others keep working.
    assert_eq!(rig.read(&id).unwrap(), "x");
}

#[test]
fn an_old_grant_does_not_replace_the_new_one() {
    let mut rig = Rig::new();
    let id = rig.secret("erp/sa", "x").meta.id;
    let mut g = allow(&rig, "eve", &[Capability::Reveal]);
    let k = key(&g.id);
    let old = row(&mut rig, "grants", &k);
    g.capabilities = vec![Capability::List];
    rig.v().put_grant(&sys(), g).unwrap();
    rig.attack(|t| put_raw(t, "grants", &k, Some(&old)));
    assert!(rig.v().reveal(&user("eve"), &id, &ask(None)).is_err());
    expect_fault(&rig, "grants", &k, "changed");
}

#[test]
fn an_old_secret_row_does_not_switch_protection_off() {
    let mut rig = Rig::new();
    let id = rig.secret("erp/sa", "x").meta.id;
    let other = rig.secret("erp/other", "y").meta.id;
    allow(&rig, "bob", &[Capability::Reveal]);
    let k = key(&id);
    let old = row(&mut rig, "secrets", &k);
    let mut protected = input("erp/sa", None);
    protected.require_approval = true;
    rig.v()
        .update_secret(&user("ann"), &id, protected, None)
        .unwrap();
    rig.attack(|t| put_raw(t, "secrets", &k, Some(&old)));
    assert!(rig.v().reveal(&user("bob"), &id, &ask(None)).is_err());
    expect_fault(&rig, "secrets", &k, "changed");
    assert_eq!(rig.read(&other).unwrap(), "y");
}

#[test]
fn a_missing_row_is_named() {
    let mut rig = Rig::new();
    let id = rig.secret("erp/sa", "x").meta.id;
    let k = key(&id);
    rig.attack(|t| put_raw(t, "secrets", &k, None));
    expect_fault(&rig, "secrets", &k, "missing");
    // A value row: the secret is there, the read is refused and recorded.
    let id = rig.secret("erp/two", "x").meta.id;
    let mut k = key(&id);
    k.extend(1u32.to_be_bytes());
    rig.attack(|t| put_raw(t, "versions", &k, None));
    let log = rig.log("store.damaged_row");
    assert!(log.iter().any(|r| r.details["table"] == "versions"));
    assert_eq!(rig.read(&id).err(), Some(Error::Integrity));
    assert_eq!(rig.log("secret.reveal")[0].outcome, Outcome::Failure);
}

#[test]
fn an_approval_taken_back_stays_taken_back() {
    let mut rig = Rig::new();
    let mut i = input("erp/sa", Some("x"));
    i.require_approval = true;
    let id = rig
        .v()
        .create_secret(&user("ann"), i, None)
        .unwrap()
        .meta
        .id;
    allow(&rig, "bob", &[Capability::Reveal]);
    let bob = user("bob");
    let a = rig.v().request_approval(&bob, &id, "why").unwrap();
    let decide = |rig: &Rig, yes| {
        let minutes = if yes { 600 } else { 0 };
        rig.v()
            .decide_approval(&user("owner"), &a.id, yes, minutes)
            .unwrap();
    };
    decide(&rig, true);
    let k = key(&a.id);
    let old = row(&mut rig, "approvals", &k);
    decide(&rig, false);
    rig.attack(|t| put_raw(t, "approvals", &k, Some(&old)));
    let got = rig.v().reveal(&bob, &id, &ask(None));
    assert_eq!(got.err(), Some(Error::ApprovalRequired));
    expect_fault(&rig, "approvals", &k, "changed");
}

#[test]
fn an_old_setting_is_not_used() {
    let mut rig = Rig::new();
    put_kv(&rig, "network", b"open");
    put_kv(&rig, "other", b"fine");
    let old = all_rows(&mut rig, "kv");
    put_kv(&rig, "network", b"closed");
    let new = all_rows(&mut rig, "kv");
    let changed = |(k, v): &&(Vec<u8>, Vec<u8>)| new.iter().any(|(n, w)| n == k && w != v);
    let (k, v) = old.iter().find(changed).unwrap();
    rig.attack(|t| put_raw(t, "kv", k, Some(v)));
    let network = rig.v().kv_get("settings", "network");
    assert_eq!(network.err(), Some(Error::Integrity));
    expect_fault(&rig, "kv", k, "changed");
    let other = rig.v().kv_get("settings", "other").unwrap().unwrap();
    assert_eq!(other.value.expose(), b"fine");
}

#[test]
fn an_old_automatic_unseal_put_back_does_not_open() {
    let mut rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    let tpm = FakeTpm::default();
    let owner = user("owner");
    rig.v().enable_auto_unseal(&owner, &tpm).unwrap();
    let old = row(&mut rig, "meta", b"seal");
    rig.v().disable_auto_unseal(&owner).unwrap();
    write_raw(&mut rig, &[("meta", b"seal", Some(&old))]);
    rig.open();
    assert_eq!(rig.v().unseal_auto(&sys(), &tpm), Err(Error::AutoUnseal));
    assert!(rig.v().status().sealed);
    // The shares are proven by themselves. What they do not prove is taken out again.
    unseal(rig.v(), &rig.shares);
    expect_fault(&rig, "meta", b"seal", "changed");
    assert!(!rig.v().status().auto_unseal);
    assert_eq!(rig.read(&id).unwrap(), "x");
    rig.reopen();
    assert_eq!(rig.log("store.damaged_row").len(), 1, "repaired");
}

/// Old rows together with their old proofs do not fit the head row.
#[test]
fn old_rows_with_old_proofs_close_the_vault_until_it_is_accepted() {
    let mut rig = Rig::new();
    let id = rig.secret("erp/sa", "x").meta.id;
    put_kv(&rig, "a", b"b");
    let g = allow(&rig, "eve", &[Capability::Reveal]);
    let k = key(&g.id);
    let old = row(&mut rig, "grants", &k);
    let proofs = all_rows(&mut rig, "proofs");
    rig.v().delete_grant(&sys(), &g.id).unwrap();
    rig.attack(|t| {
        put_raw(t, "grants", &k, Some(&old));
        for (k, v) in &proofs {
            put_raw(t, "proofs", k, Some(v));
        }
    });
    let v = rig.v();
    assert_eq!(v.status().recovery.as_deref(), Some("state"));
    assert_eq!(rig.log("vault.recovery")[0].outcome, Outcome::Failure);
    let closed = Some(Error::Recovery);
    for who in ["eve", "ann"] {
        assert_eq!(v.reveal(&user(who), &id, &ask(None)).err(), closed);
        assert_eq!(
            v.get_secret(&user(who), &SecretRef::Id(id.clone())).err(),
            closed
        );
    }
    assert_eq!(v.kv_get("settings", "a").err(), closed);
    assert_eq!(
        v.create_secret(&user("ann"), input("n", Some("v")), None)
            .err(),
        closed
    );
    let s = texts(&rig.shares);
    assert_eq!(
        v.accept_state(&user("owner"), &s[..3], None).err(),
        Some(Error::Denied)
    );
    assert_eq!(
        v.accept_state(&sys(), &s[..2], None).err(),
        Some(Error::TooFewShares)
    );
    assert!(v.status().recovery.is_some());
    // It is still closed after a restart.
    rig.reopen();
    assert_eq!(rig.v().status().recovery.as_deref(), Some("state"));
    let s = texts(&rig.shares);
    let boss = role("owner", SystemRole::Owner);
    let got = rig.v().accept_state(&sys(), &s[..3], Some(&boss)).unwrap();
    assert_eq!(got.status.recovery, None);
    assert_eq!(rig.log("vault.accept_state").len(), 3);
    let grants = rig.v().list_grants(&sys()).unwrap();
    assert!(grants.iter().all(|g| g.subject != "eve"), "off until");
    let named = got.unproven.iter().any(|u| u.id == g.id);
    assert!(named, "an owner looks at it");
    rig.v().delete_grant(&user("owner"), &g.id).unwrap();
    assert_eq!(read_again(&rig, &id), "x");
    rig.reopen();
    assert_eq!(rig.v().status().recovery, None);
    assert!(rig.check().ok);
}

#[test]
fn a_damaged_or_old_head_or_key_row_does_not_lock_everybody_out() {
    for (name, why, back) in [
        (&b"audit_head"[..], "audit_head", false),
        (b"audit_head", "audit_head", true),
        (b"audit_epochs", "audit_keys", false),
    ] {
        let mut rig = Rig::with(|o| o.checkpoint_records = 4);
        let old = row(&mut rig, "meta", name);
        let id = rig.secret("a", "x").meta.id;
        let bad = match back {
            true => old,
            false => {
                let mut bad = row(&mut rig, "meta", name);
                *bad.last_mut().unwrap() ^= 1;
                bad
            }
        };
        let last = rig.v().audit_head().unwrap().seq;
        rig.attack(|t| put_raw(t, "meta", name, Some(&bad)));
        assert_eq!(rig.v().status().recovery.as_deref(), Some(why));
        assert_eq!(rig.log("vault.recovery").len(), 1);
        assert!(
            rig.v().audit_head().unwrap().seq > last,
            "goes on behind the end"
        );
        assert_eq!(rig.read(&id).err(), Some(Error::Recovery));
        let boss = role("boss", SystemRole::Owner);
        let got = rig
            .v()
            .accept_state(&sys(), &texts(&rig.shares)[..3], Some(&boss))
            .unwrap();
        for u in got.unproven {
            rig.v().confirm_unproven(&user("boss"), &u.id).unwrap();
        }
        let r = rig.v().reveal(&user("ann"), &id, &ask(Some("why")));
        assert!(!matches!(r, Err(Error::Recovery | Error::NotFound)));
        rig.secret("b", "y");
        let c = rig.check();
        assert!(c.ok, "{why}: {} at {:?}", c.message, c.first_bad_seq);
        rig.reopen();
        assert_eq!(rig.v().status().recovery, None);
        let b = SecretRef::Name("b".into());
        rig.v().get_secret(&user("ann"), &b).unwrap();
    }
}

/// The whole old file is consistent in itself: only the outside copy shows it, and the answers say so.
#[test]
fn a_whole_old_file_is_shown_by_the_outside_copy() {
    let mut rig = Rig::new();
    let id = rig.secret("a", "old").meta.id;
    rig.close();
    let old = std::fs::read(rig.path()).unwrap();
    rig.reopen();
    let new = NewVersion {
        values: one("password", "new"),
        ..NewVersion::default()
    };
    rig.v().put_version(&user("ann"), &id, new, None).unwrap();
    for _ in 0..5 {
        rig.read(&id).unwrap();
    }
    let forwarded = rig.v().audit_head().unwrap();
    rig.close();
    std::fs::write(rig.path(), &old).unwrap();
    rig.reopen();
    assert_eq!(rig.read(&id).unwrap(), "old");
    let alone = rig.check();
    assert!(alone.ok && !alone.compared);
    assert!(alone.message.contains("not compared with an outside copy"));
    assert_eq!(rig.v().status().outside_copy, OutsideCopy::NotCompared);
    let c = rig.v().audit_verify(&sys(), Some(&forwarded)).unwrap();
    assert!(!c.ok && c.compared);
    assert_eq!(rig.v().status().outside_copy, OutsideCopy::Differs);
}

/// After a power loss at any moment the proofs fit the rows, also in the middle of new shares, a root key
/// rotation, removals and settings.
#[test]
fn the_proofs_fit_after_every_power_loss() {
    let disk = Disk::default();
    let options = Options {
        clock: clock().0,
        reserve_bytes: 0,
        ..Options::default()
    };
    let v = disk.vault(options.clone()).unwrap();
    let old = set_up(&v);
    disk.0.lock().unwrap().images = Some(Vec::new());
    let mut ids = Vec::new();
    for n in 0..5 {
        let s = v.create_secret(&user("ann"), input(&format!("s{n}"), Some("x")), None);
        ids.push(s.unwrap().meta.id);
    }
    let g = v
        .put_grant(
            &sys(),
            grant(SubjectKind::User, "eve", "/", &[Capability::Reveal]),
        )
        .unwrap();
    v.delete_grant(&sys(), &g.id).unwrap();
    v.delete_secret(&user("ann"), &ids[4], None).unwrap();
    let new = v
        .rekey_shares(&user("owner"), &texts(&old)[..3], ShareOptions::default())
        .unwrap();
    confirm(&v, &new);
    drop(v);
    let images = disk.0.lock().unwrap().images.take().unwrap();
    assert!(images.len() > 20);
    let mut opened = [0, 0];
    for (at, image) in images.into_iter().enumerate() {
        let v = Disk::from_image(image).vault(options.clone()).unwrap();
        // One set opens it at every moment, never none.
        let by_old = v.unseal_share(&sys(), old[0].expose()).is_ok();
        let shares = if by_old { &old } else { &new };
        for s in &shares[usize::from(by_old)..3] {
            v.unseal_share(&sys(), s.expose()).unwrap();
        }
        opened[usize::from(by_old)] += 1;
        assert!(!v.status().sealed, "image {at}");
        assert_eq!(v.status().recovery, None, "image {at}");
        assert_eq!(log_of(&v, "store.damaged_row").len(), 0, "image {at}");
        assert!(v.audit_verify(&sys(), None).unwrap().ok, "image {at}");
    }
    assert!(opened.iter().all(|n| *n > 0));
}
