//! Findings N1, N2 and R1: a recovery trusts nothing from the file. What the audit chain says about a row is
//! shown to the owner and gives no right.
use crate::{common::*, seal::FakeTpm};
use sv_core::*;
use sv_types::*;

pub type Row = (Vec<u8>, Vec<u8>);
pub fn key(id: &str) -> Vec<u8> {
    uuid::Uuid::parse_str(id).unwrap().as_bytes().to_vec()
}
pub fn table(rig: &mut Rig, name: &'static str) -> Vec<Row> {
    rig.close();
    let all = rows(&rig.path(), name);
    rig.reopen();
    all
}
pub fn of(all: &[Row], key: &[u8]) -> Vec<u8> {
    all.iter().find(|(k, _)| k == key).unwrap().1.clone()
}
/// Changes the raw file and leaves the vault sealed.
pub fn raw(rig: &mut Rig, change: impl FnOnce(&redb::WriteTransaction)) {
    rig.close();
    let db = redb::Database::open(rig.path()).unwrap();
    let txn = db.begin_write().unwrap();
    change(&txn);
    txn.commit().unwrap();
    drop(db);
    rig.open();
}
/// The changes together with a missing proof, so that the state as a whole cannot be proven.
pub fn spoil(rig: &mut Rig, change: impl FnOnce(&redb::WriteTransaction)) {
    rig.close();
    let all = rows(&rig.path(), "proofs");
    let proof = all.into_iter().find(|(k, _)| k[0] == 3).unwrap().0;
    raw(rig, |t| {
        change(t);
        put_raw(t, "proofs", &proof, None);
    });
}
pub fn lose_head(rig: &mut Rig) {
    raw(rig, |t| put_raw(t, "meta", b"audit_head", Some(b"junk")));
    unseal(rig.v(), &rig.shares);
    assert_eq!(rig.v().status().recovery.as_deref(), Some("audit_head"));
}
pub fn accept(rig: &Rig, owner: Option<&Grant>) -> Result<Accepted> {
    rig.v()
        .accept_state(&sys(), &texts(&rig.shares)[..3], owner)
}
/// The usual way: the people with the shares name "owner".
pub fn accept_owner(rig: &Rig) -> Accepted {
    accept(rig, Some(&role("owner", SystemRole::Owner))).unwrap()
}
/// Nobody named: refused, and nothing is changed by it.
pub fn refused_without_owner(rig: &Rig) {
    let before = rig.v().status().recovery;
    let got = accept(rig, None).err();
    assert!(matches!(got, Some(Error::Conflict(m)) if m.contains("owner")));
    assert_eq!(rig.v().status().recovery, before);
    let event = &rig.log("vault.accept_state")[0];
    assert_eq!(event.outcome, Outcome::Failure);
    assert_eq!(event.details["why"], "no_owner_named");
}
/// The owner confirms every grant and secret of the list but this one.
pub fn confirm_but(rig: &Rig, keep: &str) {
    for u in list(rig).iter().filter(|u| u.id != keep) {
        rig.v().confirm_unproven(&user("owner"), &u.id).unwrap();
    }
}
/// The value, after everything is confirmed: the full protection asks for a second person.
pub fn read_again(rig: &Rig, id: &str) -> String {
    confirm_but(rig, "");
    let a = rig.v().request_approval(&user("ann"), id, "why").unwrap();
    rig.v()
        .decide_approval(&user("owner"), &a.id, true, 60)
        .unwrap();
    let opened = rig.v().reveal(&user("ann"), id, &ask(Some("why"))).unwrap();
    password(&opened).to_owned()
}
pub fn in_recovery(rig: &Rig) {
    unseal(rig.v(), &rig.shares);
    assert_eq!(rig.v().status().recovery.as_deref(), Some("state"));
}
pub fn allow(rig: &Rig, who: &str, caps: &[Capability]) -> Grant {
    let g = grant(SubjectKind::User, who, "erp", caps);
    rig.v().put_grant(&sys(), g).unwrap()
}
fn try_read(rig: &Rig, who: &str, id: &str) -> Option<Error> {
    rig.v().reveal(&user(who), id, &ask(Some("why"))).err()
}
fn says(list: &[Unproven], id: &str) -> Option<ChainSays> {
    list.iter().find(|u| u.id == id).map(|u| u.chain)
}
fn list(rig: &Rig) -> Vec<Unproven> {
    rig.v().unproven(&user("owner")).unwrap()
}

/// The seal row with the share set of another vault as the waiting one.
fn planted(rig: &mut Rig, evil: &mut Rig) -> Vec<u8> {
    let seal = |r: &mut Rig| -> serde_json::Value {
        serde_json::from_slice(&of(&table(r, "meta"), b"seal")).unwrap()
    };
    let mut ours = seal(rig);
    ours["pending"] = seal(evil);
    serde_json::to_vec(&ours).unwrap()
}

#[test]
fn a_planted_share_set_goes_with_the_recovery() {
    for recovery in [true, false] {
        let (mut evil, mut rig) = (Rig::new(), Rig::new());
        let id = rig.secret("a", "x").meta.id;
        let seal = planted(&mut rig, &mut evil);
        let plant = |t: &redb::WriteTransaction| put_raw(t, "meta", b"seal", Some(&seal));
        match recovery {
            true => spoil(&mut rig, plant),
            false => raw(&mut rig, plant),
        }
        unseal(rig.v(), &rig.shares);
        assert_eq!(rig.v().status().recovery.is_some(), recovery);
        if recovery {
            accept_owner(&rig);
        }
        assert!(!rig.v().status().new_shares_waiting);
        for s in &evil.shares[..3] {
            let got = rig.v().confirm_share(&user("owner"), s.expose(), None);
            assert_eq!(
                got.err(),
                Some(Error::Conflict("no new shares are waiting"))
            );
        }
        rig.open();
        let got = rig.v().unseal_share(&sys(), evil.shares[0].expose());
        assert_eq!(got.err(), Some(Error::WrongShareSet));
        unseal(rig.v(), &rig.shares);
        let value = match recovery {
            true => read_again(&rig, &id),
            false => rig.read(&id).unwrap(),
        };
        assert_eq!(value, "x");
    }
}

#[test]
fn a_disabled_automatic_unseal_stays_off_through_the_recovery() {
    let (mut rig, tpm, owner) = (Rig::new(), FakeTpm::default(), user("owner"));
    rig.v().enable_auto_unseal(&owner, &tpm).unwrap();
    let old = of(&table(&mut rig, "meta"), b"seal");
    rig.v().disable_auto_unseal(&owner).unwrap();
    spoil(&mut rig, |t| put_raw(t, "meta", b"seal", Some(&old)));
    let closed = |rig: &Rig| {
        assert_eq!(
            rig.v().unseal_auto(&sys(), &tpm).err(),
            Some(Error::AutoUnseal)
        );
        assert!(rig.v().status().sealed);
    };
    closed(&rig);
    in_recovery(&rig);
    accept_owner(&rig);
    assert!(!rig.v().status().auto_unseal);
    rig.open();
    closed(&rig);
    unseal(rig.v(), &rig.shares);
    assert_eq!(rig.v().status().recovery, None);
    rig.v().enable_auto_unseal(&owner, &tpm).unwrap();
    rig.open();
    rig.v().unseal_auto(&sys(), &tpm).unwrap();
}

#[test]
fn a_removed_grant_put_back_is_off_and_named() {
    let mut rig = Rig::new();
    let id = rig.secret("erp/sa", "x").meta.id;
    let g = allow(&rig, "eve", &[Capability::Reveal]);
    let bob = allow(&rig, "bob", &[Capability::Reveal]);
    let k = key(&g.id);
    let old = of(&table(&mut rig, "grants"), &k);
    rig.v().delete_grant(&sys(), &g.id).unwrap();
    spoil(&mut rig, |t| put_raw(t, "grants", &k, Some(&old)));
    in_recovery(&rig);
    let got = accept_owner(&rig);
    assert_eq!(got.status.recovery, None);
    // "owner" and "ann" of the first setup, bob, eve, and the secret.
    assert_eq!(got.unproven.len(), 5);
    assert_eq!(says(&got.unproven, &g.id), Some(ChainSays::Removed));
    let entry = got.unproven.iter().find(|u| u.id == g.id).unwrap();
    let UnprovenItem::Grant(named) = &entry.item else {
        panic!()
    };
    assert_eq!(
        (named.subject.as_str(), named.folder.as_str()),
        ("eve", "erp")
    );
    let log = rig.log("grant.unproven");
    let of_eve = |r: &&AuditRecord| r.target_id.as_deref() == Some(g.id.as_str());
    let r = log.iter().find(of_eve).unwrap();
    assert_eq!(r.details["chain"], "removed later");
    assert_eq!(rig.log("vault.accept_state")[0].details["grants_off"], "4");
    for who in ["owner", "ann", "bob", "eve"] {
        assert_eq!(try_read(&rig, who, &id), Some(Error::NotFound));
    }
    confirm_but(&rig, &g.id);

    // The others are on again, this one gives nothing, also after a restart.
    for _ in 0..2 {
        assert_eq!(try_read(&rig, "bob", &id), Some(Error::ApprovalRequired));
        assert_eq!(try_read(&rig, "eve", &id), Some(Error::NotFound));
        let on = rig.v().list_grants(&user("owner")).unwrap();
        assert!(on.iter().any(|x| x.id == bob.id) && on.iter().all(|x| x.id != g.id));
        assert_eq!(says(&list(&rig), &g.id), Some(ChainSays::Removed));
        rig.reopen();
    }
    // Only an owner turns it on.
    let admin = role("adam", SystemRole::Admin);
    rig.v().put_grant(&sys(), admin).unwrap();
    for who in ["adam", "ann", "nobody"] {
        let got = rig.v().confirm_unproven(&user(who), &g.id);
        assert_eq!(got.err(), Some(Error::Denied));
        assert_eq!(rig.v().unproven(&user(who)).err(), Some(Error::Denied));
    }
    let strange = uuid::Uuid::new_v4().to_string();
    let owner = user("owner");
    assert_eq!(
        rig.v().confirm_unproven(&owner, &strange).err(),
        Some(Error::NotFound)
    );
    rig.v().confirm_unproven(&owner, &g.id).unwrap();
    assert_eq!(rig.log("grant.confirm")[0].actor_id, "owner");
    assert_eq!(
        rig.v().confirm_unproven(&owner, &g.id).err(),
        Some(Error::NotFound)
    );
    for _ in 0..2 {
        assert_eq!(try_read(&rig, "eve", &id), Some(Error::ApprovalRequired));
        assert!(list(&rig).is_empty());
        rig.reopen();
    }
    rig.v().delete_grant(&owner, &g.id).unwrap();
    assert_eq!(try_read(&rig, "eve", &id), Some(Error::NotFound));
    assert!(rig.check().ok);
}

#[test]
fn an_unproven_grant_can_be_removed_and_stays_away() {
    let mut rig = Rig::new();
    let mut g = allow(&rig, "eve", &[Capability::Reveal]);
    let k = key(&g.id);
    let old = of(&table(&mut rig, "grants"), &k);
    g.capabilities = vec![Capability::List];
    rig.v().put_grant(&sys(), g.clone()).unwrap();
    spoil(&mut rig, |t| put_raw(t, "grants", &k, Some(&old)));
    in_recovery(&rig);
    let got = accept_owner(&rig);
    assert_eq!(says(&got.unproven, &g.id), Some(ChainSays::Changed));
    rig.v().delete_grant(&user("owner"), &g.id).unwrap();
    assert_eq!(says(&list(&rig), &g.id), None);
    rig.reopen();
    assert_eq!(says(&list(&rig), &g.id), None);
    let on = rig.v().list_grants(&user("owner")).unwrap();
    assert!(on.iter().all(|x| x.id != g.id));
}

#[test]
fn a_whole_chain_gives_no_right_either() {
    let mut rig = Rig::new();
    let mut i = input("erp/sa", Some("x"));
    i.require_reason = true;
    let id = rig
        .v()
        .create_secret(&user("ann"), i, None)
        .unwrap()
        .meta
        .id;
    let bob = allow(&rig, "bob", &[Capability::Reveal]);
    let owner = user("owner");
    rig.v()
        .start_root_rotation(&owner, &texts(&rig.shares)[..3], None)
        .unwrap();
    while !rig.v().root_rotation_step(2).unwrap().finished {}
    rig.reopen();
    let free = rig.secret("erp/free", "y").meta.id;
    for _ in 0..2 {
        spoil(&mut rig, |_| ());
        in_recovery(&rig);
        refused_without_owner(&rig);
        let got = accept_owner(&rig);
        assert!(got.unproven.iter().all(|u| u.chain == ChainSays::Nothing));
        assert!(says(&got.unproven, &bob.id).is_some() && says(&got.unproven, &id).is_some());
        assert_eq!((got.missing, got.unreadable), (0, 0));
        for who in ["ann", "bob"] {
            for secret in [&id, &free] {
                assert_eq!(try_read(&rig, who, secret), Some(Error::NotFound));
            }
        }
        assert_eq!(read_again(&rig, &free), "y");
        assert_eq!(try_read(&rig, "bob", &id), Some(Error::ApprovalRequired));
        assert!(rig.check().ok);
    }
}

/// Without the head nobody knows whether the end was cut off.
#[test]
fn with_a_lost_head_nothing_is_proven_and_an_owner_is_named() {
    let mut rig = Rig::new();
    let id = rig.secret("erp/sa", "x").meta.id;
    let bob = allow(&rig, "bob", &[Capability::Reveal]);
    lose_head(&mut rig);
    let got = accept(&rig, None);
    assert!(matches!(got.err(), Some(Error::Conflict(m)) if m.contains("owner")));
    assert_eq!(rig.v().status().recovery.as_deref(), Some("audit_head"));
    assert_eq!(rig.read(&id).err(), Some(Error::Recovery));
    let mut wrong = role("olga", SystemRole::Owner);
    wrong.expires_at = Some(rig.v().now() + DAY);
    let not_owner = role("olga", SystemRole::Admin);
    for g in [
        &wrong,
        &not_owner,
        &grant(SubjectKind::User, "olga", "", &[Capability::Reveal]),
    ] {
        assert!(matches!(
            accept(&rig, Some(g)).err(),
            Some(Error::Invalid(_))
        ));
    }
    let olga = role("olga", SystemRole::Owner);
    let got = accept(&rig, Some(&olga)).unwrap();
    // Two of the first setup, bob, and the secret.
    assert_eq!(got.unproven.len(), 4);
    assert!(got.unproven.iter().all(|u| u.chain == ChainSays::Nothing));
    let made = &rig.log("grant.create")[0];
    assert_eq!(made.details["by"], "recovery shares");
    for who in ["owner", "ann", "bob"] {
        assert_eq!(try_read(&rig, who, &id), Some(Error::NotFound));
    }
    let by = user("olga");
    rig.v().confirm_unproven(&by, &bob.id).unwrap();
    // The protection of the secret is up: a second person has to agree.
    assert_eq!(try_read(&rig, "bob", &id), Some(Error::ApprovalRequired));
    assert!(rig.check().ok);
    rig.reopen();
    assert_eq!(rig.v().unproven(&by).unwrap().len(), 3);

    // The next recovery starts again, also for what the owner confirmed.
    spoil(&mut rig, |_| ());
    in_recovery(&rig);
    let got = accept(&rig, Some(&olga)).unwrap();
    // The four, and olga's grant of the first time.
    assert_eq!(got.unproven.len(), 5);
    assert!(got.unproven.iter().all(|u| u.chain == ChainSays::Nothing));
    assert_eq!(try_read(&rig, "bob", &id), Some(Error::NotFound));
}

/// An attacker cuts the end off, with the removal of his grant in it, and destroys the head.
#[test]
fn a_cut_end_does_not_prove_the_older_state() {
    let mut rig = Rig::new();
    let id = rig.secret("erp/sa", "x").meta.id;
    let g = allow(&rig, "eve", &[Capability::Reveal]);
    let k = key(&g.id);
    let old = of(&table(&mut rig, "grants"), &k);
    let seq = rig.v().audit_head().unwrap().seq;
    rig.v().delete_grant(&sys(), &g.id).unwrap();
    rig.close();
    let cut: Vec<_> = rows(&rig.path(), "audit")
        .into_iter()
        .filter(|(k, _)| u64::from_be_bytes(k[..].try_into().unwrap()) > seq)
        .collect();
    raw(&mut rig, |t| {
        put_raw(t, "grants", &k, Some(&old));
        put_raw(t, "meta", b"audit_head", None);
        cut.iter().for_each(|(k, _)| put_raw(t, "audit", k, None));
    });
    unseal(rig.v(), &rig.shares);
    assert!(rig.v().status().recovery.is_some());
    let got = accept(&rig, Some(&role("owner", SystemRole::Owner))).unwrap();
    assert!(says(&got.unproven, &g.id).is_some());
    assert_eq!(try_read(&rig, "eve", &id), Some(Error::NotFound));
}

#[test]
fn an_old_secret_row_gets_the_full_protection() {
    let mut rig = Rig::new();
    let app = grant(SubjectKind::Machine, "app", "erp", &[Capability::Use]);
    rig.v().put_grant(&sys(), app).unwrap();
    allow(&rig, "bob", &[Capability::Reveal]);
    let secret = rig.secret("erp/sa", "x").meta;
    let k = key(&secret.id);
    let old = of(&table(&mut rig, "secrets"), &k);
    let mut more = input("erp/sa", None);
    more.require_approval = true;
    rig.v()
        .update_secret(&user("ann"), &secret.id, more, None)
        .unwrap();
    spoil(&mut rig, |t| put_raw(t, "secrets", &k, Some(&old)));
    in_recovery(&rig);
    let got = accept_owner(&rig);
    let entry = got.unproven.iter().find(|u| u.id == secret.id).unwrap();
    assert_eq!(entry.chain, ChainSays::Changed);
    let UnprovenItem::Secret { name, stored } = &entry.item else {
        panic!()
    };
    assert_eq!(name, "erp/sa");
    assert!(!stored.require_approval && !stored.require_reason);
    assert_eq!(
        rig.log("secret.unproven")[0].details["require_approval"],
        "true"
    );
    confirm_but(&rig, &secret.id);
    let by_name = SecretRef::Name("erp/sa".into());
    let used = |rig: &Rig| {
        let got = rig
            .v()
            .read_for_app(&machine("app"), &by_name, &VersionSelector::Current);
        got.map(|o| password(&o).to_owned())
    };
    for _ in 0..2 {
        assert_eq!(
            try_read(&rig, "bob", &secret.id),
            Some(Error::ApprovalRequired)
        );
        assert_eq!(rig.read(&secret.id).err(), Some(Error::ReasonRequired));
        assert!(used(&rig).is_err());
        rig.reopen();
    }
    let owner = user("owner");
    rig.v().confirm_unproven(&owner, &secret.id).unwrap();
    for _ in 0..2 {
        assert_eq!(used(&rig).unwrap(), "x");
        assert_eq!(
            try_read(&rig, "bob", &secret.id),
            Some(Error::ApprovalRequired)
        );
        assert!(list(&rig).is_empty());
        rig.reopen();
    }
    assert_eq!(rig.log("secret.confirm").len(), 1);
}

#[test]
fn no_release_survives_a_recovery() {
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
    let a = rig.v().request_approval(&user("bob"), &id, "why").unwrap();
    rig.v()
        .decide_approval(&user("owner"), &a.id, true, 600)
        .unwrap();
    assert_eq!(try_read(&rig, "bob", &id), None);
    spoil(&mut rig, |_| ());
    in_recovery(&rig);
    assert_eq!(accept_owner(&rig).approvals_removed, 1);
    confirm_but(&rig, "");
    assert_eq!(try_read(&rig, "bob", &id), Some(Error::ApprovalRequired));
    assert!(rig.v().list_approvals(&user("bob")).unwrap().is_empty());
}

/// Accept because of a wrong clock, while one row is an old one: the same rule, for every row.
#[test]
fn one_old_row_without_a_recovery_follows_the_same_rule() {
    let mut rig = Rig::new();
    let id = rig.secret("erp/sa", "x").meta.id;
    let g = allow(&rig, "eve", &[Capability::Reveal]);
    let bob = allow(&rig, "bob", &[Capability::Reveal]);
    let k = key(&g.id);
    let old = of(&table(&mut rig, "grants"), &k);
    rig.v().delete_grant(&sys(), &g.id).unwrap();
    rig.attack(|t| put_raw(t, "grants", &k, Some(&old)));
    assert_eq!(rig.v().status().recovery, None);
    refused_without_owner(&rig);
    assert_eq!(try_read(&rig, "bob", &id), None, "nothing is changed");
    let got = accept_owner(&rig);
    assert_eq!(says(&got.unproven, &g.id), Some(ChainSays::Removed));
    assert_eq!(try_read(&rig, "eve", &id), Some(Error::NotFound));
    assert_eq!(says(&got.unproven, &bob.id), Some(ChainSays::Nothing));
    assert_eq!(try_read(&rig, "bob", &id), Some(Error::NotFound));
}

/// Everybody who can write the file can write into the spool. Such a record must not speak for a row.
#[test]
fn a_forged_spool_record_proves_nothing() {
    let mut rig = Rig::new();
    let id = rig.secret("erp/sa", "x").meta.id;
    let g = allow(&rig, "eve", &[Capability::Reveal]);
    let k = key(&g.id);
    let old = of(&table(&mut rig, "grants"), &k);
    rig.v().delete_grant(&sys(), &g.id).unwrap();
    // A real spool row as the pattern, with a mark for the grant and with the detail that says "accepted".
    rig.open();
    rig.v()
        .record(&user("x"), AuditEvent::new("login", Outcome::Denied))
        .unwrap();
    rig.close();
    let (n, row) = rows(&rig.path(), "spool").pop().unwrap();
    let mut body: serde_json::Value = serde_json::from_slice(&row).unwrap();
    body["rows"] = serde_json::json!([{"table": 3, "id": g.id, "mac": "00".repeat(32)},
        {"table": 4, "id": g.id, "mac": "00".repeat(32)}]);
    let row = serde_json::to_vec(&body).unwrap();
    spoil(&mut rig, |t| {
        put_raw(t, "grants", &k, Some(&old));
        put_raw(t, "spool", &n, Some(&row));
    });
    in_recovery(&rig);
    let got = accept_owner(&rig);
    assert_eq!(says(&got.unproven, &g.id), Some(ChainSays::Removed));
    assert_eq!(try_read(&rig, "eve", &id), Some(Error::NotFound));
}

/// No older record speaks for a row after a lost head. The attacker cuts off the removal of his
/// grant together with the head, but leaves the grant itself away, so the accept has nothing to name. He puts
/// the grant back later, when the head is whole again: its old record must not speak for it.
#[test]
fn a_record_from_before_a_lost_head_proves_nothing_later() {
    let mut rig = Rig::new();
    let id = rig.secret("erp/sa", "x").meta.id;
    let g = allow(&rig, "eve", &[Capability::Reveal]);
    let k = key(&g.id);
    let old = of(&table(&mut rig, "grants"), &k);
    let seq = rig.v().audit_head().unwrap().seq;
    rig.v().delete_grant(&sys(), &g.id).unwrap();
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
    let got = accept(&rig, Some(&role("olga", SystemRole::Owner))).unwrap();
    assert_eq!(says(&got.unproven, &g.id), None, "it is not in the file");
    assert_eq!(got.missing, 1);

    spoil(&mut rig, |t| put_raw(t, "grants", &k, Some(&old)));
    in_recovery(&rig);
    let got = accept_owner(&rig);
    assert_eq!(says(&got.unproven, &g.id), Some(ChainSays::Nothing));
    assert_eq!(try_read(&rig, "eve", &id), Some(Error::NotFound));
}

#[test]
fn missing_rows_are_counted() {
    let mut rig = Rig::new();
    let (a, b) = (rig.secret("a", "x").meta.id, rig.secret("b", "y").meta.id);
    let g = allow(&rig, "bob", &[Capability::Reveal]);
    rig.v().delete_grant(&sys(), &g.id).unwrap();
    let g = allow(&rig, "bob", &[Capability::Reveal]);
    spoil(&mut rig, |t| {
        put_raw(t, "secrets", &key(&a), None);
        put_raw(t, "grants", &key(&g.id), None);
    });
    in_recovery(&rig);
    let got = accept_owner(&rig);
    // The grant that was removed in the usual way does not count.
    assert_eq!(got.missing, 2);
    assert_eq!(read_again(&rig, &b), "y");
}

#[test]
fn removed_records_prove_nothing() {
    let mut rig = Rig::new();
    let through = rig.v().audit_head().unwrap().seq;
    let bob = allow(&rig, "bob", &[Capability::Reveal]);
    let olga = role("olga", SystemRole::Owner);
    let olga = rig.v().put_grant(&sys(), olga).unwrap();
    rig.v()
        .audit_export(&sys(), through, &mut std::io::sink())
        .unwrap();
    rig.pass(8 * DAY);
    rig.v().audit_prune(&sys(), through, 7 * DAY).unwrap();
    spoil(&mut rig, |_| ());
    in_recovery(&rig);
    let got = accept_owner(&rig);
    // "owner" and "ann" of the first setup, and the two after them.
    assert_eq!(got.unproven.len(), 4);
    assert!(got.unproven.iter().all(|u| u.chain == ChainSays::Nothing));
    assert!(says(&got.unproven, &bob.id).is_some() && says(&got.unproven, &olga.id).is_some());
    assert_eq!(rig.v().unproven(&user("olga")).err(), Some(Error::Denied));
}
