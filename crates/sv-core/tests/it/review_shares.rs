//! Findings H4, M3, L8 and L9: giving out shares, old shares, and shares of strangers.
use crate::{common::*, seal::FakeTpm};
use sv_core::*;
use sv_types::*;

fn give(v: &Vault, shares: &[Share]) -> Result<SealStatus> {
    let mut last = Ok(v.status());
    for s in &shares[..3] {
        last = v.unseal_share(&sys(), s.expose());
        if last.is_err() {
            break;
        }
    }
    last
}
fn write_seal(rig: &mut Rig, seal: &[u8]) {
    rig.close();
    let db = redb::Database::open(rig.path()).unwrap();
    let txn = db.begin_write().unwrap();
    put_raw(&txn, "meta", b"seal", Some(seal));
    txn.commit().unwrap();
    drop(db);
    rig.open();
}
fn seal_row(rig: &mut Rig) -> Vec<u8> {
    rig.close();
    let all = rows(&rig.path(), "meta");
    rig.reopen();
    all.into_iter().find(|(k, _)| k == b"seal").unwrap().1
}
/// New shares, confirmed. The old ones stay in the rig.
fn replace(rig: &Rig) -> Vec<Share> {
    let new = rig
        .v()
        .rekey_shares(
            &user("owner"),
            &texts(&rig.shares)[..3],
            ShareOptions::default(),
        )
        .unwrap();
    confirm(rig.v(), &new);
    new
}

#[test]
fn nothing_secret_before_the_first_shares_came_back() {
    for restart in [false, true] {
        let mut rig = Rig::empty(|_| {});
        // This answer is lost.
        let lost = rig.v().init(&sys(), ShareOptions::default()).unwrap();
        first_grants(rig.v());
        let make = |rig: &Rig| {
            rig.v()
                .create_secret(&user("ann"), input("a", Some("x")), None)
        };
        assert_eq!(make(&rig).err(), Some(Error::SharesNotConfirmed));
        assert!(!rig.v().status().shares_confirmed);
        if restart {
            rig.open();
        }
        rig.shares = rig.v().init(&sys(), ShareOptions::default()).unwrap();
        assert_eq!(
            rig.v().list_grants(&sys()).unwrap().len(),
            0,
            "from nothing"
        );
        first_grants(rig.v());
        assert_eq!(
            rig.v().confirm_share(&sys(), lost[0].expose(), None).err(),
            Some(Error::WrongShareSet)
        );
        assert_eq!(
            rig.v()
                .confirm_share(&user("ann"), rig.shares[0].expose(), None)
                .err(),
            Some(Error::Denied)
        );
        match restart {
            false => confirm(rig.v(), &rig.shares),
            // Opening it with the shares proves them too.
            true => rig.reopen(),
        }
        assert!(rig.v().status().shares_confirmed);
        let id = make(&rig).unwrap().meta.id;
        assert_eq!(
            rig.v().init(&sys(), ShareOptions::default()).err(),
            Some(Error::AlreadyInitialised)
        );
        rig.reopen();
        assert_eq!(rig.read(&id).unwrap(), "x");
        assert!(rig.check().ok);
    }
}

#[test]
fn a_lost_answer_of_new_shares_costs_nothing() {
    let mut rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    let old = rig.shares.clone();
    let owner = user("owner");
    let options = ShareOptions::default();
    let ask_new = |rig: &Rig| {
        rig.v()
            .rekey_shares(&owner, &texts(&old)[..3], options)
            .unwrap()
    };
    let lost = ask_new(&rig);
    assert!(rig.v().status().new_shares_waiting);
    // The process ends before anybody read the answer.
    rig.open();
    assert_eq!(give(rig.v(), &lost).err(), Some(Error::WrongShareSet));
    unseal(rig.v(), &old);
    assert!(rig.v().status().new_shares_waiting);
    let new = ask_new(&rig);
    assert_eq!(
        rig.v().confirm_share(&owner, lost[0].expose(), None).err(),
        Some(Error::WrongShareSet)
    );
    // Two of three, then a restart: the old ones still count.
    for s in &new[..2] {
        let st = rig.v().confirm_share(&owner, s.expose(), None).unwrap();
        assert!(st.new_shares_waiting);
    }
    rig.reopen();
    assert_eq!(rig.read(&id).unwrap(), "x");
    confirm(rig.v(), &new);
    let st = rig.v().status();
    assert!(!st.new_shares_waiting && !st.root_rotation);
    rig.open();
    assert_eq!(give(rig.v(), &old).err(), Some(Error::WrongShareSet));
    rig.shares = new;
    rig.reopen();
    assert_eq!(rig.read(&id).unwrap(), "x");
    assert_eq!(
        rig.v()
            .confirm_share(&owner, rig.shares[0].expose(), None)
            .err(),
        Some(Error::Conflict("no new shares are waiting"))
    );
    assert!(rig.check().ok);
}

#[test]
fn forged_new_shares_confirm_nothing() {
    let rig = Rig::new();
    let owner = user("owner");
    let new = rig
        .v()
        .rekey_shares(&owner, &texts(&rig.shares)[..3], ShareOptions::default())
        .unwrap();
    let v = rig.v();
    v.confirm_share(&owner, new[0].expose(), None).unwrap();
    v.confirm_share(&owner, new[1].expose(), None).unwrap();
    assert_eq!(
        v.confirm_share(&owner, &forged(&new[2]), None).err(),
        Some(Error::WrongShares)
    );
    assert!(v.status().new_shares_waiting);
    let denied = &rig.log("vault.confirm_share")[0];
    assert_eq!(denied.details["why"], "wrong_shares");
    confirm(v, &new);
}

#[test]
fn old_shares_with_an_old_seal_row_do_not_open_the_new_data() {
    let mut rig = Rig::new();
    let id = rig.secret("a", "before").meta.id;
    let old_row = seal_row(&mut rig);
    let mut old_backup = Vec::new();
    rig.v().backup(&sys(), &mut old_backup).unwrap();
    let new = replace(&rig);
    let version = NewVersion {
        values: one("password", "after"),
        ..NewVersion::default()
    };
    rig.v()
        .put_version(&user("ann"), &id, version, None)
        .unwrap();
    let old = std::mem::replace(&mut rig.shares, new);
    let new_row = seal_row(&mut rig);
    // The header of a backup is in clear and holds the same record.
    let n = u32::from_be_bytes(old_backup[8..12].try_into().unwrap()) as usize;
    let header: serde_json::Value = serde_json::from_slice(&old_backup[12..12 + n]).unwrap();
    let from_backup = serde_json::to_vec(&header["seal"]).unwrap();
    for seal in [old_row, from_backup] {
        write_seal(&mut rig, &seal);
        assert_eq!(give(rig.v(), &old).err(), Some(Error::Integrity));
        assert!(rig.v().status().sealed);
        assert_eq!(rig.read(&id).err(), Some(Error::Sealed));
    }
    write_seal(&mut rig, &new_row);
    unseal(rig.v(), &rig.shares);
    assert_eq!(rig.read(&id).unwrap(), "after");
    // An old backup with its old shares opens that backup and nothing else.
    let file = rig.dir.path().join("old.db");
    restore_backup(&mut old_backup.as_slice(), &texts(&old)[..3], &file).unwrap();
    let v = Vault::open(&file, rig.options.clone()).unwrap();
    unseal(&v, &old);
    let got = v.reveal(&user("ann"), &id, &ask(None)).unwrap();
    assert_eq!(password(&got), "before");
}

/// Seals well and gives another key back.
struct Forgetful(FakeTpm);
impl AutoUnseal for Forgetful {
    fn seal(&self, root: &[u8]) -> Result<Vec<u8>, AutoUnsealError> {
        self.0.seal(root)
    }
    fn unseal(&self, _: &[u8]) -> Result<SecretBytes, AutoUnsealError> {
        Ok(SecretBytes::new(vec![7; 32]))
    }
}

#[test]
fn a_machine_key_that_does_not_open_again_changes_nothing() {
    let mut rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    let bad = Forgetful(FakeTpm::default());
    let owner = user("owner");
    let old = rig.shares.clone();
    let t = texts(&old);
    let refused = Some(Error::AutoUnseal);
    assert_eq!(rig.v().enable_auto_unseal(&owner, &bad).err(), refused);
    assert_eq!(
        rig.v()
            .start_root_rotation(&owner, &t[..3], Some(&bad))
            .err(),
        refused
    );
    let st = rig.v().status();
    assert!(!st.auto_unseal && !st.root_rotation);
    let new = rig
        .v()
        .rekey_shares(&owner, &t[..3], ShareOptions::default())
        .unwrap();
    for s in &new[..2] {
        rig.v()
            .confirm_share(&owner, s.expose(), Some(&bad))
            .unwrap();
    }
    let last = rig.v().confirm_share(&owner, new[2].expose(), Some(&bad));
    assert_eq!(last.err(), refused);
    assert!(rig.v().status().new_shares_waiting);
    rig.reopen();
    assert_eq!(rig.read(&id).unwrap(), "x");
    // With a good one it goes on, and the machine opens it afterwards.
    let good = FakeTpm::default();
    for s in &new[..3] {
        rig.v()
            .confirm_share(&owner, s.expose(), Some(&good))
            .unwrap();
    }
    rig.open();
    rig.v().unseal_auto(&sys(), &good).unwrap();
    assert_eq!(rig.read(&id).unwrap(), "x");
}

fn stranger(session: usize, ip: usize) -> Context {
    Context {
        session_id: Some(format!("evil-{session}")),
        source_ip: Some(format!("10.9.{}.{}", ip / 250, ip % 250)),
        ..ctx(Actor::user("anonymous", "", AuthMethod::Saml))
    }
}

#[test]
fn a_forged_share_spoils_only_its_own_set() {
    let mut rig = Rig::new();
    rig.open();
    let v = rig.v();
    let owner = user("owner");
    v.unseal_share(&owner, rig.shares[0].expose()).unwrap();
    v.unseal_share(&owner, rig.shares[1].expose()).unwrap();
    let evil = stranger(0, 0);
    let two = |n: usize| {
        v.unseal_share(&evil, &forged(&rig.shares[n]))
            .map(|s| s.shares_given)
    };
    assert_eq!((two(2), two(3)), (Ok(1), Ok(2)));
    assert_eq!(two(4).err(), Some(Error::WrongShares));
    assert_eq!(v.status().shares_given, 2);
    let st = v.unseal_share(&owner, rig.shares[2].expose()).unwrap();
    assert!(!st.sealed);
}

#[test]
fn the_number_of_open_sets_is_limited() {
    let mut rig = Rig::new();
    rig.open();
    let v = rig.v();
    let owner = user("owner");
    v.unseal_share(&owner, rig.shares[0].expose()).unwrap();
    let bad = forged(&rig.shares[1]);
    // Many sessions of one address push out only each other.
    for n in 0..200 {
        v.unseal_share(&stranger(n, 1), &bad).unwrap();
    }
    assert_eq!(
        v.unseal_share(&stranger(199, 1), &bad).err(),
        Some(Error::RepeatedShare)
    );
    assert_eq!(
        v.unseal_share(&stranger(0, 1), &bad).unwrap().shares_given,
        1
    );
    // Many addresses: no more places, but those who began and the console go on.
    let mut refused = 0;
    for n in 0..200 {
        match v.unseal_share(&stranger(1000 + n, 1000 + n), &bad) {
            Err(Error::Busy) => refused += 1,
            other => drop(other.unwrap()),
        }
    }
    assert!(refused >= 130, "{refused}");
    let st = v.unseal_share(&owner, rig.shares[1].expose()).unwrap();
    assert_eq!(st.shares_given, 2);
    unseal(v, &rig.shares);
}
