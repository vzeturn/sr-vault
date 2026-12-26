use crate::{common::*, seal::FakeTpm};
use sv_core::*;
use sv_types::*;

fn filled() -> (Rig, Vec<String>) {
    let rig = Rig::with(|o| o.checkpoint_records = 9);
    let ids = (0..12).map(|n| rig.secret(&format!("s{n}"), &format!("v{n}")).meta.id);
    let ids: Vec<_> = ids.collect();
    let put = |n: u32| KvOp::Put {
        collection: "settings".into(),
        key: format!("k{n}"),
        value: SecretBytes::new(vec![n as u8; 40]),
        expires_at: None,
        expected: Some(0),
    };
    rig.v()
        .kv_write(&sys(), (0..5).map(put).collect(), vec![])
        .unwrap();
    rig.v()
        .request_approval(&user("ann"), &ids[0], "why")
        .unwrap();
    (rig, ids)
}
fn all_there(rig: &Rig, ids: &[String]) {
    for (n, id) in ids.iter().enumerate() {
        assert_eq!(rig.read(id).unwrap(), format!("v{n}"));
    }
    for n in 0..5u8 {
        let item = rig
            .v()
            .kv_get("settings", &format!("k{n}"))
            .unwrap()
            .unwrap();
        assert_eq!(item.value.expose(), [n; 40]);
    }
    assert_eq!(rig.v().list_approvals(&user("ann")).unwrap().len(), 1);
    assert_eq!(rig.v().list_grants(&sys()).unwrap().len(), 2);
    let c = rig.check();
    assert!(c.ok, "{} at {:?}", c.message, c.first_bad_seq);
}
fn start(rig: &Rig) {
    let shares = texts(&rig.shares);
    rig.v()
        .start_root_rotation(&user("owner"), &shares[1..4], None)
        .unwrap();
}
fn to_the_end(rig: &Rig, rows: usize) -> u64 {
    let mut n = 0;
    loop {
        let p = rig.v().root_rotation_step(rows).unwrap();
        n += p.changed;
        if p.finished {
            return n;
        }
    }
}
/// The key number written in every encrypted row.
fn epochs(rig: &Rig) -> Vec<u32> {
    let number = |b: &[u8]| u32::from_be_bytes(b[1..5].try_into().unwrap());
    let mut all = Vec::new();
    for table in ["secrets", "grants", "approvals", "kv", "meta"] {
        for (k, v) in rows(&rig.path(), table) {
            if table != "meta" || k.starts_with(b"audit") {
                all.push(number(&v));
            }
        }
    }
    all.extend(
        rows(&rig.path(), "versions")
            .iter()
            .map(|(_, v)| number(&v[2..])),
    );
    all
}

#[test]
fn everything_moves_to_the_new_key() {
    let (mut rig, ids) = filled();
    let old_session = rig.v().session_key().unwrap();
    let old_public = rig.v().audit_public_key().unwrap();
    start(&rig);
    assert!(rig.v().status().root_rotation);
    assert!(to_the_end(&rig, 1000) > 12 + 12 + 5 + 2);
    assert!(!rig.v().status().root_rotation);
    assert_ne!(rig.v().session_key().unwrap(), old_session);
    assert_ne!(rig.v().audit_public_key().unwrap(), old_public);
    all_there(&rig, &ids);
    assert_eq!(rig.v().root_rotation_step(5).unwrap().changed, 0);
    rig.close();
    assert!(epochs(&rig).iter().all(|e| *e == 2));
    let seal = rows(&rig.path(), "meta")
        .into_iter()
        .find(|(k, _)| k == b"seal")
        .unwrap();
    let seal: serde_json::Value = serde_json::from_slice(&seal.1).unwrap();
    assert_eq!(seal["roots"].as_array().unwrap().len(), 1);
    rig.reopen();
    all_there(&rig, &ids);
    // And once more, so that three audit keys are in use.
    start(&rig);
    to_the_end(&rig, 1000);
    rig.reopen();
    all_there(&rig, &ids);
}

#[test]
fn stopped_after_every_step_and_resumed() {
    let (mut rig, ids) = filled();
    start(&rig);
    let mut steps = 0;
    loop {
        // The process ends here and starts again with the same shares.
        rig.reopen();
        assert!(rig.v().status().root_rotation);
        assert_eq!(
            rig.read(&ids[steps % ids.len()]).unwrap(),
            format!("v{}", steps % ids.len())
        );
        steps += 1;
        if rig.v().root_rotation_step(3).unwrap().finished {
            break;
        }
        assert!(steps < 100);
    }
    assert!(steps > 5);
    all_there(&rig, &ids);
    rig.reopen();
    all_there(&rig, &ids);
    assert_eq!(rig.log("vault.root_rotation").len(), 2);
    rig.close();
    assert!(epochs(&rig).iter().all(|e| *e == 2));
}

#[test]
fn power_loss_during_rotation() {
    let disk = Disk::default();
    let options = Options {
        clock: clock().0,
        ..Options::default()
    };
    let v = disk.vault(options.clone()).unwrap();
    let shares = set_up(&v);
    for n in 0..6 {
        v.create_secret(&user("ann"), input(&format!("s{n}"), Some("x")), None)
            .unwrap();
    }
    disk.0.lock().unwrap().images = Some(Vec::new());
    v.start_root_rotation(&sys(), &texts(&shares)[..3], None)
        .unwrap();
    while !v.root_rotation_step(2).unwrap().finished {}
    drop(v);
    let images = disk.0.lock().unwrap().images.take().unwrap();
    for (at, image) in images.into_iter().enumerate() {
        let v = Disk::from_image(image).vault(options.clone()).unwrap();
        unseal(&v, &shares);
        while !v.root_rotation_step(100).unwrap().finished {}
        for n in 0..6 {
            let name = SecretRef::Name(format!("s{n}"));
            let got = v
                .read_for_app(&sys(), &name, &VersionSelector::Current)
                .unwrap();
            assert_eq!(password(&got), "x");
        }
        assert!(v.audit_verify(&sys(), None).unwrap().ok, "image {at}");
    }
}

#[test]
fn work_goes_on_during_the_rotation() {
    let (mut rig, ids) = filled();
    start(&rig);
    std::thread::scope(|s| {
        let (rig, ids) = (&rig, &ids);
        s.spawn(move || {
            for n in 0..30 {
                rig.secret(&format!("new/{n}"), "n");
                assert_eq!(rig.read(&ids[n % 12]).unwrap(), format!("v{}", n % 12));
                assert!(rig.v().kv_get("settings", "k1").unwrap().is_some());
            }
        });
        s.spawn(move || to_the_end(rig, 2));
    });
    all_there(&rig, &ids);
    rig.reopen();
    all_there(&rig, &ids);
    rig.close();
    assert!(epochs(&rig).iter().all(|e| *e == 2));
}

#[test]
fn refused_starts_change_nothing() {
    let (rig, ids) = filled();
    let other = Rig::new();
    let s = texts(&rig.shares);
    let owner = user("owner");
    let v = rig.v();
    assert_eq!(
        v.start_root_rotation(&user("ann"), &s[..3], None).err(),
        Some(Error::Denied)
    );
    assert_eq!(
        v.start_root_rotation(&owner, &s[..2], None).err(),
        Some(Error::TooFewShares)
    );
    let mixed = [s[0], s[1], other.shares[2].expose()];
    assert_eq!(
        v.start_root_rotation(&owner, &mixed, None).err(),
        Some(Error::WrongShareSet)
    );
    assert!(!v.status().root_rotation);
    start(&rig);
    assert!(matches!(
        v.start_root_rotation(&owner, &s[..3], None),
        Err(Error::Conflict(_))
    ));
    to_the_end(&rig, 4);
    all_there(&rig, &ids);
    let log = rig.log("vault.root_rotation");
    assert_eq!(
        log.iter().filter(|r| r.outcome == Outcome::Denied).count(),
        3
    );
}

#[test]
fn a_damaged_row_does_not_stop_the_rotation() {
    let (mut rig, ids) = filled();
    rig.close();
    let (k, mut v) = rows(&rig.path(), "versions").remove(0);
    let last = v.len() - 1;
    v[30] ^= 1; // the wrapped key
    v[last] ^= 1;
    rig.attack(|t| put_raw(t, "versions", &k, Some(&v)));
    start(&rig);
    to_the_end(&rig, 5);
    let good = ids.iter().filter(|id| rig.read(id).is_ok()).count();
    assert_eq!(good, 11);
    // Named by the unseal and by the rotation.
    assert_eq!(rig.log("store.damaged_row").len(), 2);
}

#[test]
fn auto_unseal_during_the_rotation_and_no_new_shares() {
    let (mut rig, ids) = filled();
    let tpm = FakeTpm::default();
    let owner = user("owner");
    rig.v().enable_auto_unseal(&owner, &tpm).unwrap();
    let s = rig.shares.clone();
    rig.v()
        .start_root_rotation(&owner, &texts(&s)[..3], Some(&tpm))
        .unwrap();
    rig.v().root_rotation_step(4).unwrap();
    rig.open();
    rig.v().unseal_auto(&sys(), &tpm).unwrap();
    let options = ShareOptions::default();
    let early = rig.v().rekey_shares(&owner, &texts(&s)[2..], options);
    assert!(matches!(early.err(), Some(Error::Conflict(_))));
    to_the_end(&rig, 4);
    rig.open();
    rig.v().unseal_auto(&sys(), &tpm).unwrap();
    all_there(&rig, &ids);
    // Without a machine key for the new root key it is switched off, not half on.
    start(&rig);
    assert!(!rig.v().status().auto_unseal);
}
