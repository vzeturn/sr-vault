//! Findings H6, M1, M2, L2, L4, L7 and L10: what the audit chain can hide or prove.
use crate::common::*;
use sv_core::*;
use sv_types::*;

fn stage(name: &str, to: Option<u32>) -> StageChange {
    StageChange {
        stage: name.into(),
        to,
    }
}
fn new(value: &str, stages: Vec<String>) -> NewVersion {
    NewVersion {
        values: one("password", value),
        stages,
        token: None,
    }
}
fn verify(v: &Vault, known: Option<&AuditAnchor>) -> ChainStatus {
    v.audit_verify(&sys(), known).unwrap()
}

#[test]
fn export_and_prune_refuse_a_chain_with_a_hole() {
    let mut rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    for _ in 0..10 {
        rig.read(&id).unwrap();
    }
    let through = rig.v().audit_head().unwrap().seq - 1;
    // Exported while it was whole, damaged afterwards: the prune looks again.
    rig.v()
        .audit_export(&sys(), through, &mut Vec::new())
        .unwrap();
    rig.attack(|t| put_raw(t, "audit", &6u64.to_be_bytes(), None));
    let before = rig.v().stats().unwrap().audit_records;
    let mut out = Vec::new();
    let got = rig.v().audit_export(&sys(), through, &mut out);
    assert_eq!(got.err(), Some(Error::Integrity));
    assert!(out.is_empty(), "nothing signed");
    rig.pass(8 * DAY);
    let got = rig.v().audit_prune(&sys(), through, 7 * DAY);
    assert_eq!(got.err(), Some(Error::Integrity));
    assert!(rig.v().stats().unwrap().audit_records >= before);
    let c = verify(rig.v(), None);
    assert_eq!((c.ok, c.first_bad_seq), (false, Some(6)));
    for action in ["audit.export", "audit.prune"] {
        let r = &rig.log(action)[0];
        assert_eq!(r.outcome, Outcome::Failure);
        assert_eq!(r.details["record"], "6");
    }
}

#[test]
fn an_outside_copy_from_the_removed_part_is_named_as_not_compared() {
    let rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    let early = rig.v().audit_head().unwrap();
    for _ in 0..10 {
        rig.read(&id).unwrap();
    }
    let through = rig.v().audit_head().unwrap().seq;
    rig.v()
        .audit_export(&sys(), through, &mut Vec::new())
        .unwrap();
    rig.pass(8 * DAY);
    rig.v().audit_prune(&sys(), through, 7 * DAY).unwrap();
    let c = verify(rig.v(), Some(&early));
    assert!(c.ok && !c.compared);
    assert!(c.message.contains("already removed"));
    let now = rig.v().audit_head().unwrap();
    let c = verify(rig.v(), Some(&now));
    assert!(c.ok && c.compared);
    assert_eq!(rig.v().status().outside_copy, OutsideCopy::Matches);
}

#[test]
fn a_rollback_without_its_checkpoints_is_shown_only_by_the_outside_copy() {
    let mut rig = Rig::with(|o| o.checkpoint_records = 5);
    let id = rig.secret("a", "x").meta.id;
    let early = rig.v().audit_head().unwrap().seq;
    rig.close();
    let meta = rows(&rig.path(), "meta");
    let head = meta.into_iter().find(|(k, _)| k == b"audit_head").unwrap();
    let points = rows(&rig.path(), "checkpoints");
    rig.reopen();
    for _ in 0..40 {
        rig.read(&id).unwrap();
    }
    let known = rig.v().audit_head().unwrap();
    rig.close();
    let now = rows(&rig.path(), "checkpoints");
    assert!(now.len() > points.len() + 5);
    rig.attack(|t| {
        put_raw(t, "meta", b"audit_head", Some(&head.1));
        for seq in early + 1..=known.seq {
            put_raw(t, "audit", &seq.to_be_bytes(), None);
        }
        for (k, _) in now.iter().filter(|r| !points.contains(r)) {
            put_raw(t, "checkpoints", k, None);
        }
    });
    let c = verify(rig.v(), None);
    assert!(!c.compared);
    assert!(c.message.contains("not compared with an outside copy"));
    let c = verify(rig.v(), Some(&known));
    assert!(!c.ok && c.compared);
}

#[test]
fn a_stage_move_is_always_in_its_record() {
    let rig = Rig::new();
    let v = rig.v();
    let id = rig.secret("erp/sa", "old").meta.id;
    let ann = user("ann");
    v.put_version(&ann, &id, new("good", vec![]), None).unwrap();
    let many = |n: usize| {
        let mut c: Vec<StageChange> = (0..n).map(|i| stage(&format!("0{i:02}"), None)).collect();
        c.push(stage(STAGE_CURRENT, Some(1)));
        v.change_stages(&ann, &id, &c, None)
    };
    assert!(matches!(many(32), Err(Error::Invalid(_))));
    assert_eq!(rig.read(&id).unwrap(), "good");
    many(19).unwrap();
    let r = &rig.log("secret.change_stages")[0];
    assert_eq!(r.details[STAGE_CURRENT], "1");
    assert_eq!(r.details.len(), 20);
    let twice = [stage(STAGE_CURRENT, Some(2)), stage(STAGE_CURRENT, Some(1))];
    assert!(matches!(
        v.change_stages(&ann, &id, &twice, None),
        Err(Error::Invalid(_))
    ));
    // Long labels fill more than one text: all of them are there.
    let mut stages: Vec<String> = (0..15)
        .map(|i| format!("{i:02}{}", "z".repeat(250)))
        .collect();
    stages.push(STAGE_CURRENT.into());
    v.put_version(&ann, &id, new("y", stages.clone()), None)
        .unwrap();
    let r = &rig.log("secret.put_version")[0];
    let texts = r.details.iter().filter(|(k, _)| k.starts_with("stages"));
    let all = texts.map(|(_, v)| v.as_str()).collect::<Vec<_>>().join(",");
    for s in &stages {
        assert!(all.split(',').any(|t| t == s));
    }
    assert!(!r.details.contains_key("truncated"));
}

#[test]
fn every_shown_field_is_in_the_record() {
    let rig = Rig::new();
    let fields: Vec<String> = (0..64)
        .map(|i| format!("{i:02}{}", "f".repeat(126)))
        .collect();
    let values = fields.iter().map(|f| (f.clone(), "v".to_owned()));
    let mut i = input("a", None);
    i.values = Some(values.collect());
    let id = rig
        .v()
        .create_secret(&user("ann"), i, None)
        .unwrap()
        .meta
        .id;
    rig.v().reveal(&user("ann"), &id, &ask(None)).unwrap();
    let r = &rig.log("secret.reveal")[0];
    let texts = r.details.iter().filter(|(k, _)| k.starts_with("fields"));
    let shown: Vec<&str> = texts.flat_map(|(_, v)| v.split(',')).collect();
    assert_eq!(shown.len(), 64);
    assert!(fields.iter().all(|f| shown.contains(&f.as_str())));
    assert!(!r.details.contains_key("truncated"));
}

#[test]
fn junk_while_sealed_does_not_push_real_events_out() {
    let mut rig = Rig::with(|o| o.max_spool = 50);
    rig.open();
    let nobody = ctx(Actor::user("anonymous", "", AuthMethod::Saml));
    for _ in 0..200 {
        assert!(rig.v().unseal_share(&nobody, "junk").is_err());
    }
    let event = AuditEvent::new("network.change", Outcome::Success);
    rig.v().record(&sys(), event).unwrap();
    unseal(rig.v(), &rig.shares);
    assert_eq!(rig.log("network.change").len(), 1);
    assert_eq!(rig.log("audit.spool_lost").len(), 0);
    let log = rig.log("vault.unseal_share");
    let bad: Vec<_> = log
        .iter()
        .filter(|r| r.outcome == Outcome::Denied)
        .collect();
    assert_eq!(bad.len(), 21);
    assert_eq!(
        bad[0].details["merged"], "180",
        "and the number of the rest"
    );
}

#[test]
fn archives_carry_the_public_keys_of_all_checkpoints() {
    let rig = Rig::with(|o| o.checkpoint_records = 5);
    let first = rig.v().audit_public_key().unwrap();
    for n in 0..10 {
        rig.secret(&format!("s{n}"), "x");
    }
    let shares = texts(&rig.shares);
    rig.v()
        .start_root_rotation(&sys(), &shares[..3], None)
        .unwrap();
    while !rig.v().root_rotation_step(100).unwrap().finished {}
    let second = rig.v().audit_public_key().unwrap();
    assert_ne!(first, second, "independent keys");
    let mut out = Vec::new();
    let through = rig.v().audit_head().unwrap().seq;
    rig.v().audit_export(&sys(), through, &mut out).unwrap();
    let line = out.split(|b| *b == b'\n').next().unwrap();
    let head: serde_json::Value = serde_json::from_slice(line).unwrap();
    let keys = head["public_keys"].as_array().unwrap();
    let keys: Vec<&str> = keys
        .iter()
        .map(|k| k["public_key"].as_str().unwrap())
        .collect();
    assert_eq!(keys, [first.as_str(), second.as_str()]);
    verify_archive(&mut out.as_slice(), &second).unwrap();
}

#[test]
fn prunes_at_once_never_bring_the_base_back() {
    let rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    for _ in 0..300 {
        rig.read(&id).unwrap();
    }
    let through = rig.v().audit_head().unwrap().seq;
    rig.v()
        .audit_export(&sys(), through, &mut Vec::new())
        .unwrap();
    rig.pass(8 * DAY);
    let gate = std::sync::Barrier::new(8);
    let removed: u64 = std::thread::scope(|s| {
        let one = |n: u64| {
            let (rig, gate) = (&rig, &gate);
            s.spawn(move || {
                gate.wait();
                match rig.v().audit_prune(&sys(), through - n * 30, 7 * DAY) {
                    Ok(n) => n,
                    Err(e) => {
                        assert_eq!(e, Error::Busy);
                        0
                    }
                }
            })
        };
        let all: Vec<_> = (0..8).map(one).collect();
        all.into_iter().map(|t| t.join().unwrap()).sum()
    });
    let c = verify(rig.v(), None);
    assert!(c.ok, "{} at {:?}", c.message, c.first_bad_seq);
    let left = rig.v().audit_since(&sys(), 1, 1).unwrap()[0].seq;
    assert_eq!(left, removed + 1);
}

#[test]
fn the_record_of_a_restore_cannot_be_taken_out() {
    let rig = Rig::new();
    rig.secret("a", "x");
    let mut data = Vec::new();
    rig.v().backup(&sys(), &mut data).unwrap();
    let file = rig.dir.path().join("back.db");
    let s = texts(&rig.shares);
    restore_backup(&mut data.as_slice(), &s[..3], &file).unwrap();
    // The plain table for events while sealed is emptied before the first unseal.
    let spool = rows(&file, "spool");
    let db = redb::Database::open(&file).unwrap();
    let txn = db.begin_write().unwrap();
    for (k, _) in &spool {
        put_raw(&txn, "spool", k, None);
    }
    txn.commit().unwrap();
    drop(db);
    let v = Vault::open(&file, rig.options.clone()).unwrap();
    unseal(&v, &rig.shares);
    let log = log_of(&v, "backup.restored");
    assert_eq!(log.len(), 1);
    assert!(!log[0].details.contains_key("spooled"));
    assert!(verify(&v, None).ok);
}

/// A caller without rights makes a few records, not one per miss, also while changes are switched off.
#[test]
fn many_misses_of_one_caller_are_merged() {
    let rig = Rig::new();
    let v = rig.v();
    v.set_read_only(true);
    let before = v.audit_head().unwrap().seq;
    let miss = |n: usize, who: &str| {
        let name = SecretRef::Name(format!("x{n}"));
        assert_eq!(v.get_secret(&user(who), &name).err(), Some(Error::NotFound));
    };
    for n in 0..500 {
        miss(n, "eve");
    }
    miss(0, "bob");
    assert_eq!(v.audit_head().unwrap().seq, before + 21);
    rig.pass(MINUTE);
    let limit = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while rig.log("access.refused").is_empty() {
        assert!(std::time::Instant::now() < limit);
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let r = &rig.log("access.refused")[0];
    assert_eq!(
        (r.actor_id.as_str(), r.details["merged"].as_str()),
        ("eve", "480")
    );
}

/// The count of a window is written before the keys go.
#[test]
fn merged_refusals_are_not_lost_with_the_seal() {
    let rig = Rig::new();
    for n in 0..30 {
        let name = SecretRef::Name(format!("x{n}"));
        assert!(rig.v().get_secret(&user("eve"), &name).is_err());
    }
    rig.v().seal(&sys()).unwrap();
    unseal(rig.v(), &rig.shares);
    assert_eq!(rig.log("access.refused")[0].details["merged"], "10");
}
