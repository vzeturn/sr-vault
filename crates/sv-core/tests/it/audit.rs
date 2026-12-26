use crate::common::*;
use std::time::{Duration, Instant};
use sv_core::*;
use sv_types::*;

/// 20 reveals and no checkpoint near the end.
fn filled(checkpoint: u64) -> Rig {
    let rig = Rig::with(|o| o.checkpoint_records = checkpoint);
    let id = rig.secret("a", "x").meta.id;
    for _ in 0..20 {
        rig.read(&id).unwrap();
    }
    assert!(rig.check().ok);
    rig
}
fn key(seq: u64) -> [u8; 8] {
    seq.to_be_bytes()
}
fn row(rig: &Rig, seq: u64) -> Vec<u8> {
    let all = rows(&rig.path(), "audit");
    all.into_iter().find(|(k, _)| *k == key(seq)).unwrap().1
}
fn bad_at(rig: &Rig, seq: u64) {
    let c = rig.check();
    assert!(!c.ok);
    assert_eq!(c.first_bad_seq, Some(seq), "{}", c.message);
}

#[test]
fn an_edited_record_is_found() {
    let mut rig = filled(1000);
    rig.close();
    let good = row(&rig, 9);
    for at in [0, 6, 40, good.len() - 1] {
        let mut bad = good.clone();
        bad[at] ^= 0x80;
        rig.attack(|t| put_raw(t, "audit", &key(9), Some(&bad)));
        bad_at(&rig, 9);
        rig.close();
    }
    rig.attack(|t| put_raw(t, "audit", &key(9), Some(&good)));
    assert!(rig.check().ok);
    assert_eq!(
        rig.log("audit.verify")
            .iter()
            .filter(|r| r.outcome == Outcome::Failure)
            .count(),
        4
    );
}

#[test]
fn a_removed_record_is_found() {
    for seq in [1, 9] {
        let mut rig = filled(1000);
        rig.attack(|t| put_raw(t, "audit", &key(seq), None));
        bad_at(&rig, seq);
    }
}

#[test]
fn exchanged_and_copied_records_are_found() {
    let mut rig = filled(1000);
    rig.close();
    let (a, b) = (row(&rig, 9), row(&rig, 11));
    rig.attack(|t| {
        put_raw(t, "audit", &key(9), Some(&b));
        put_raw(t, "audit", &key(11), Some(&a));
    });
    bad_at(&rig, 9);
    // An old record put in place of a newer one.
    rig.attack(|t| {
        put_raw(t, "audit", &key(9), Some(&a));
        put_raw(t, "audit", &key(11), Some(&a));
    });
    bad_at(&rig, 11);
}

#[test]
fn a_cut_tail_is_found() {
    let mut rig = filled(1000);
    let last = rig.v().audit_head().unwrap().seq;
    rig.attack(|t| {
        for seq in last - 2..=last {
            put_raw(t, "audit", &key(seq), None);
        }
    });
    bad_at(&rig, last - 2);
}

/// The attacker also brings back the head record of an earlier moment.
fn rolled_back(checkpoint: u64) -> (Rig, AuditAnchor, u64) {
    let mut rig = Rig::with(|o| o.checkpoint_records = checkpoint);
    let id = rig.secret("a", "x").meta.id;
    let early = rig.v().audit_head().unwrap().seq;
    rig.close();
    let head = rows(&rig.path(), "meta")
        .into_iter()
        .find(|(k, _)| k == b"audit_head")
        .unwrap();
    rig.reopen();
    for _ in 0..20 {
        rig.read(&id).unwrap();
    }
    let known = rig.v().audit_head().unwrap();
    rig.attack(|t| {
        put_raw(t, "meta", b"audit_head", Some(&head.1));
        for seq in early + 1..=known.seq {
            put_raw(t, "audit", &key(seq), None);
        }
    });
    (rig, known, early)
}

#[test]
fn a_rolled_back_tail_is_found_by_a_checkpoint() {
    let (rig, _, early) = rolled_back(10);
    let c = rig.check();
    assert!(!c.ok);
    assert!(c.first_bad_seq.unwrap() <= early + 2);
}

#[test]
fn a_rolled_back_tail_is_found_by_the_outside_copy() {
    let (rig, known, _) = rolled_back(1000);
    // Without a checkpoint or a copy nobody can see it: this is why records are forwarded.
    assert!(rig.check().ok);
    let v = rig.v();
    assert!(!v.audit_verify(&sys(), Some(&known)).unwrap().ok);
    let id = v
        .get_secret(&user("ann"), &SecretRef::Name("a".into()))
        .unwrap()
        .meta
        .id;
    while v.audit_head().unwrap().seq <= known.seq {
        rig.read(&id).unwrap();
    }
    let c = v.audit_verify(&sys(), Some(&known)).unwrap();
    assert_eq!((c.ok, c.first_bad_seq), (false, Some(known.seq)));
}

#[test]
fn removed_and_edited_checkpoints_are_found() {
    let mut rig = filled(5);
    rig.close();
    let all = rows(&rig.path(), "checkpoints");
    assert!(all.len() >= 4);
    let last = all.last().unwrap().clone();
    rig.attack(|t| put_raw(t, "checkpoints", &last.0, None));
    assert!(!rig.check().ok);
    let mut rig = filled(5);
    rig.attack(|t| put_raw(t, "checkpoints", &key(2), None));
    assert!(!rig.check().ok);
    let mut rig = filled(5);
    rig.close();
    let cp = rows(&rig.path(), "checkpoints")[1].1.clone();
    let text = String::from_utf8(cp)
        .unwrap()
        .replace("\"time\":18", "\"time\":17");
    rig.attack(|t| put_raw(t, "checkpoints", &key(2), Some(text.as_bytes())));
    assert!(!rig.check().ok);
}

#[test]
fn checkpoints_by_number_and_by_time() {
    let mut rig = filled(10);
    let seq = rig.v().audit_head().unwrap().seq;
    rig.close();
    assert_eq!(rows(&rig.path(), "checkpoints").len() as u64, seq / 10);
    let rig = filled(1000);
    assert_eq!(rig.check().last_checkpoint, None);
    rig.pass(5 * MINUTE);
    // No new traffic: the writer looks by itself twice a second.
    let end = Instant::now() + Duration::from_secs(10);
    while rig.log("audit.verify").is_empty() || rig.check().last_checkpoint.is_none() {
        assert!(Instant::now() < end, "no checkpoint");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn sealed_time_events_enter_the_chain_once_and_in_order() {
    let mut rig = Rig::with(|o| o.max_spool = 5);
    rig.open();
    let event = |n: u32| {
        let mut e = AuditEvent::new("auth.local", Outcome::Denied).detail("n", n);
        e.target_name = Some("typed name".into());
        e
    };
    rig.pass(1000);
    for n in 0..8 {
        assert_eq!(rig.v().record(&user("x"), event(n)).unwrap(), 0);
    }
    unseal(rig.v(), &rig.shares);
    let log = rig.log("auth.local");
    let got: Vec<_> = log.iter().rev().map(|r| r.details["n"].as_str()).collect();
    assert_eq!(got, ["0", "1", "2", "3", "4"]);
    assert!(
        log.iter()
            .all(|r| r.details["spooled"] == "true" && r.target_name.is_none())
    );
    // Three events and the two shares did not fit.
    assert_eq!(rig.log("audit.spool_lost")[0].details["over_limit"], "5");
    rig.reopen();
    assert_eq!(rig.log("auth.local").len(), 5);
    assert_eq!(rig.log("audit.spool_lost").len(), 1);
    assert!(rig.check().ok);
}

#[test]
fn events_before_the_first_setup_are_kept() {
    let rig = Rig::empty(|_| {});
    rig.v()
        .record(&sys(), AuditEvent::new("setup.code", Outcome::Denied))
        .unwrap();
    rig.v().init(&sys(), ShareOptions::default()).unwrap();
    assert_eq!(rig.log("setup.code")[0].seq, 1);
    assert_eq!(rig.log("vault.init")[0].seq, 2);
}

#[test]
fn a_damaged_spool_does_not_stop_the_unseal() {
    let mut rig = Rig::new();
    rig.attack(|t| {
        put_raw(t, "spool", &key(1), Some(b"{not json"));
        put_raw(t, "meta", b"spool_dropped", Some(b"?"));
    });
    assert_eq!(rig.log("audit.spool_lost")[0].details["damaged"], "1");
}

#[test]
fn query_filters_and_pages() {
    let rig = filled(1000);
    let v = rig.v();
    let all = AuditFilter::default();
    let mut seqs = Vec::new();
    let mut cursor = None;
    loop {
        let p = v
            .audit_query(&user("owner"), &all, cursor.as_deref(), 7)
            .unwrap();
        seqs.extend(p.items.iter().map(|r| r.seq));
        cursor = p.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    let head = v.audit_head().unwrap().seq;
    assert_eq!(seqs, (1..=head).rev().collect::<Vec<_>>());

    rig.pass(HOUR);
    let now = rig.time.load(std::sync::atomic::Ordering::SeqCst);
    let mut other = input("b", Some("y"));
    other.require_reason = true;
    let id = v.create_secret(&user("ann"), other, None).unwrap().meta.id;
    v.reveal(&user("ann"), &id, &ask(Some("Big Outage")))
        .unwrap();
    let count = |f: AuditFilter| v.audit_query(&sys(), &f, None, 100).unwrap().items.len();
    let f = AuditFilter::default;
    assert_eq!(
        count(AuditFilter {
            from: Some(now),
            ..f()
        }),
        2
    );
    assert_eq!(
        count(AuditFilter {
            target_id: Some(id),
            ..f()
        }),
        2
    );
    assert_eq!(
        count(AuditFilter {
            q: Some("big out".into()),
            ..f()
        }),
        1
    );
    assert_eq!(
        count(AuditFilter {
            action: Some("secret.reveal".into()),
            ..f()
        }),
        21
    );
    assert_eq!(
        count(AuditFilter {
            action: Some("sec".into()),
            ..f()
        }),
        0
    );
    assert_eq!(
        count(AuditFilter {
            outcome: Some(Outcome::Denied),
            ..f()
        }),
        0
    );
    assert_eq!(
        count(AuditFilter {
            actor_id: Some("ann".into()),
            to: Some(now - 1),
            ..f()
        }),
        21
    );
    let counts = v.audit_counts(&sys(), now).unwrap();
    assert_eq!(
        counts.counts[&("secret.reveal".to_owned(), Outcome::Success)],
        1
    );

    // Who may read it.
    assert_eq!(
        v.audit_query(&user("ann"), &all, None, 5).err(),
        Some(Error::Denied)
    );
    v.put_grant(&sys(), role("aud", SystemRole::Auditor))
        .unwrap();
    assert!(v.audit_query(&user("aud"), &all, None, 5).is_ok());
    assert_eq!(
        v.audit_since(&user("owner"), 1, 5).err(),
        Some(Error::Denied)
    );
    assert!(matches!(
        v.audit_query(&sys(), &all, Some("x"), 5),
        Err(Error::Invalid(_))
    ));
    let next = v.audit_since(&sys(), 3, 4).unwrap();
    assert_eq!(next.iter().map(|r| r.seq).collect::<Vec<_>>(), [3, 4, 5, 6]);
    assert_eq!(next[1].prev_hash, next[0].hash);
}

#[test]
fn long_and_many_texts_are_cut() {
    let rig = Rig::new();
    let mut e = AuditEvent::new("x", Outcome::Denied).reason(Some(&"đ".repeat(5000)));
    for n in 0..100 {
        e = e.detail(&format!("k{n:03}"), "v".repeat(5000));
    }
    rig.v().record(&user(&"u".repeat(100_000)), e).unwrap();
    let r = &rig.log("x")[0];
    assert_eq!(r.reason.as_ref().unwrap().chars().count(), 1024);
    // 32, and the note that this is not all.
    assert_eq!((r.details.len(), r.actor_id.len()), (33, 1024));
    assert!(r.details["truncated"].ends_with("left out: 68"));
}

#[test]
fn fingerprints_are_stable_and_hide_the_text() {
    let rig = Rig::new();
    let f = |t: &str| rig.v().fingerprint(t).unwrap();
    assert_eq!(f("ann"), f("ann"));
    assert_ne!(f("ann"), f("Ann"));
    assert_ne!(f("ann"), Rig::new().v().fingerprint("ann").unwrap());
}

#[test]
fn export_check_and_prune() {
    let mut rig = filled(8);
    let v = rig.v();
    let owner = user("owner");
    let key = v.audit_public_key().unwrap();
    assert_eq!(
        v.audit_export(&user("ann"), 5, &mut Vec::new()).err(),
        Some(Error::Denied)
    );
    let week = 7 * DAY;
    assert!(matches!(
        v.audit_prune(&owner, 10, week),
        Err(Error::Conflict(_))
    ));
    let mut file = Vec::new();
    let info = v.audit_export(&owner, 15, &mut file).unwrap();
    assert_eq!((info.first_seq, info.last_seq, info.records), (1, 15, 15));
    assert_eq!(verify_archive(&mut file.as_slice(), &key).unwrap(), info);
    assert!(matches!(
        v.audit_export(&owner, 1 << 40, &mut Vec::new()),
        Err(Error::Invalid(_))
    ));

    // Any changed byte, any cut, another key.
    for at in (0..file.len()).step_by(97).chain([file.len() - 2]) {
        let mut bad = file.clone();
        bad[at] ^= 1;
        assert!(
            verify_archive(&mut bad.as_slice(), &key).is_err(),
            "byte {at}"
        );
        assert!(verify_archive(&mut &file[..at], &key).is_err(), "cut {at}");
    }
    let other = Rig::new().v().audit_public_key().unwrap();
    assert!(verify_archive(&mut file.as_slice(), &other).is_err());

    assert!(
        matches!(v.audit_prune(&owner, 10, week), Err(Error::Conflict(_))),
        "too new"
    );
    rig.pass(week);
    let v = rig.v();
    assert!(matches!(
        v.audit_prune(&owner, 10, week - 1),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        v.audit_prune(&owner, 16, week),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        v.audit_prune(&user("ann"), 10, week).err(),
        Some(Error::Denied)
    );
    assert_eq!(v.audit_prune(&owner, 10, week), Ok(10));
    assert_eq!(v.audit_prune(&owner, 10, week), Ok(0));
    let c = rig.check();
    assert!(c.ok, "{}", c.message);
    rig.reopen();
    assert!(rig.check().ok);
    let mut second = Vec::new();
    rig.v().audit_export(&owner, 20, &mut second).unwrap();
    let info = verify_archive(&mut second.as_slice(), &key).unwrap();
    assert_eq!(info.first_seq, 11);
    // The two archives fit together.
    let line = |f: &[u8], n: usize| -> serde_json::Value {
        serde_json::from_slice(f.split(|b| *b == b'\n').nth(n).unwrap()).unwrap()
    };
    assert_eq!(line(&second, 1)["prev_hash"], line(&file, 10)["hash"]);
    // What is missing after the prune is still found.
    rig.attack(|t| put_raw(t, "audit", &11u64.to_be_bytes(), None));
    bad_at(&rig, 11);
}
