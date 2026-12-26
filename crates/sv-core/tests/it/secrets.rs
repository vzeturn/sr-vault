use crate::common::*;
use std::sync::Barrier;
use sv_core::*;

fn put(rig: &Rig, id: &str, value: &str, stages: &[&str]) -> Result<VersionRecord> {
    let new = NewVersion {
        values: one("password", value),
        stages: stages.iter().map(|s| (*s).to_owned()).collect(),
        token: None,
    };
    rig.v().put_version(&user("ann"), id, new, None)
}
fn at(rig: &Rig, id: &str, stage: &str) -> Option<String> {
    let s = VersionSelector::Stage(stage.into());
    let r = rig.v().read_for_app(&sys(), &SecretRef::Id(id.into()), &s);
    r.ok().map(|o| password(&o).to_owned())
}
fn moves(rig: &Rig, id: &str, changes: &[(&str, Option<u32>)]) -> Result<Secret> {
    let c: Vec<_> = changes
        .iter()
        .map(|(s, to)| StageChange {
            stage: (*s).to_owned(),
            to: *to,
        })
        .collect();
    rig.v().change_stages(&user("ann"), id, &c, None)
}

#[test]
fn stages_follow_the_rules() {
    let mut rig = Rig::new();
    let id = rig.secret("a", "one").meta.id;
    put(&rig, &id, "two", &[]).unwrap();
    assert_eq!(at(&rig, &id, STAGE_CURRENT).as_deref(), Some("two"));
    assert_eq!(at(&rig, &id, STAGE_PREVIOUS).as_deref(), Some("one"));
    let v = put(&rig, &id, "three", &[STAGE_PENDING]).unwrap();
    assert_eq!(at(&rig, &id, STAGE_CURRENT).as_deref(), Some("two"));
    assert_eq!(at(&rig, &id, STAGE_PENDING).as_deref(), Some("three"));
    // The end of a rotation in one step.
    moves(
        &rig,
        &id,
        &[(STAGE_CURRENT, Some(v.version)), (STAGE_PENDING, None)],
    )
    .unwrap();
    rig.reopen();
    assert_eq!(at(&rig, &id, STAGE_CURRENT).as_deref(), Some("three"));
    assert_eq!(at(&rig, &id, STAGE_PREVIOUS).as_deref(), Some("two"));
    assert_eq!(at(&rig, &id, STAGE_PENDING), None);
    moves(&rig, &id, &[("blue", Some(1))]).unwrap();
    moves(&rig, &id, &[("blue", Some(2))]).unwrap();
    let all = rig.v().versions(&user("ann"), &id).unwrap();
    for stage in ["blue", STAGE_CURRENT, STAGE_PREVIOUS] {
        assert_eq!(
            all.iter()
                .filter(|v| v.stages.iter().any(|s| s == stage))
                .count(),
            1
        );
    }
    assert!(matches!(
        moves(&rig, &id, &[(STAGE_CURRENT, None)]),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        moves(&rig, &id, &[("x", Some(2)), ("y", Some(77))]).err(),
        Some(Error::NotFound)
    );
    assert_eq!(at(&rig, &id, "x"), None, "all or nothing");
    for bad in ["AWSOTHER", "awsx", "", "a b", "é"] {
        assert!(matches!(
            moves(&rig, &id, &[(bad, Some(1))]),
            Err(Error::Invalid(_))
        ));
    }
}

#[test]
fn a_name_is_used_once() {
    let rig = Rig::new();
    let id = rig.secret("a/b", "x").meta.id;
    let again = || {
        rig.v()
            .create_secret(&user("ann"), input("a/b", Some("y")), None)
    };
    assert!(matches!(again(), Err(Error::Conflict(_))));
    rig.v().delete_secret(&user("ann"), &id, None).unwrap();
    assert!(matches!(again(), Err(Error::Conflict(_))));
    let other = rig.secret("c", "z").meta.id;
    let taken = rig
        .v()
        .update_secret(&user("ann"), &other, input("a/b", None), None);
    assert!(matches!(taken, Err(Error::Conflict(_))));
    // Sixteen at once, in few commits: one winner.
    let gate = Barrier::new(16);
    let won = std::thread::scope(|s| {
        let try_it = || {
            gate.wait();
            let i = input("race", Some("v"));
            rig.v().create_secret(&user("ann"), i, None).is_ok()
        };
        let all: Vec<_> = (0..16).map(|_| s.spawn(try_it)).collect();
        all.into_iter()
            .filter(|_| true)
            .map(|t| t.join().unwrap())
            .filter(|ok| *ok)
            .count()
    });
    assert_eq!(won, 1);
}

#[test]
fn two_writers_at_once() {
    let rig = Rig::new();
    let s = rig.secret("a", "0");
    let (id, rev) = (s.meta.id, s.revision);
    for round in 0..10 {
        let gate = Barrier::new(2);
        let results: Vec<_> = std::thread::scope(|s| {
            let write = |n: u32| {
                gate.wait();
                let new = NewVersion {
                    values: one("password", &format!("{round}-{n}")),
                    ..NewVersion::default()
                };
                rig.v()
                    .put_version(&user("ann"), &id, new, Some(rev + round))
            };
            let t: Vec<_> = (0..2).map(|n| s.spawn(move || write(n))).collect();
            t.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let winner = results.iter().position(Result::is_ok).unwrap();
        assert_eq!(
            results[1 - winner].as_ref().err(),
            Some(&Error::StaleRevision)
        );
        assert_eq!(rig.read(&id).unwrap(), format!("{round}-{winner}"));
    }
    let stale = rig
        .v()
        .update_secret(&user("ann"), &id, input("a", None), Some(rev));
    assert_eq!(stale.err(), Some(Error::StaleRevision));
    let stale = rig.v().delete_secret(&user("ann"), &id, Some(rev));
    assert_eq!(stale.err(), Some(Error::StaleRevision));
}

#[test]
fn a_repeated_request_writes_once() {
    let rig = Rig::new();
    let ann = user("ann");
    let new = |value: &str| NewVersion {
        values: one("password", value),
        stages: vec![],
        token: Some("token-1".into()),
    };
    let make = |value| {
        rig.v()
            .create_secret(&ann, input("a", Some(value)), Some("token-0".into()))
    };
    let id = make("x").unwrap().meta.id;
    assert_eq!(make("x").unwrap().meta.id, id);
    assert!(matches!(make("y"), Err(Error::Conflict(_))));
    let first = rig.v().put_version(&ann, &id, new("p"), None).unwrap();
    assert_eq!(
        rig.v().put_version(&ann, &id, new("p"), None).unwrap(),
        first
    );
    assert!(matches!(
        rig.v().put_version(&ann, &id, new("q"), None),
        Err(Error::Conflict(_))
    ));
    assert_eq!(rig.v().versions(&ann, &id).unwrap().len(), 2);
    let by_token = VersionSelector::Token("token-1".into());
    let got = rig
        .v()
        .read_for_app(&sys(), &SecretRef::Id(id), &by_token)
        .unwrap();
    assert_eq!(password(&got), "p");
}

#[test]
fn delete_restore_and_purge() {
    let mut rig = Rig::new();
    let ann = user("ann");
    let id = rig.secret("a", "x").meta.id;
    rig.v().delete_secret(&ann, &id, None).unwrap();
    let list = |deleted| {
        let f = SecretFilter {
            deleted,
            ..SecretFilter::default()
        };
        rig.v()
            .list_secrets(&ann, &f, None, 10)
            .unwrap()
            .items
            .len()
    };
    assert_eq!((list(false), list(true)), (0, 1));
    assert!(matches!(
        rig.v().delete_secret(&ann, &id, None),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(put(&rig, &id, "y", &[]), Err(Error::Conflict(_))));
    rig.v().restore_secret(&ann, &id).unwrap();
    assert!(matches!(
        rig.v().restore_secret(&ann, &id),
        Err(Error::Conflict(_))
    ));
    assert_eq!(rig.read(&id).unwrap(), "x");
    rig.v().delete_secret(&ann, &id, None).unwrap();
    assert!(matches!(
        rig.v().purge_deleted(&sys(), DAY),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        rig.v().purge_deleted(&ann, 7 * DAY).err(),
        Some(Error::Denied)
    );
    rig.pass(7 * DAY - 1);
    assert_eq!(rig.v().purge_deleted(&sys(), 7 * DAY), Ok(0));
    rig.pass(1);
    assert_eq!(rig.v().purge_deleted(&user("owner"), 7 * DAY), Ok(1));
    rig.close();
    assert_eq!(rows(&rig.path(), "secrets").len(), 0);
    assert_eq!(rows(&rig.path(), "versions").len(), 0);
    rig.reopen();
    assert_eq!(rig.read(&id).err(), Some(Error::NotFound));
    rig.secret("a", "again");
}

#[test]
fn only_versions_without_a_label_are_pruned() {
    let rig = Rig::new();
    let id = rig.secret("a", "first").meta.id;
    moves(&rig, &id, &[("keep", Some(1))]).unwrap();
    for n in 0..110 {
        put(&rig, &id, &format!("v{n}"), &[]).unwrap();
        rig.pass(HOUR);
    }
    let all = rig.v().versions(&user("ann"), &id).unwrap();
    assert_eq!(all.len(), 100);
    assert_eq!(all[0].version, 1);
    assert_eq!(all[1].version, 13);
    assert_eq!(at(&rig, &id, "keep").as_deref(), Some("first"));
    assert_eq!(at(&rig, &id, STAGE_CURRENT).as_deref(), Some("v109"));
}

#[test]
fn bad_input_is_refused() {
    let rig = Rig::new();
    let ann = user("ann");
    let long = "n".repeat(513);
    for name in [
        "", "/", "/a", "a/", "a//b", "a/../b", ".", "a b", "a\\b", "ä", "a\0", &long,
    ] {
        let r = rig.v().create_secret(&ann, input(name, Some("x")), None);
        assert!(matches!(r, Err(Error::Invalid(_))), "{name:?}");
    }
    for field in ["", " ", "a\nb", &"f".repeat(129)] {
        let mut i = input("a", None);
        i.values = Some([(field.to_owned(), "x".to_owned())].into());
        assert!(matches!(
            rig.v().create_secret(&ann, i, None),
            Err(Error::Invalid(_))
        ));
    }
    let mut none = input("a", None);
    none.values = Some(Default::default());
    assert!(matches!(
        rig.v().create_secret(&ann, none, None),
        Err(Error::Invalid(_))
    ));
    let big = "x".repeat(128 * 1024);
    assert!(matches!(
        rig.v().create_secret(&ann, input("a", Some(&big)), None),
        Err(Error::Invalid(_))
    ));
    // The limit itself, control characters and other scripts in values are fine.
    let ok = format!("\0\n\"\\ đủ 🔑 {}", "x".repeat(120 * 1024));
    let id = rig.secret("a", &ok).meta.id;
    assert_eq!(rig.read(&id).unwrap(), ok);
    let empty = rig.secret("empty", "").meta.id;
    assert_eq!(rig.read(&empty).unwrap(), "");
}

#[test]
fn a_secret_without_a_value_yet() {
    let rig = Rig::new();
    let s = rig
        .v()
        .create_secret(&user("ann"), input("a", None), None)
        .unwrap();
    assert_eq!(s.meta.current_version, 0);
    assert_eq!(rig.read(&s.meta.id).err(), Some(Error::NotFound));
    put(&rig, &s.meta.id, "x", &[]).unwrap();
    assert_eq!(rig.read(&s.meta.id).unwrap(), "x");
}

#[test]
fn list_pages_and_filters() {
    let rig = Rig::new();
    for n in 0..25 {
        rig.secret(&format!("f{}/s{n:02}", n % 2), "x");
    }
    let mut i = input("f0/zz", None);
    i.description = "The Mail Server".into();
    rig.v().create_secret(&user("ann"), i, None).unwrap();
    let mut names = Vec::new();
    let mut cursor = None;
    loop {
        let f = SecretFilter::default();
        let p = rig
            .v()
            .list_secrets(&user("ann"), &f, cursor.as_deref(), 7)
            .unwrap();
        names.extend(p.items.into_iter().map(|m| m.name));
        cursor = p.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(names.len(), 26);
    assert!(names.is_sorted_by(|a, b| a < b));
    let f = SecretFilter {
        q: Some("mail".into()),
        folder: Some("f0".into()),
        kind: Some(sv_types::SecretKind::Login),
        deleted: false,
    };
    assert_eq!(
        rig.v()
            .list_secrets(&user("ann"), &f, None, 7)
            .unwrap()
            .items
            .len(),
        1
    );
}

#[test]
fn read_only_mode_stops_changes_but_not_reveals() {
    let rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    let ann = user("ann");
    rig.v().set_read_only(true);
    let v = rig.v();
    let refused = Some(Error::ReadOnly);
    assert_eq!(v.create_secret(&ann, input("b", None), None).err(), refused);
    assert_eq!(
        v.update_secret(&ann, &id, input("a", Some("y")), None)
            .err(),
        refused
    );
    assert_eq!(put(&rig, &id, "y", &[]).err(), refused);
    assert_eq!(v.delete_secret(&ann, &id, None).err(), refused);
    assert_eq!(v.request_approval(&ann, &id, "r").err(), refused);
    assert_eq!(
        v.put_grant(&sys(), role("z", sv_types::SystemRole::Auditor))
            .err(),
        refused
    );
    assert_eq!(rig.read(&id).unwrap(), "x");
    v.set_read_only(false);
    put(&rig, &id, "y", &[]).unwrap();
    assert_eq!(rig.read(&id).unwrap(), "y");
}
