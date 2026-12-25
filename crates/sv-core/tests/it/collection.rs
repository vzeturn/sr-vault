use crate::common::*;
use std::sync::Barrier;
use sv_core::*;
use sv_types::Outcome;

fn put(key: &str, value: &str, expected: Option<u64>, expires_at: Option<i64>) -> KvOp {
    KvOp::Put {
        collection: "c".into(),
        key: key.into(),
        value: SecretBytes::new(value.as_bytes().to_vec()),
        expires_at,
        expected,
    }
}
fn del(key: &str, expected: Option<u64>) -> KvOp {
    KvOp::Delete {
        collection: "c".into(),
        key: key.into(),
        expected,
    }
}
fn get(rig: &Rig, key: &str) -> Option<(u64, String)> {
    let i = rig.v().kv_get("c", key).unwrap()?;
    Some((
        i.revision,
        String::from_utf8(i.value.expose().to_vec()).unwrap(),
    ))
}
fn write(rig: &Rig, ops: Vec<KvOp>) -> Result<Vec<u64>> {
    rig.v().kv_write(&sys(), ops, vec![])
}

#[test]
fn put_get_list_delete() {
    let mut rig = Rig::new();
    assert_eq!(get(&rig, "a"), None);
    assert_eq!(write(&rig, vec![put("a", "1", Some(0), None)]), Ok(vec![1]));
    assert_eq!(write(&rig, vec![put("a", "2", Some(1), None)]), Ok(vec![2]));
    for wrong in [0, 1, 3] {
        assert_eq!(
            write(&rig, vec![put("a", "x", Some(wrong), None)]),
            Err(Error::StaleRevision)
        );
        assert_eq!(
            write(&rig, vec![del("a", Some(wrong))]),
            Err(Error::StaleRevision)
        );
    }
    write(
        &rig,
        vec![put("b", "", None, None), put("ab", "3", None, None)],
    )
    .unwrap();
    rig.reopen();
    assert_eq!(get(&rig, "a"), Some((2, "2".into())));
    let keys = |after: Option<&str>, n| -> Vec<String> {
        let l = rig.v().kv_list("c", after, n).unwrap();
        l.into_iter().map(|i| i.key).collect()
    };
    assert_eq!(keys(None, 10), ["a", "ab", "b"]);
    assert_eq!(keys(Some("a"), 1), ["ab"]);
    assert!(rig.v().kv_list("cc", None, 10).unwrap().is_empty());
    assert_eq!(
        write(&rig, vec![del("a", Some(2)), del("nothing", None)]),
        Ok(vec![0, 0])
    );
    assert_eq!(get(&rig, "a"), None);
    rig.close();
    assert_eq!(rows(&rig.path(), "kv").len(), 2);
}

#[test]
fn only_one_can_create() {
    let rig = Rig::new();
    let gate = Barrier::new(12);
    let results: Vec<_> = std::thread::scope(|s| {
        let try_it = || {
            gate.wait();
            write(&rig, vec![put("assertion", "1", Some(0), None)])
        };
        let t: Vec<_> = (0..12).map(|_| s.spawn(try_it)).collect();
        t.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
}

#[test]
fn records_end_and_are_purged() {
    let mut rig = Rig::new();
    let now = rig.time.load(std::sync::atomic::Ordering::SeqCst);
    write(
        &rig,
        vec![
            put("a", "1", None, Some(now + 10)),
            put("b", "2", None, None),
        ],
    )
    .unwrap();
    rig.pass(9);
    assert!(get(&rig, "a").is_some());
    rig.pass(1);
    assert_eq!(get(&rig, "a"), None);
    assert_eq!(rig.v().kv_list("c", None, 9).unwrap().len(), 1);
    // The end counts as absent, but the number goes on.
    assert_eq!(
        write(&rig, vec![put("a", "3", Some(0), Some(now + 20))]),
        Ok(vec![2])
    );
    rig.pass(10);
    assert_eq!(rig.v().kv_purge_expired(), Ok(1));
    assert_eq!(rig.v().kv_purge_expired(), Ok(0));
    rig.close();
    assert_eq!(rows(&rig.path(), "kv").len(), 1);
}

#[test]
fn all_or_nothing_with_the_audit_record() {
    let rig = Rig::new();
    let event = || vec![AuditEvent::new("settings.change", Outcome::Success)];
    let bad = vec![
        put("a", "1", None, None),
        put("a", "2", Some(1), None),
        put("b", "1", Some(7), None),
    ];
    assert_eq!(
        rig.v().kv_write(&sys(), bad, event()),
        Err(Error::StaleRevision)
    );
    assert_eq!(get(&rig, "a"), None);
    assert!(rig.log("settings.change").is_empty());
    let good = vec![
        put("a", "1", None, None),
        put("a", "2", Some(1), None),
        del("b", None),
    ];
    assert_eq!(rig.v().kv_write(&sys(), good, event()), Ok(vec![1, 2, 0]));
    assert_eq!(get(&rig, "a"), Some((2, "2".into())));
    assert_eq!(rig.log("settings.change").len(), 1);
    for (c, k) in [
        ("", "k"),
        ("c", ""),
        (&*"c".repeat(65), "k"),
        ("c", &*"k".repeat(1025)),
    ] {
        let op = KvOp::Delete {
            collection: c.into(),
            key: k.into(),
            expected: None,
        };
        assert!(matches!(write(&rig, vec![op]), Err(Error::Invalid(_))));
    }
    let big = "x".repeat((1 << 20) + 1);
    assert!(matches!(
        write(&rig, vec![put("a", &big, None, None)]),
        Err(Error::Invalid(_))
    ));
}
