//! What the setup of a vault asks of the core: what the vault holds, and a clock that begins again (ADR 0006).
use crate::common::*;
use sv_core::*;
use sv_types::*;

fn put(key: &str, expires_at: Option<i64>) -> KvOp {
    KvOp::Put {
        collection: "never.heard.of".into(),
        key: key.into(),
        value: SecretBytes::new(b"made up".to_vec()),
        expires_at,
        expected: None,
    }
}
fn set(rig: &Rig) -> Result<()> {
    let event = AuditEvent::new("setup.clock", Outcome::Success);
    rig.v().clock_was_set(&sys(), event)
}

#[test]
fn contents_tell_every_kind_of_thing() {
    let mut rig = Rig::empty(|_| {});
    rig.shares = rig.v().init(&sys(), ShareOptions::default()).unwrap();
    confirm(rig.v(), &rig.shares);
    assert_eq!(rig.v().contents().unwrap(), Contents::default());

    first_grants(rig.v());
    let end = rig.v().now() + HOUR;
    let ops = vec![put("stays", None), put("ends", Some(end))];
    rig.v().kv_write(&sys(), ops, vec![]).unwrap();
    let secret = rig.secret("erp/db", "made up");
    rig.v()
        .delete_secret(&user("ann"), &secret.meta.id, None)
        .unwrap();
    for _ in 0..2 {
        let c = rig.v().contents().unwrap();
        assert_eq!(c.grants.len(), 2);
        // A deleted secret is one that was there.
        assert_eq!(c.secrets, 1);
        let mut rows: Vec<_> = c.rows.iter().map(|r| (r.key.as_str(), r.ends)).collect();
        rows.sort();
        assert_eq!(rows, [("ends", true), ("stays", false)]);
        assert!(c.rows.iter().all(|r| r.collection == "never.heard.of"));
        rig.reopen();
    }
    rig.pass(2 * HOUR);
    let c = rig.v().contents().unwrap();
    assert_eq!(c.rows.len(), 1, "what has ended is not there");
    rig.open();
    assert!(rig.v().contents().is_err(), "a sealed vault tells nothing");
}

/// The time of a vault whose clock went back does not go back: it goes on from `at` with the time that passes.
fn goes_on_from(rig: &Rig, at: TimeMs) {
    let now = rig.v().now();
    assert!(
        (at..at + HOUR).contains(&now),
        "{now} is not just after {at}"
    );
}

#[test]
fn the_time_begins_again_only_when_it_is_told() {
    let mut rig = Rig::new();
    let start = rig.v().now();
    rig.pass(10 * HOUR);
    rig.v()
        .kv_write(&sys(), vec![put("a", None)], vec![])
        .unwrap();
    rig.pass(-10 * HOUR);
    goes_on_from(&rig, start + 10 * HOUR);
    assert!(
        rig.v()
            .clock_was_set(&user("owner"), AuditEvent::new("x", Outcome::Success))
            .is_err()
    );
    goes_on_from(&rig, start + 10 * HOUR);

    set(&rig).unwrap();
    assert_eq!(rig.v().now(), start);
    assert_eq!(rig.log("setup.clock").len(), 1);
    rig.pass(MINUTE);
    rig.v()
        .kv_write(&sys(), vec![put("b", None)], vec![])
        .unwrap();
    assert!(rig.check().ok);
    rig.reopen();
    assert_eq!(rig.v().now(), start + MINUTE);
    assert!(rig.check().ok);
    // Forwards needs nothing, and does no harm.
    rig.pass(DAY);
    set(&rig).unwrap();
    assert_eq!(rig.v().now(), start + MINUTE + DAY);
}

#[test]
fn a_vault_with_a_secret_keeps_its_time() {
    let mut rig = Rig::new();
    let secret = rig.secret("erp/db", "made up");
    rig.pass(10 * HOUR);
    rig.v()
        .kv_write(&sys(), vec![put("a", None)], vec![])
        .unwrap();
    let late = rig.v().now();
    rig.pass(-10 * HOUR);
    assert!(matches!(set(&rig), Err(Error::Conflict(_))));
    rig.v()
        .delete_secret(&user("ann"), &secret.meta.id, None)
        .unwrap();
    assert!(matches!(set(&rig), Err(Error::Conflict(_))));
    assert!(rig.v().now() >= late);
    assert!(rig.log("setup.clock").is_empty());
    rig.open();
    assert!(set(&rig).is_err(), "a sealed vault does not write");
}
