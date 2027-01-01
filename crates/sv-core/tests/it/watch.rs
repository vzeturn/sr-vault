//! docs/tests/watch.md, UR12: what the watch holds at sealing.
use crate::common::*;

#[test]
fn sealing_saves_what_changed_and_then_empties_the_memory() {
    let rig = Rig::new();
    let id = rig.secret("erp/a", "made up").secret.meta.id;
    rig.v().delete_secret(&user("ann"), &id, None).unwrap();
    rig.v().watch_load();
    assert!(rig.v().reveal(&user("ann"), &id, &ask(None)).is_err());
    assert_eq!(rig.v().watch_notices().len(), 1);

    rig.v().seal(&sys()).unwrap();
    assert!(rig.v().watch_notices().is_empty());
    unseal(rig.v(), &rig.shares);
    assert_eq!(rig.v().watch_notices().len(), 1);
}
