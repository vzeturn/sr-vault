//! docs/tests/outside.md, S4: a signed export of a part of the records.
use crate::common::*;
use sv_core::*;

#[test]
fn a_part_verifies_holds_its_records_and_does_not_count_as_exported() {
    let rig = Rig::new();
    for name in ["a", "b", "c"] {
        rig.secret(name, "made-up");
    }
    let v = rig.v();
    let head = v.audit_head().unwrap().seq;
    let mut whole = Vec::new();
    let mut part = Vec::new();
    let (from, through) = (3, head - 1);
    let made = v
        .audit_export_part(&sys(), from, through, &mut part)
        .unwrap();
    assert_eq!((made.first_seq, made.last_seq), (from, through));
    assert_eq!(made.records, through - from + 1);
    let read = verify_archive(&mut part.as_slice(), &made.public_key).unwrap();
    assert_eq!(read, made);
    // The records before are in no file: nothing may be removed yet.
    let pruned = v.audit_prune(&user("owner"), through, 7 * 24 * 3_600_000);
    assert!(
        matches!(pruned, Err(Error::Conflict("export these records first"))),
        "{pruned:?}"
    );
    // The first record of the chain can be the first of a part.
    let all = v.audit_export_part(&sys(), 0, through, &mut whole).unwrap();
    assert_eq!(all.first_seq, 1);
    assert!(verify_archive(&mut whole.as_slice(), &all.public_key).is_ok());
    assert!(
        v.audit_export_part(&sys(), head + 9, head, &mut whole)
            .is_err()
    );
}
