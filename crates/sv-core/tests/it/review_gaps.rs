//! Finding F1: one bad record must not block export and removal for ever, and must never be hidden.
use crate::common::*;
use sv_core::*;

const AT: u64 = 6;
fn busy() -> Rig {
    let rig = Rig::with(|o| o.checkpoint_records = 5);
    let id = rig.secret("a", "x").meta.id;
    for _ in 0..12 {
        rig.read(&id).unwrap();
    }
    rig
}
fn audit_row(rig: &mut Rig, seq: u64) -> Vec<u8> {
    rig.close();
    let all = rows(&rig.path(), "audit");
    rig.reopen();
    let k = seq.to_be_bytes();
    all.into_iter().find(|(x, _)| x[..] == k).unwrap().1
}
fn flip(rig: &mut Rig, seq: u64, at: usize) {
    let mut bad = audit_row(rig, seq);
    bad[at] ^= 1;
    rig.attack(|t| put_raw(t, "audit", &seq.to_be_bytes(), Some(&bad)));
}
fn remove(rig: &mut Rig, table: &'static str, n: u64) {
    rig.attack(|t| put_raw(t, table, &n.to_be_bytes(), None));
}
fn accept(rig: &Rig) -> Result<Vec<AuditGap>> {
    rig.v()
        .audit_accept_damage(&sys(), &texts(&rig.shares)[..3])
}
fn export(rig: &Rig, through: u64) -> Result<(ArchiveInfo, Vec<u8>)> {
    let mut out = Vec::new();
    let info = rig.v().audit_export(&sys(), through, &mut out)?;
    Ok((info, out))
}
fn parts(gaps: &[AuditGap]) -> Vec<(u64, u64)> {
    gaps.iter().map(|g| (g.first, g.last)).collect()
}
/// The parts stay named and nothing else is wrong.
fn whole(rig: &Rig) {
    let c = rig.check();
    assert!(c.ok, "{} at {:?}", c.message, c.first_bad_seq);
}

#[test]
fn damage_is_accepted_only_with_shares_and_stays_named() {
    for how in ["removed", "changed", "two removed"] {
        let mut rig = busy();
        match how {
            "removed" => remove(&mut rig, "audit", AT),
            "changed" => flip(&mut rig, AT, 40),
            _ => rig.attack(|t| {
                put_raw(t, "audit", &AT.to_be_bytes(), None);
                put_raw(t, "audit", &(AT + 1).to_be_bytes(), None);
            }),
        }
        let last = if how == "two removed" { AT + 1 } else { AT };
        let through = rig.v().audit_head().unwrap().seq;
        assert_eq!(rig.check().first_bad_seq, Some(AT), "{how}");
        assert_eq!(export(&rig, through).err(), Some(Error::Integrity));
        // Not from outside, not with too few shares.
        let three = texts(&rig.shares);
        let v = rig.v();
        let got = v.audit_accept_damage(&user("owner"), &three[..3]);
        assert_eq!(got.err(), Some(Error::Denied));
        let got = v.audit_accept_damage(&sys(), &three[..2]);
        assert_eq!(got.err(), Some(Error::TooFewShares));
        assert_eq!(rig.check().first_bad_seq, Some(AT));
        assert!(v.audit_gaps(&sys()).unwrap().is_empty());

        let new = accept(&rig).unwrap();
        assert_eq!(parts(&new), [(AT, last)], "{how}");
        let r = &rig.log("audit.accept_damage")[0];
        assert_eq!((r.seq, r.details["first"].as_str()), (new[0].record, "6"));
        for _ in 0..2 {
            whole(&rig);
            assert!(rig.check().message.contains("1 damaged parts"));
            assert_eq!(rig.v().audit_gaps(&user("owner")).unwrap(), new);
            rig.reopen();
        }
        // Not inside of the part: the archive must end with a good record.
        assert!(matches!(export(&rig, AT), Err(Error::Invalid(m)) if m.contains("damaged")));
        let (info, out) = export(&rig, through).unwrap();
        assert_eq!(parts(&info.gaps), [(AT, last)]);
        let read = verify_archive(&mut out.as_slice(), &info.public_key).unwrap();
        assert_eq!(read.gaps, info.gaps);
        assert_eq!(read.records, info.records);
        rig.pass(8 * DAY);
        let gone = rig.v().audit_prune(&sys(), through, 7 * DAY).unwrap();
        assert!(gone > 0);
        for _ in 0..2 {
            whole(&rig);
            assert_eq!(parts(&rig.v().audit_gaps(&sys()).unwrap()), [(AT, last)]);
            rig.reopen();
        }
    }
}

#[test]
fn a_damaged_checkpoint_is_replaced_by_a_new_row() {
    let mut rig = busy();
    let through = rig.v().audit_head().unwrap().seq;
    remove(&mut rig, "checkpoints", 1);
    assert!(!rig.check().ok);
    assert_eq!(export(&rig, through).err(), Some(Error::Integrity));
    assert!(accept(&rig).unwrap().is_empty(), "no record is damaged");
    let r = &rig.log("audit.accept_damage")[0];
    assert_eq!(r.details["new_checkpoints"], "true");
    whole(&rig);
    assert!(rig.check().last_checkpoint.is_some());
    export(&rig, through).unwrap();
    rig.reopen();
    whole(&rig);
}

#[test]
fn a_later_change_in_or_beside_the_part_is_a_new_fault() {
    let mut rig = busy();
    let good = audit_row(&mut rig, AT);
    flip(&mut rig, AT, 40);
    accept(&rig).unwrap();
    whole(&rig);
    // Changed again, taken out, and the old record put back.
    for bad in [Some(vec![7; 90]), None, Some(good)] {
        rig.attack(|t| put_raw(t, "audit", &AT.to_be_bytes(), bad.as_deref()));
        let c = rig.check();
        assert_eq!(
            (c.ok, c.first_bad_seq.is_some()),
            (bad.as_ref().is_some_and(|b| b.len() > 90), !c.ok)
        );
        if !c.ok {
            assert_eq!(c.first_bad_seq, Some(AT));
        }
    }
    let mut rig = busy();
    flip(&mut rig, AT, 40);
    accept(&rig).unwrap();
    flip(&mut rig, AT + 1, 40);
    assert_eq!(rig.check().first_bad_seq, Some(AT + 1));
    assert_eq!(parts(&accept(&rig).unwrap()), [(AT, AT + 1)], "joined");
    whole(&rig);
    remove(&mut rig, "audit", AT + 4);
    assert_eq!(rig.check().first_bad_seq, Some(AT + 4));
    accept(&rig).unwrap();
    let all = rig.v().audit_gaps(&sys()).unwrap();
    assert_eq!(parts(&all), [(AT, AT + 1), (AT + 4, AT + 4)]);
}

#[test]
fn a_whole_chain_has_nothing_to_accept() {
    let rig = busy();
    let seq = rig.v().audit_head().unwrap().seq;
    assert!(accept(&rig).unwrap().is_empty());
    assert!(
        rig.log("audit.accept_damage")
            .iter()
            .all(|r| !r.details.contains_key("first"))
    );
    assert!(rig.v().audit_head().unwrap().seq >= seq);
    assert!(rig.v().audit_gaps(&sys()).unwrap().is_empty());
}

#[test]
fn an_archive_with_another_list_or_an_unnamed_hole_is_refused() {
    let mut rig = busy();
    remove(&mut rig, "audit", AT);
    accept(&rig).unwrap();
    let through = rig.v().audit_head().unwrap().seq;
    let (info, out) = export(&rig, through).unwrap();
    let text = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let read = |lines: &[&str]| {
        let all = lines.join("\n") + "\n";
        verify_archive(&mut all.as_bytes(), &info.public_key).map(drop)
    };
    assert_eq!(read(&lines), Ok(()));
    // One more record away.
    let mut hole = lines.clone();
    hole.remove(3);
    assert_eq!(read(&hole), Err(Error::Integrity));
    // The list says more than was signed.
    let more = lines[0].replace("\"last\":6", "\"last\":7");
    assert_ne!(more, lines[0]);
    let mut edited = lines.clone();
    edited[0] = &more;
    assert_eq!(read(&edited), Err(Error::Integrity));
}
