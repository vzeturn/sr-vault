//! Findings F2, F4, F5 and F6 of the third review.
use crate::common::*;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use sv_core::*;
use sv_types::*;

const MIB: u64 = 1 << 20;
fn allow(rig: &Rig, who: &str, folder: &str, caps: &[Capability]) -> Grant {
    let g = grant(SubjectKind::User, who, folder, caps);
    rig.v().put_grant(&sys(), g).unwrap()
}
fn sensitive(rig: &Rig) -> (String, SecretInput) {
    let mut i = input("erp/sa", Some("x"));
    i.sensitivity = Sensitivity::Critical;
    i.require_reason = true;
    let made = rig.v().create_secret(&user("ann"), i.clone(), None);
    i.values = None;
    (made.unwrap().meta.id, i)
}

/// A right that must go now does not wait until somebody made room.
#[test]
fn rights_can_always_be_taken_away() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Why {
        Switched,
        Low,
        Full,
    }
    for why in [Why::Switched, Why::Low, Why::Full] {
        let free = Arc::new(AtomicU64::new(100 * MIB));
        let f = free.clone();
        let mut rig = Rig::with(move |o| {
            o.reserve_bytes = MIB;
            o.free_space = Some(Arc::new(move || f.load(Ordering::SeqCst)));
        });
        let reserve = rig.dir.path().join("vault.db.reserve");
        let mut i = input("erp/sa", Some("x"));
        i.require_approval = true;
        let made = rig.v().create_secret(&user("ann"), i, None);
        let id = made.unwrap().meta.id;
        let g = allow(&rig, "eve", "erp", &[Capability::Reveal]);
        let second = allow(&rig, "bob", "erp", &[Capability::Reveal]);
        let ask_for = |who: &str| rig.v().request_approval(&user(who), &id, "why").unwrap();
        let (a, waits) = (ask_for("eve"), ask_for("bob"));
        let owner = user("owner");
        rig.v().decide_approval(&owner, &a.id, true, 60).unwrap();
        rig.v().reveal(&user("eve"), &id, &ask(None)).unwrap();
        let no = match why {
            Why::Switched => {
                rig.v().set_read_only(true);
                Error::ReadOnly
            }
            Why::Low => {
                free.store(MIB / 2, Ordering::SeqCst);
                Error::ReadOnly
            }
            Why::Full => {
                free.store(MIB / 8, Ordering::SeqCst);
                Error::DiskFull
            }
        };
        // Giving stops, and nobody without the right to refuse costs the reserve.
        let v = rig.v();
        assert_eq!(
            v.decide_approval(&owner, &waits.id, true, 60).err(),
            Some(no),
            "{why:?}"
        );
        let more = grant(SubjectKind::User, "eve", "/", &[Capability::Reveal]);
        assert_eq!(v.put_grant(&sys(), more).err(), Some(no));
        assert!(
            v.decide_approval(&user("eve"), &waits.id, false, 0)
                .is_err()
        );
        assert!(v.delete_grant(&user("eve"), &second.id).is_err());
        let strange = uuid::Uuid::new_v4().to_string();
        assert!(v.delete_grant(&owner, &strange).is_err());
        assert!(reserve.exists(), "{why:?}");
        // Taking away works.
        let gone = v.decide_approval(&owner, &a.id, false, 0).unwrap();
        assert_eq!(gone.state, ApprovalState::Refused);
        v.delete_grant(&owner, &g.id).unwrap();
        assert_eq!(reserve.exists(), why != Why::Full);
        assert!(v.reveal(&user("eve"), &id, &ask(None)).is_err());
        // It is durable, with its records.
        v.set_read_only(false);
        free.store(100 * MIB, Ordering::SeqCst);
        rig.reopen();
        let got = rig.v().reveal(&user("eve"), &id, &ask(None));
        assert_eq!(got.err(), Some(Error::NotFound));
        assert_eq!(rig.log("grant.delete")[0].outcome, Outcome::Success);
        assert_eq!(rig.log("approval.decide")[0].outcome, Outcome::Success);
        assert!(rig.check().ok);
    }
}

#[test]
fn a_new_name_that_gives_somebody_else_the_value_is_a_move() {
    let rig = Rig::new();
    let (id, mut i) = sensitive(&rig);
    allow(&rig, "eve", "erp/free", &[Capability::Reveal]);
    allow(&rig, "bob", "erp", &[Capability::Reveal]);
    let ann = user("ann");
    i.name = "erp/free".into();
    let got = rig.v().update_secret(&ann, &id, i.clone(), None);
    assert_eq!(got.err(), Some(Error::ApprovalRequired));
    let read = |who: &str| rig.v().reveal(&user(who), &id, &ask(Some("w")));
    assert!(read("eve").is_err());
    // Nobody gets more by this name: bob has the same right at both.
    let mut other = i.clone();
    other.name = "erp/other".into();
    rig.v().update_secret(&ann, &id, other, None).unwrap();
    // With a second person it goes.
    let c = ProtectionChange {
        name: i.name.clone(),
        sensitivity: i.sensitivity,
        require_reason: i.require_reason,
        require_approval: i.require_approval,
    };
    let a = rig
        .v()
        .request_protection_change(&ann, &id, &c, "why")
        .unwrap();
    rig.v()
        .decide_approval(&user("owner"), &a.id, true, 10)
        .unwrap();
    rig.v().update_secret(&ann, &id, i, None).unwrap();
    assert!(read("eve").is_ok());
}

#[test]
fn a_new_name_of_an_unprotected_secret_needs_nobody() {
    let rig = Rig::new();
    let id = rig.secret("erp/sa", "x").meta.id;
    allow(&rig, "eve", "erp/free", &[Capability::Reveal]);
    let new = input("erp/free", None);
    rig.v().update_secret(&user("ann"), &id, new, None).unwrap();
}

#[test]
fn nothing_is_stored_before_the_shares_are_confirmed() {
    let rig = Rig::empty(|_| {});
    // The answer with the shares is lost.
    rig.v().init(&sys(), ShareOptions::default()).unwrap();
    first_grants(rig.v());
    for value in [None, Some("x")] {
        let got = rig.v().create_secret(&user("ann"), input("a", value), None);
        assert_eq!(got.err(), Some(Error::SharesNotConfirmed));
    }
    let shares = rig.v().init(&sys(), ShareOptions::default()).unwrap();
    confirm(rig.v(), &shares);
    first_grants(rig.v());
    rig.secret("a", "x");
}

#[test]
fn merged_refusals_name_what_was_asked_for() {
    let rig = Rig::new();
    let miss = |n: usize| {
        let name = SecretRef::Name(format!("x{n}"));
        assert!(rig.v().get_secret(&user("eve"), &name).is_err());
    };
    (0..23).for_each(miss);
    rig.v().seal(&sys()).unwrap();
    unseal(rig.v(), &rig.shares);
    let r = &rig.log("access.refused")[0];
    for name in ["x20", "x21", "x22"] {
        assert!(r.details["targets"].contains(name), "{:?}", r.details);
    }
    assert!(!r.details.contains_key("more_targets"));
    (0..60).for_each(miss);
    rig.v().seal(&sys()).unwrap();
    unseal(rig.v(), &rig.shares);
    let r = &rig.log("access.refused")[0];
    assert_eq!(r.details["merged"], "40");
    assert!(r.details["targets"].contains("x39") && !r.details["targets"].contains("x40"));
    assert!(r.details.contains_key("more_targets"));
}
