//! Findings M6, M7 and L1: the second person, one approval at a time, and a clock that is set back.
use crate::common::*;
use sv_core::*;
use sv_types::*;

fn allow(rig: &Rig, who: &str, folder: &str, caps: &[Capability]) {
    let g = grant(SubjectKind::User, who, folder, caps);
    rig.v().put_grant(&sys(), g).unwrap();
}
fn protected(rig: &Rig) -> (String, SecretInput) {
    let mut i = input("erp/sa", Some("x"));
    i.require_approval = true;
    i.require_reason = true;
    i.sensitivity = Sensitivity::High;
    let made = rig.v().create_secret(&user("ann"), i.clone(), None);
    i.values = None;
    (made.unwrap().meta.id, i)
}
fn change(i: &SecretInput) -> ProtectionChange {
    ProtectionChange {
        name: i.name.clone(),
        sensitivity: i.sensitivity,
        require_reason: i.require_reason,
        require_approval: i.require_approval,
    }
}
/// Every way to less protection.
fn ways(i: &SecretInput) -> Vec<SecretInput> {
    let ways: [fn(&mut SecretInput); 5] = [
        |i| i.require_approval = false,
        |i| i.require_reason = false,
        |i| i.sensitivity = Sensitivity::Normal,
        |i| i.name = "open/sa".into(),
        |i| i.name = "sa".into(),
    ];
    let one = |way: fn(&mut SecretInput)| {
        let mut i = i.clone();
        way(&mut i);
        i
    };
    ways.into_iter().map(one).collect()
}

#[test]
fn manage_and_reveal_do_not_replace_the_second_person() {
    let rig = Rig::new();
    let v = rig.v();
    let (id, as_is) = protected(&rig);
    allow(&rig, "bob", "/", &[Capability::Reveal, Capability::Manage]);
    let bob = user("bob");
    for less in ways(&as_is) {
        let update = || v.update_secret(&bob, &id, less.clone(), None);
        assert_eq!(update().err(), Some(Error::ApprovalRequired));
        let a = v
            .request_protection_change(&bob, &id, &change(&less), "moved to a test system")
            .unwrap();
        assert_eq!(a.change, Some(change(&less)));
        // Not by himself, not while it waits, and it is no approval for a reveal.
        assert_eq!(
            v.decide_approval(&bob, &a.id, true, 10).err(),
            Some(Error::Denied)
        );
        assert_eq!(update().err(), Some(Error::ApprovalRequired));
        v.decide_approval(&user("ann"), &a.id, true, 10).unwrap();
        assert_eq!(
            v.reveal(&bob, &id, &ask(Some("r"))).err(),
            Some(Error::ApprovalRequired)
        );
        // Another change than the approved one.
        let mut other = less.clone();
        other.name = "elsewhere/sa".into();
        let got = v.update_secret(&bob, &id, other, None);
        assert_eq!(got.err(), Some(Error::ApprovalRequired));
        update().unwrap();
        let r = &rig.log("secret.update")[0];
        assert_eq!(r.details["approved_by"], "ann");
        // More protection needs nobody, but it is used up: the same step again needs a new approval.
        let mut back = as_is.clone();
        back.name = less.name.clone();
        v.update_secret(&bob, &id, back, None).unwrap();
        if less.name == as_is.name {
            assert_eq!(update().err(), Some(Error::ApprovalRequired));
        }
        v.change_protection_with_shares(
            &sys(),
            &id,
            &change(&as_is),
            "back for the next round",
            &texts(&rig.shares)[..3],
        )
        .unwrap();
    }
    // Things that take nothing away still work alone.
    let mut more = as_is.clone();
    more.sensitivity = Sensitivity::Critical;
    more.name = "erp/new-name".into();
    v.update_secret(&bob, &id, more, None).unwrap();
}

#[test]
fn an_approved_change_ends_with_its_time() {
    let rig = Rig::new();
    let v = rig.v();
    let (id, as_is) = protected(&rig);
    let less = &ways(&as_is)[0];
    let ann = user("ann");
    let a = v
        .request_protection_change(&ann, &id, &change(less), "why")
        .unwrap();
    v.decide_approval(&user("owner"), &a.id, true, 10).unwrap();
    rig.pass(10 * MINUTE);
    let late = v.update_secret(&ann, &id, less.clone(), None);
    assert_eq!(late.err(), Some(Error::ApprovalRequired));
}

#[test]
fn with_one_person_only_the_console_with_shares_can_do_it() {
    let mut rig = Rig::empty(|_| {});
    rig.shares = rig.v().init(&sys(), ShareOptions::default()).unwrap();
    confirm(rig.v(), &rig.shares);
    let v = rig.v();
    v.put_grant(&sys(), role("ann", SystemRole::Owner)).unwrap();
    allow(&rig, "ann", "/", &policy::ALL_CAPABILITIES);
    // Rights that cannot decide do not count as a second person.
    allow(&rig, "bob", "/", &[Capability::Reveal]);
    let mut old = grant(SubjectKind::User, "eve", "/", &[Capability::Manage]);
    old.expires_at = Some(rig.v().now() + 1);
    v.put_grant(&sys(), old).unwrap();
    rig.pass(1);
    let (id, as_is) = protected(&rig);
    let ann = user("ann");
    let less = &ways(&as_is)[0];
    let explained = |e: Option<Error>| match e {
        Some(e @ Error::Conflict(_)) => e.to_string().contains("recovery shares"),
        _ => false,
    };
    assert!(explained(
        v.update_secret(&ann, &id, less.clone(), None).err()
    ));
    let asked = v.request_protection_change(&ann, &id, &change(less), "why");
    assert!(explained(asked.err()));
    let s = texts(&rig.shares);
    let with = |ctx: &Context, shares: &[&str], reason: &str| {
        v.change_protection_with_shares(ctx, &id, &change(less), reason, shares)
    };
    assert_eq!(with(&ann, &s[..3], "why").err(), Some(Error::Denied));
    assert_eq!(
        with(&sys(), &s[..2], "why").err(),
        Some(Error::TooFewShares)
    );
    assert_eq!(
        with(&sys(), &s[..3], " ").err(),
        Some(Error::ReasonRequired)
    );
    assert!(
        v.get_secret(&ann, &SecretRef::Id(id.clone()))
            .unwrap()
            .meta
            .require_approval
    );
    let done = with(&sys(), &s[..3], "alone in the company").unwrap();
    assert!(!done.meta.require_approval && done.meta.require_reason);
    let r = &rig.log("secret.change_protection")[0];
    assert_eq!(r.details["approved_by"], "recovery shares");
    assert_eq!(r.details["old_require_approval"], "true");
    assert_eq!(r.reason.as_deref(), Some("alone in the company"));
}

/// The server itself may not do it either, otherwise the console way without shares would be one.
#[test]
fn the_system_does_not_take_protection_away() {
    let rig = Rig::new();
    let (id, as_is) = protected(&rig);
    for less in ways(&as_is) {
        let got = rig.v().update_secret(&sys(), &id, less, None);
        assert_eq!(got.err(), Some(Error::Denied));
    }
}

/// A move must not give the mover rights that he does not have at the old place.
#[test]
fn a_move_gives_no_new_rights() {
    let rig = Rig::new();
    let v = rig.v();
    let id = rig.secret("erp/sa", "x").meta.id;
    allow(&rig, "bob", "erp", &[Capability::Manage]);
    let bob = user("bob");
    let to = |name: &str| v.update_secret(&bob, &id, input(name, None), None);
    assert_eq!(to("bob/sa").err(), Some(Error::Denied), "no manage there");
    allow(
        &rig,
        "bob",
        "bob",
        &[Capability::Manage, Capability::Reveal],
    );
    assert_eq!(to("bob/sa").err(), Some(Error::Denied), "reveal only there");
    allow(&rig, "bob", "bob2", &[Capability::Manage]);
    to("bob2/sa").unwrap();
}

#[test]
fn one_approval_at_a_time_and_taking_it_back_leaves_none() {
    let rig = Rig::new();
    let v = rig.v();
    let (id, _) = protected(&rig);
    allow(&rig, "bob", "erp", &[Capability::Reveal]);
    let bob = user("bob");
    let owner = user("owner");
    let request = || v.request_approval(&bob, &id, "r");
    let a = request().unwrap();
    assert!(matches!(request(), Err(Error::Conflict(_))), "waiting");
    v.decide_approval(&owner, &a.id, true, 600).unwrap();
    assert!(matches!(request(), Err(Error::Conflict(_))), "approved");
    assert!(v.reveal(&bob, &id, &ask(Some("r"))).is_ok());
    v.decide_approval(&owner, &a.id, false, 0).unwrap();
    let got = v.reveal(&bob, &id, &ask(Some("r")));
    assert_eq!(got.err(), Some(Error::ApprovalRequired));
    request().unwrap();
}

#[test]
fn a_clock_set_back_gives_no_right_back() {
    let mut rig = Rig::new();
    let id = rig.secret("erp/sa", "x").meta.id;
    let mut g = grant(SubjectKind::User, "tmp", "erp", &[Capability::Reveal]);
    g.expires_at = Some(rig.v().now() + HOUR);
    rig.v().put_grant(&sys(), g).unwrap();
    let put = KvOp::Put {
        collection: "session".into(),
        key: "k".into(),
        value: SecretBytes::new(vec![1]),
        expires_at: Some(rig.v().now() + HOUR),
        expected: None,
    };
    rig.v().kv_write(&sys(), vec![put], vec![]).unwrap();
    let get = |rig: &Rig| rig.v().reveal(&user("tmp"), &id, &ask(None)).is_ok();
    let kept = |rig: &Rig| rig.v().kv_get("session", "k").unwrap().is_some();
    assert!(get(&rig) && kept(&rig));
    rig.pass(2 * HOUR);
    assert!(!get(&rig) && !kept(&rig));
    rig.pass(-2 * HOUR);
    assert!(!get(&rig) && !kept(&rig));
    assert!(rig.v().status().clock_behind_ms >= 2 * HOUR);
    rig.reopen();
    assert!(!get(&rig) && !kept(&rig), "over a restart too");
    // The records keep the time of the clock.
    let clock = rig.time.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(rig.log("vault.unseal")[0].time, clock);
}
