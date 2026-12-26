use crate::common::*;
use sv_core::*;
use sv_types::{Capability::*, *};

fn guarded(rig: &Rig, name: &str, reason: bool, approval: bool) -> String {
    let mut i = input(name, Some("x"));
    i.require_reason = reason;
    i.require_approval = approval;
    rig.v()
        .create_secret(&user("ann"), i, None)
        .unwrap()
        .meta
        .id
}
fn allow(rig: &Rig, who: &str, folder: &str, caps: &[Capability]) -> Grant {
    let g = grant(SubjectKind::User, who, folder, caps);
    rig.v().put_grant(&sys(), g).unwrap()
}
fn reveal(rig: &Rig, who: &str, id: &str, reason: Option<&str>) -> Result<Opened> {
    rig.v().reveal(&user(who), id, &ask(reason))
}

#[test]
fn folder_rights_end_at_the_folder() {
    let rig = Rig::new();
    let inside = rig.secret("erp/prod/sql", "x").meta.id;
    let beside = rig.secret("erp2/prod/sql", "y").meta.id;
    allow(&rig, "bob", "erp/", &[Reveal]);
    assert!(reveal(&rig, "bob", &inside, None).is_ok());
    assert_eq!(
        reveal(&rig, "bob", &beside, None).err(),
        Some(Error::NotFound)
    );
    let all = SecretFilter::default();
    let page = rig.v().list_secrets(&user("bob"), &all, None, 10).unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].allowed, [Reveal]);
    let folder = SecretFilter {
        folder: Some("erp".into()),
        ..all
    };
    let page = rig
        .v()
        .list_secrets(&user("ann"), &folder, None, 10)
        .unwrap();
    assert_eq!(page.items[0].name, "erp/prod/sql");
    assert_eq!(page.items.len(), 1);
}

#[test]
fn a_stranger_learns_nothing_and_leaves_a_trace() {
    let rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    let v = rig.v();
    let eve = user("eve");
    let missing = "00000000-0000-4000-8000-000000000000";
    for target in [id.as_str(), missing, "not an id"] {
        let r = SecretRef::Id(target.into());
        assert_eq!(v.get_secret(&eve, &r).err(), Some(Error::NotFound));
        assert_eq!(
            v.reveal(&eve, target, &ask(None)).err(),
            Some(Error::NotFound)
        );
        assert_eq!(v.versions(&eve, target).err(), Some(Error::NotFound));
        assert_eq!(
            v.delete_secret(&eve, target, None).err(),
            Some(Error::NotFound)
        );
        assert_eq!(
            v.request_approval(&eve, target, "why").err(),
            Some(Error::NotFound)
        );
    }
    assert_eq!(
        v.create_secret(&eve, input("a", None), None).err(),
        Some(Error::Denied)
    );
    let log = v.audit_query(
        &sys(),
        &AuditFilter {
            actor_id: Some("eve".into()),
            ..Default::default()
        },
        None,
        100,
    );
    let log = log.unwrap().items;
    assert_eq!(log.len(), 16);
    assert!(log.iter().all(|r| r.outcome != Outcome::Success));
    assert!(
        log.iter()
            .all(|r| r.source_ip.as_deref() == Some("10.0.0.9"))
    );
    // Someone who can see it gets a clear refusal.
    allow(&rig, "bob", "a", &[List]);
    assert_eq!(reveal(&rig, "bob", &id, None).err(), Some(Error::Denied));
}

#[test]
fn roles_alone_cannot_reveal() {
    let rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    for r in [
        SystemRole::Owner,
        SystemRole::Admin,
        SystemRole::Operator,
        SystemRole::Auditor,
    ] {
        let who = format!("{r:?}");
        rig.v().put_grant(&sys(), role(&who, r)).unwrap();
        assert_eq!(reveal(&rig, &who, &id, None).err(), Some(Error::NotFound));
    }
    assert_eq!(
        rig.v().reveal(&sys(), &id, &ask(None)).err(),
        Some(Error::Denied)
    );
}

#[test]
fn people_and_machines_have_different_doors() {
    let rig = Rig::new();
    let id = guarded(&rig, "app/db", true, true);
    let v = rig.v();
    v.put_grant(
        &sys(),
        grant(SubjectKind::Machine, "m1", "app", &[Use, Reveal]),
    )
    .unwrap();
    allow(&rig, "bob", "app", &[Use]);
    let name = SecretRef::Name("app/db".into());
    let now = VersionSelector::Current;
    // Reason and approval are for people.
    assert_eq!(
        password(&v.read_for_app(&machine("m1"), &name, &now).unwrap()),
        "x"
    );
    assert_eq!(
        v.read_for_app(&user("bob"), &name, &now).err(),
        Some(Error::Denied)
    );
    assert_eq!(
        v.read_for_app(&user("ann"), &name, &now).err(),
        Some(Error::Denied)
    );
    assert_eq!(
        v.read_for_app(&machine("m2"), &name, &now).err(),
        Some(Error::NotFound)
    );
    assert_eq!(
        v.reveal(&machine("m1"), &id, &ask(Some("r"))).err(),
        Some(Error::Denied)
    );
    assert_eq!(
        rig.log("secret.use")
            .iter()
            .filter(|r| r.outcome == Outcome::Success)
            .count(),
        1
    );
}

#[test]
fn an_expired_grant_ends_at_once() {
    let rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    let mut g = grant(SubjectKind::User, "bob", "a", &[Reveal]);
    g.expires_at = Some(rig.time.load(std::sync::atomic::Ordering::SeqCst) + HOUR);
    rig.v().put_grant(&sys(), g).unwrap();
    rig.pass(HOUR - 1);
    assert!(reveal(&rig, "bob", &id, None).is_ok());
    rig.pass(1);
    assert_eq!(reveal(&rig, "bob", &id, None).err(), Some(Error::NotFound));
}

#[test]
fn a_reason_is_asked_and_kept() {
    let rig = Rig::new();
    let id = guarded(&rig, "a", true, false);
    for none in [None, Some(""), Some("  \n\t")] {
        assert_eq!(
            reveal(&rig, "ann", &id, none).err(),
            Some(Error::ReasonRequired)
        );
    }
    assert!(matches!(
        reveal(&rig, "ann", &id, Some(&"r".repeat(501))),
        Err(Error::Invalid(_))
    ));
    reveal(&rig, "ann", &id, Some(" ticket 7 ")).unwrap();
    let log = rig.log("secret.reveal");
    assert_eq!(log[0].reason.as_deref(), Some("ticket 7"));
    assert_eq!(log[0].details["fields"], "password");
    assert_eq!(
        log.iter().filter(|r| r.outcome == Outcome::Denied).count(),
        3
    );
}

#[test]
fn approval_by_a_second_person() {
    let rig = Rig::new();
    let v = rig.v();
    let id = guarded(&rig, "a/x", false, true);
    let other = guarded(&rig, "a/y", false, true);
    allow(&rig, "bob", "a", &[Reveal]);
    allow(&rig, "cy", "a", &[Reveal, List]);
    allow(&rig, "boss", "a", &[Manage]);
    let need = Some(Error::ApprovalRequired);
    assert_eq!(reveal(&rig, "bob", &id, None).err(), need);
    assert_eq!(
        v.request_approval(&user("bob"), &id, " ").err(),
        Some(Error::ReasonRequired)
    );
    let a = v.request_approval(&user("bob"), &id, "outage").unwrap();
    assert!(matches!(
        v.request_approval(&user("bob"), &id, "again"),
        Err(Error::Conflict(_))
    ));
    assert_eq!(reveal(&rig, "bob", &id, None).err(), need);
    // Not by the requester, not by someone without the right, not by a machine or the system.
    let decide = |c: &Context, yes| v.decide_approval(c, &a.id, yes, 10);
    assert_eq!(decide(&user("bob"), true).err(), Some(Error::Denied));
    assert_eq!(decide(&user("cy"), true).err(), Some(Error::Denied));
    assert_eq!(decide(&user("eve"), true).err(), Some(Error::NotFound));
    assert_eq!(decide(&machine("boss"), true).err(), Some(Error::NotFound));
    assert_eq!(decide(&sys(), true).err(), Some(Error::Denied));
    assert!(matches!(
        v.decide_approval(&user("boss"), &a.id, true, 0),
        Err(Error::Invalid(_))
    ));
    assert_eq!(v.list_approvals(&user("boss")).unwrap().len(), 1);
    assert_eq!(v.list_approvals(&user("cy")).unwrap().len(), 0);
    decide(&user("boss"), true).unwrap();
    assert!(matches!(
        decide(&user("owner"), true),
        Err(Error::Conflict(_))
    ));
    // For this person and this secret only.
    assert!(reveal(&rig, "bob", &id, None).is_ok());
    assert_eq!(reveal(&rig, "cy", &id, None).err(), need);
    assert_eq!(reveal(&rig, "bob", &other, None).err(), need);
    rig.pass(10 * MINUTE);
    assert_eq!(reveal(&rig, "bob", &id, None).err(), need);
    let shown = v.list_approvals(&user("bob")).unwrap();
    assert_eq!(shown[0].state, ApprovalState::Expired);

    // Taken back.
    let a = v.request_approval(&user("bob"), &id, "again").unwrap();
    v.decide_approval(&user("owner"), &a.id, true, 60).unwrap();
    assert!(reveal(&rig, "bob", &id, None).is_ok());
    v.decide_approval(&user("boss"), &a.id, false, 0).unwrap();
    assert_eq!(reveal(&rig, "bob", &id, None).err(), need);
    // Nobody decided for a day.
    let a = v.request_approval(&user("bob"), &id, "third").unwrap();
    rig.pass(DAY);
    assert!(matches!(
        v.decide_approval(&user("boss"), &a.id, true, 5),
        Err(Error::Conflict(_))
    ));
}

#[test]
fn an_owner_with_reveal_cannot_approve_themself() {
    let rig = Rig::new();
    let id = guarded(&rig, "a", false, true);
    allow(&rig, "owner", "/", &policy::ALL_CAPABILITIES);
    let a = rig
        .v()
        .request_approval(&user("owner"), &id, "mine")
        .unwrap();
    assert_eq!(
        rig.v()
            .decide_approval(&user("owner"), &a.id, true, 5)
            .err(),
        Some(Error::Denied)
    );
    assert_eq!(
        reveal(&rig, "owner", &id, None).err(),
        Some(Error::ApprovalRequired)
    );
}

#[test]
fn unknown_field_version_and_deleted_secret() {
    let rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    let v = rig.v();
    let ask = |fields: &[&str], version| RevealRequest {
        fields: fields.iter().map(|f| (*f).to_owned()).collect(),
        reason: None,
        version,
    };
    let ann = user("ann");
    assert!(matches!(
        v.reveal(&ann, &id, &ask(&["password", "pin"], None)),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        v.reveal(&ann, &id, &ask(&[], Some(9))).err(),
        Some(Error::NotFound)
    );
    let mut two = std::collections::BTreeMap::new();
    two.insert("user".to_owned(), "u".to_owned());
    two.insert("password".to_owned(), "p".to_owned());
    let new = NewVersion {
        values: SecretValues::new(two),
        ..NewVersion::default()
    };
    v.put_version(&ann, &id, new, None).unwrap();
    let got = v.reveal(&ann, &id, &ask(&["user"], None)).unwrap();
    assert_eq!(got.values.fields(), ["user"]);
    assert_eq!(
        v.reveal(&ann, &id, &ask(&[], Some(1)))
            .unwrap()
            .version
            .version,
        1
    );
    v.delete_secret(&ann, &id, None).unwrap();
    assert!(matches!(rig.read(&id), Err(Error::Conflict(_))));
    let r = SecretRef::Name("a".into());
    assert!(matches!(
        v.read_for_app(&sys(), &r, &VersionSelector::Current),
        Err(Error::Conflict(_))
    ));
}

#[test]
fn what_an_admin_can_give() {
    let rig = Rig::new();
    let v = rig.v();
    v.put_grant(&sys(), role("adm", SystemRole::Admin)).unwrap();
    allow(&rig, "adm", "erp", &[Manage]);
    let adm = user("adm");
    let to = |who: &str, folder: &str| grant(SubjectKind::User, who, folder, &[Reveal]);
    let given = v.put_grant(&adm, to("bob", "erp/prod")).unwrap();
    for bad in [
        to("adm", "erp"),
        to("bob", "/"),
        to("bob", "erp2"),
        to("bob", "crm"),
    ] {
        assert_eq!(v.put_grant(&adm, bad).err(), Some(Error::Denied));
    }
    for r in [SystemRole::Owner, SystemRole::Admin, SystemRole::Auditor] {
        assert_eq!(v.put_grant(&adm, role("bob", r)).err(), Some(Error::Denied));
    }
    // A group the admin is in counts as the admin.
    let mut in_group = adm.clone();
    in_group.actor.ldap_groups = vec!["CN=X,DC=y".into()];
    let g = grant(SubjectKind::LdapGroup, "cn=x,dc=y", "erp", &[Reveal]);
    assert_eq!(v.put_grant(&in_group, g).err(), Some(Error::Denied));
    // Turning another person's grant into one's own, or touching an owner's, is refused as well.
    let mut mine = given.clone();
    mine.subject = "adm".into();
    assert_eq!(v.put_grant(&adm, mine).err(), Some(Error::Denied));
    let owner = v
        .list_grants(&adm)
        .unwrap()
        .into_iter()
        .find(|g| g.subject == "owner")
        .unwrap();
    assert_eq!(v.delete_grant(&adm, &owner.id).err(), Some(Error::Denied));
    let mut taken = owner.clone();
    taken.subject = "bob".into();
    taken.system_role = None;
    taken.folder = "erp".into();
    taken.capabilities = vec![List];
    assert_eq!(v.put_grant(&adm, taken).err(), Some(Error::Denied));
    v.delete_grant(&adm, &given.id).unwrap();
    for who in ["bob", "ann", "eve"] {
        assert_eq!(
            v.put_grant(&user(who), to("eve", "erp")).err(),
            Some(Error::Denied)
        );
        assert_eq!(
            v.delete_grant(&user(who), &owner.id).err(),
            Some(Error::Denied)
        );
        assert_eq!(v.list_grants(&user(who)).err(), Some(Error::Denied));
    }
}

#[test]
fn the_last_owner_stays() {
    let rig = Rig::new();
    let v = rig.v();
    let owner = user("owner");
    let g = v
        .list_grants(&owner)
        .unwrap()
        .into_iter()
        .find(|g| g.subject == "owner")
        .unwrap();
    let stays = |r: Result<()>| assert!(matches!(r, Err(Error::Conflict(_))));
    stays(v.delete_grant(&owner, &g.id));
    stays(v.delete_grant(&sys(), &g.id));
    let mut end = g.clone();
    end.expires_at = Some(i64::MAX);
    stays(v.put_grant(&owner, end).map(|_| ()));
    let mut less = g.clone();
    less.system_role = Some(SystemRole::Admin);
    stays(v.put_grant(&owner, less).map(|_| ()));
    v.put_grant(&owner, role("second", SystemRole::Owner))
        .unwrap();
    v.delete_grant(&user("second"), &g.id).unwrap();
    assert_eq!(v.roles(&owner.actor).unwrap(), []);
    assert_eq!(v.roles(&user("second").actor).unwrap(), [SystemRole::Owner]);
}

#[test]
fn bad_grants_are_refused() {
    let rig = Rig::new();
    let mut end = grant(SubjectKind::User, "bob", "a", &[Reveal]);
    end.expires_at = Some(1);
    let mut robot = role("m1", SystemRole::Owner);
    robot.subject_kind = SubjectKind::Machine;
    for bad in [
        grant(SubjectKind::User, "bob", "", &[Reveal]),
        grant(SubjectKind::User, "bob", "a//b", &[Reveal]),
        grant(SubjectKind::User, "bob", "../a", &[Reveal]),
        grant(SubjectKind::User, "bob", "a*", &[Reveal]),
        grant(SubjectKind::User, "", "a", &[Reveal]),
        grant(SubjectKind::User, " bob", "a", &[Reveal]),
        grant(SubjectKind::User, "bob", "a", &[]),
        end,
        robot,
    ] {
        assert!(matches!(
            rig.v().put_grant(&sys(), bad),
            Err(Error::Invalid(_))
        ));
    }
}

#[test]
fn moving_a_secret_gives_the_mover_nothing_new() {
    let rig = Rig::new();
    let v = rig.v();
    let id = rig.secret("hr/pay", "x").meta.id;
    allow(&rig, "bob", "hr", &[Write, Manage]);
    allow(&rig, "bob", "home", &policy::ALL_CAPABILITIES);
    let bob = user("bob");
    assert_eq!(
        v.update_secret(&bob, &id, input("home/pay", None), None)
            .err(),
        Some(Error::Denied)
    );
    assert_eq!(
        v.update_secret(&bob, &id, input("it/pay", None), None)
            .err(),
        Some(Error::Denied)
    );
    v.update_secret(&bob, &id, input("hr/new/pay", None), None)
        .unwrap();
    assert_eq!(rig.log("secret.update")[0].details["old_name"], "hr/pay");
    // The name is free again and the value stayed.
    rig.secret("hr/pay", "y");
    assert_eq!(rig.read(&id).unwrap(), "x");
}

#[test]
fn protection_switches_need_manage() {
    let rig = Rig::new();
    let v = rig.v();
    let id = guarded(&rig, "a", true, true);
    allow(&rig, "bob", "a", &[Write, Reveal]);
    let bob = user("bob");
    assert_eq!(
        v.update_secret(&bob, &id, input("a", None), None).err(),
        Some(Error::Denied)
    );
    let mut same = input("a", None);
    same.require_reason = true;
    same.require_approval = true;
    same.description = "new text".into();
    v.update_secret(&bob, &id, same.clone(), None).unwrap();
    same.sensitivity = Sensitivity::Critical;
    assert_eq!(
        v.update_secret(&bob, &id, same, None).err(),
        Some(Error::Denied)
    );
    // Manage alone does not allow new values.
    allow(&rig, "cy", "a", &[Manage]);
    let mut values = input("a", Some("evil"));
    values.require_reason = true;
    values.require_approval = true;
    values.description = "new text".into();
    assert_eq!(
        v.update_secret(&user("cy"), &id, values, None).err(),
        Some(Error::Denied)
    );
}
