//! Findings H2, H3 and M9: request tokens and the removal of old versions.
use crate::common::*;
use sv_core::*;
use sv_types::*;

fn new(value: &str, stages: &[&str], token: Option<&str>) -> NewVersion {
    NewVersion {
        values: one("password", value),
        stages: stages.iter().map(|s| (*s).to_owned()).collect(),
        token: token.map(str::to_owned),
    }
}
fn allow(rig: &Rig, who: &str, caps: &[Capability]) {
    let g = grant(SubjectKind::User, who, "erp", caps);
    rig.v().put_grant(&sys(), g).unwrap();
}
const USED: &str = "this token was already used";

#[test]
fn a_token_of_somebody_else_says_nothing_about_the_value() {
    let rig = Rig::new();
    let v = rig.v();
    let id = rig.secret("erp/sa", "x").meta.id;
    let ann = user("ann");
    v.put_version(&ann, &id, new("right", &[], Some("t-1")), None)
        .unwrap();
    allow(&rig, "bob", &[Capability::Write]);
    let bob = user("bob");
    let guess = |value: &str| v.put_version(&bob, &id, new(value, &[], Some("t-1")), None);
    assert_eq!(guess("right").err(), Some(Error::Conflict(USED)));
    assert_eq!(guess("wrong").err(), Some(Error::Conflict(USED)));
    // The way through the first request of a secret is the same.
    let make = |value: &str| {
        let token = Some("t-0".to_owned());
        v.create_secret(&bob, input("erp/new", Some(value)), token)
    };
    v.create_secret(&ann, input("erp/new", Some("right")), Some("t-0".into()))
        .unwrap();
    let answers = [make("right").err(), make("wrong").err()];
    assert!(matches!(answers[0], Some(Error::Conflict(_))));
    assert_eq!(answers[0], answers[1]);
    // Every guess is recorded, with the version it was aimed at.
    let count = |action: &str| {
        let log = rig.log(action).into_iter();
        log.filter(|r| r.actor_id == "bob")
            .filter(|r| r.details.get("why").is_some_and(|w| w == "token_used"))
            .count()
    };
    assert_eq!(
        (count("secret.put_version"), count("secret.create")),
        (2, 2)
    );
    for _ in 0..6 {
        assert_eq!(guess("wrong").err(), Some(Error::Conflict(USED)));
    }
    assert_eq!(guess("right").err(), Some(Error::Limited));
    assert_eq!(make("right").err(), Some(Error::Limited));
    // Others are not held up; the creator may repeat, and that is recorded too.
    let again = v.put_version(&ann, &id, new("right", &[], Some("t-1")), None);
    assert_eq!(again.unwrap().version, 2);
    let r = &rig.log("secret.put_version")[0];
    assert_eq!(r.outcome, Outcome::Success);
    assert_eq!(r.details["repeated"], "2");
    assert_eq!(v.versions(&ann, &id).unwrap().len(), 2);
    rig.pass(10 * MINUTE);
    assert_eq!(guess("right").err(), Some(Error::Conflict(USED)));
}

/// A machine and a person with the same id are two actors.
#[test]
fn a_token_belongs_to_one_kind_of_actor() {
    let rig = Rig::new();
    let id = rig.secret("erp/sa", "x").meta.id;
    let g = grant(SubjectKind::Machine, "ann", "erp", &[Capability::Write]);
    rig.v().put_grant(&sys(), g).unwrap();
    let put = |ctx: Context| {
        rig.v()
            .put_version(&ctx, &id, new("v", &[], Some("t")), None)
    };
    put(user("ann")).unwrap();
    assert_eq!(put(machine("ann")).err(), Some(Error::Conflict(USED)));
}

#[test]
fn a_token_of_a_deleted_secret_answers_nothing() {
    let rig = Rig::new();
    let id = rig.secret("erp/sa", "x").meta.id;
    let ann = user("ann");
    let put = |value: &str| {
        rig.v()
            .put_version(&ann, &id, new(value, &[], Some("t")), None)
    };
    put("right").unwrap();
    rig.v().delete_secret(&ann, &id, None).unwrap();
    assert_eq!(put("right").err(), put("wrong").err());
}

#[test]
fn the_same_token_with_other_stages_is_a_conflict() {
    let rig = Rig::new();
    let id = rig.secret("erp/sa", "live").meta.id;
    let ann = user("ann");
    let put = |stages: &[&str]| {
        rig.v()
            .put_version(&ann, &id, new("new", stages, Some("t")), None)
    };
    put(&[STAGE_PENDING]).unwrap();
    assert_eq!(put(&[STAGE_CURRENT]).err(), Some(Error::Conflict(USED)));
    assert_eq!(put(&[]).err(), Some(Error::Conflict(USED)));
    assert_eq!(rig.read(&id).unwrap(), "live");
    // The labels moved later: the same request is still the same.
    let moves = [StageChange {
        stage: STAGE_CURRENT.into(),
        to: Some(2),
    }];
    rig.v().change_stages(&ann, &id, &moves, None).unwrap();
    assert_eq!(put(&[STAGE_PENDING]).unwrap().version, 2);
}

#[test]
fn many_writes_in_one_day_remove_nothing() {
    let rig = Rig::new();
    let v = rig.v();
    let id = rig.secret("erp/sa", "the live one").meta.id;
    allow(&rig, "app", &[Capability::Write]);
    let app = user("app");
    let put = |n: u32| v.put_version(&app, &id, new(&format!("junk{n}"), &[], None), None);
    for n in 0..99 {
        put(n).unwrap();
    }
    assert!(matches!(put(99), Err(Error::Conflict(_))));
    assert_eq!(v.versions(&user("ann"), &id).unwrap().len(), 100);
    let first = VersionSelector::Number(1);
    let got = v.read_for_app(&sys(), &SecretRef::Id(id.clone()), &first);
    assert_eq!(password(&got.unwrap()), "the live one");
    let r = &rig.log("secret.put_version")[0];
    assert_eq!(
        (r.outcome, r.details["why"].as_str()),
        (Outcome::Denied, "version_limit")
    );
    rig.pass(DAY - 1);
    assert!(put(100).is_err());
    rig.pass(1);
    // Now it may go, and the record names it.
    put(101).unwrap();
    assert_eq!(rig.log("secret.put_version")[0].details["pruned"], "1");
    assert!(v.versions(&user("ann"), &id).unwrap()[0].version > 1);
}

#[test]
fn a_rotation_in_progress_keeps_every_value_it_made() {
    use RotationState::*;
    let rig = Rig::new();
    let v = rig.v();
    let id = rig.secret("erp/sa", "old").meta.id;
    allow(&rig, "rot", &[Capability::Rotate]);
    let rot = user("rot");
    let set = |state| {
        let r = RotationSummary {
            driver: RotationDriver::Mssql,
            state,
            last_success: None,
            next_run: None,
            last_error: None,
        };
        v.set_rotation(&rot, &id, Some(r)).unwrap();
    };
    let put = || v.put_version(&rot, &id, new(&random(), &[STAGE_PENDING], None), None);
    set(Pending);
    // The answer of the target was lost: version 2 may be the live one.
    put().unwrap();
    set(Set);
    for _ in 0..98 {
        put().unwrap();
    }
    rig.pass(30 * DAY);
    for state in [Pending, Set, Tested, Failed] {
        set(state);
        assert!(matches!(put(), Err(Error::Conflict(_))), "{state:?}");
    }
    let there = |n| {
        let all = v.versions(&user("ann"), &id).unwrap();
        all.iter().any(|v| v.version == n)
    };
    assert!(there(2));
    set(Finished);
    put().unwrap();
    assert!(there(1), "it is AWSCURRENT");
    assert!(!there(2));
}
