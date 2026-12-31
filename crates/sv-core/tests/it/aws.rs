//! The parts of the AWS endpoint that live in the vault. Cases X1 to X5 in docs/tests/core.md.
use crate::common::*;
use std::collections::BTreeMap;
use sv_core::resource_policy::{Ask, Policy};
use sv_core::*;
use sv_types::*;

#[test]
fn x1_exact_text_comes_back() {
    let rig = Rig::new();
    let text = format!(r#"{{"password": "{}",   "username":"u"}}"#, random());
    let fields = BTreeMap::from([("password".into(), "p".into())]);
    let values = SecretValues::new(fields.clone()).with_original(text.clone());
    let all = policy::ALL_CAPABILITIES;
    rig.v()
        .put_grant(&sys(), grant(SubjectKind::Machine, "m", "/", &all))
        .unwrap();
    let m = ctx(Actor::machine("m", "app", AuthMethod::SigV4));
    let s = rig
        .v()
        .create_secret_exact(&m, input("a/b", None), Some(values), None)
        .unwrap();
    let name = SecretRef::Id(s.meta.id.clone());
    let read = || rig.v().read_for_app(&m, &name, &VersionSelector::Current);
    assert_eq!(read().unwrap().values.original(), Some(text.as_str()));
    let plain = NewVersion {
        values: SecretValues::new(fields),
        ..NewVersion::default()
    };
    rig.v().put_version(&m, &s.meta.id, plain, None).unwrap();
    assert_eq!(read().unwrap().values.original(), None);
}

#[test]
fn x2_x3_policy_denies_and_refuses_what_it_does_not_know() {
    let deny = r#"{"Version":"2012-10-17","Statement":{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::000000000000:user/app"},
        "Action":"secretsmanager:Get*","Resource":"*","Condition":{"NotIpAddress":{"aws:SourceIp":"10.0.0.0/8"}}}}"#;
    let p = Policy::parse(deny).unwrap();
    let tags = BTreeMap::new();
    let ask = |action, machine, ip| {
        p.denies(&Ask {
            action,
            machine,
            source_ip: ip,
            stages: &[],
            tags: &tags,
            now: 0,
        })
    };
    assert!(ask("GetSecretValue", "app", Some("192.168.1.1")));
    assert!(ask("GetSecretValue", "app", None));
    assert!(!ask("GetSecretValue", "app", Some("10.1.2.3")));
    assert!(!ask("GetSecretValue", "other", Some("192.168.1.1")));
    assert!(!ask("PutSecretValue", "app", Some("192.168.1.1")));
    for bad in [
        deny.replace("Resource", "NotResource"),
        deny.replace("aws:SourceIp", "aws:UserAgent"),
        deny.replace("secretsmanager:Get*", "secretsmanager:Fly"),
        deny.replace(":user/app", ":root"),
        deny.replace("10.0.0.0/8", "10.0.0.0/99"),
    ] {
        assert!(Policy::parse(&bad).is_err(), "{bad}");
    }
    let open = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"}]}"#;
    assert!(Policy::parse(open).unwrap().public());
    assert!(!p.public());
}

#[test]
fn x4_x5_recovery_window_and_removal() {
    let (clock, time) = clock();
    let rig = Rig::with(|o| o.clock = clock);
    let ann = user("ann");
    let a = rig.secret("w/a", &random());
    let b = rig.secret("w/b", &random());
    let seven = 7 * 86_400_000;
    rig.v().delete_secret_within(&ann, &a.meta.id, 7).unwrap();
    assert!(rig.v().delete_secret_within(&ann, &b.meta.id, 6).is_err());
    time.fetch_add(seven - 1, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(rig.v().purge_due().unwrap(), 0);
    time.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    assert!(rig.v().restore_secret(&ann, &a.meta.id).is_err());
    assert_eq!(rig.v().purge_due().unwrap(), 1);
    assert!(rig.v().force_delete(&user("eve"), &b.meta.id).is_err());
    rig.v().force_delete(&ann, &b.meta.id).unwrap();
    // The refusal and the removal.
    assert_eq!(rig.log("secret.force_delete").len(), 2);
    assert!(rig.v().get_secret(&ann, &SecretRef::Id(b.meta.id)).is_err());
}
