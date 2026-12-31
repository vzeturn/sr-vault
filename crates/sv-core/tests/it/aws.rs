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

#[test]
fn x6_a_restored_backup_gives_the_whole_window_again() {
    let (clock, time) = clock();
    let rig = Rig::with(|o| o.clock = clock);
    let ann = user("ann");
    let day = 86_400_000;
    let a = rig.secret("w/a", &random());
    let b = rig.secret("w/b", &random());
    for s in [&a, &b] {
        rig.v().delete_secret_within(&ann, &s.meta.id, 7).unwrap();
    }
    let mut data = Vec::new();
    rig.v().backup(&user("owner"), &mut data).unwrap();
    time.fetch_add(10 * day, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(rig.v().purge_due().unwrap(), 2);

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("vault.db");
    let s = texts(&rig.shares);
    restore_backup(&mut data.as_slice(), &s[2..], &file).unwrap();
    let v = Vault::open(&file, rig.options.clone()).unwrap();
    assert!(v.purge_due().is_err(), "sealed");
    unseal(&v, &rig.shares);
    assert_eq!(v.purge_due().unwrap(), 0);
    v.restore_secret(&ann, &a.meta.id).unwrap();
    // Only once: the new window ends as any other.
    time.fetch_add(7 * day - 1, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(v.purge_due().unwrap(), 0);
    time.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(v.purge_due().unwrap(), 1);
    assert!(v.get_secret(&ann, &SecretRef::Id(a.meta.id)).is_ok());
    assert!(v.get_secret(&ann, &SecretRef::Id(b.meta.id)).is_err());
}

#[test]
fn x7_from_the_first_policy_on_an_older_version_refuses_the_file_and_its_backups() {
    let rig = Rig::new();
    let ann = user("ann");
    let a = rig.secret("w/a", &random());
    let backup = || {
        let mut data = Vec::new();
        rig.v().backup(&user("owner"), &mut data).unwrap();
        data
    };
    let says = |data: &[u8], n: u32| {
        let text = String::from_utf8_lossy(&data[..data.len().min(4096)]).into_owned();
        text.contains(&format!("\"schema\":{n},"))
    };
    assert!(says(&backup(), 1));
    let deny = r#"{"Version":"2012-10-17","Statement":{"Effect":"Deny","Principal":"*","Action":"*","Resource":"*"}}"#;
    let none = BTreeMap::new;
    rig.v()
        .set_resource_policy(&ann, &a.meta.id, Some(deny.into()), none())
        .unwrap();
    assert!(says(&backup(), 2));
    rig.v()
        .set_resource_policy(&ann, &a.meta.id, None, none())
        .unwrap();
    let data = backup();
    assert!(says(&data, 2), "never back by itself");
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("vault.db");
    restore_backup(&mut data.as_slice(), &texts(&rig.shares)[2..], &file).unwrap();
    let v = Vault::open(&file, rig.options.clone()).unwrap();
    unseal(&v, &rig.shares);
    assert!(v.get_secret(&ann, &SecretRef::Id(a.meta.id)).is_ok());
}

#[test]
fn x8_an_ipv4_range_written_as_ipv6_counts_as_ipv4() {
    let with = |range: &str| {
        Policy::parse(&format!(
            r#"{{"Version":"2012-10-17","Statement":{{"Effect":"Deny","Principal":"*","Action":"*","Resource":"*",
            "Condition":{{"IpAddress":{{"aws:SourceIp":"{range}"}}}}}}}}"#
        ))
    };
    let tags = BTreeMap::new();
    let denies = |range: &str, ip: &str| {
        with(range).unwrap().denies(&Ask {
            action: "GetSecretValue",
            machine: "app",
            source_ip: Some(ip),
            stages: &[],
            tags: &tags,
            now: 0,
        })
    };
    assert!(denies("::ffff:192.0.2.0/120", "192.0.2.9"));
    assert!(denies("::ffff:192.0.2.9", "192.0.2.9"));
    assert!(!denies("::ffff:192.0.2.0/120", "198.51.100.9"));
    // Half of it would be IPv4 and half not.
    assert!(with("::ffff:192.0.2.0/80").is_err());
}
