use crate::common::*;
use sv_core::*;

fn find(rig: &Rig, table: &'static str, id: &str) -> (Vec<u8>, Vec<u8>) {
    let id = uuid::Uuid::parse_str(id).unwrap();
    let all = rows(&rig.path(), table);
    all.into_iter()
        .find(|(k, _)| k.starts_with(id.as_bytes()))
        .unwrap()
}

#[test]
fn swapped_versions_are_refused() {
    let mut rig = Rig::new();
    let a = rig.secret("a", &random()).meta.id;
    let b = rig.secret("b", &random()).meta.id;
    rig.close();
    let (ka, va) = find(&rig, "versions", &a);
    let (kb, vb) = find(&rig, "versions", &b);
    rig.attack(|t| {
        put_raw(t, "versions", &ka, Some(&vb));
        put_raw(t, "versions", &kb, Some(&va));
    });
    assert_eq!(rig.read(&a), Err(Error::Integrity));
    assert_eq!(rig.read(&b), Err(Error::Integrity));
    let log = rig.log("secret.reveal");
    assert_eq!(log.len(), 2);
    assert!(log.iter().all(|r| r.outcome == sv_types::Outcome::Failure));
}

#[test]
fn an_old_version_put_over_the_new_one_is_refused() {
    let mut rig = Rig::new();
    let id = rig.secret("a", "old").meta.id;
    let new = NewVersion {
        values: one("password", "new"),
        ..NewVersion::default()
    };
    rig.v().put_version(&user("ann"), &id, new, None).unwrap();
    rig.close();
    let (k1, v1) = find(&rig, "versions", &id);
    let mut k2 = k1.clone();
    *k2.last_mut().unwrap() = 2;
    rig.attack(|t| put_raw(t, "versions", &k2, Some(&v1)));
    assert_eq!(rig.read(&id), Err(Error::Integrity));
}

#[test]
fn every_edited_part_of_a_value_row_is_refused() {
    let mut rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    rig.close();
    let (k, v) = find(&rig, "versions", &id);
    // Start, middle and end of: length, wrapped key, value.
    for at in [
        0,
        1,
        2,
        4,
        10,
        30,
        60,
        90,
        v.len() / 2,
        v.len() - 17,
        v.len() - 1,
    ] {
        let mut bad = v.clone();
        bad[at] ^= 1;
        rig.attack(|t| put_raw(t, "versions", &k, Some(&bad)));
        assert_eq!(rig.read(&id), Err(Error::Integrity), "byte {at}");
    }
    for cut in [0, 1, 5, 50, v.len() - 1] {
        rig.attack(|t| put_raw(t, "versions", &k, Some(&v[..cut])));
        assert_eq!(rig.read(&id), Err(Error::Integrity), "cut at {cut}");
    }
    rig.attack(|t| put_raw(t, "versions", &k, None));
    assert_eq!(rig.read(&id), Err(Error::Integrity));
    rig.attack(|t| put_raw(t, "versions", &k, Some(&v)));
    assert_eq!(rig.read(&id).unwrap(), "x");
}

#[test]
fn swapped_or_edited_metadata_gives_no_access() {
    let mut rig = Rig::new();
    let a = rig.secret("a", "x").meta.id;
    let b = rig.secret("b", "y").meta.id;
    let c = rig.secret("c", "z").meta.id;
    rig.close();
    let (ka, va) = find(&rig, "secrets", &a);
    let (kb, vb) = find(&rig, "secrets", &b);
    let grants = rows(&rig.path(), "grants");
    rig.attack(|t| {
        put_raw(t, "secrets", &ka, Some(&vb));
        put_raw(t, "secrets", &kb, Some(&va));
        // A grant row copied to a new id, as an attacker would do to get rights back.
        put_raw(t, "grants", &[9; 16], Some(&grants[0].1));
        put_raw(t, "grants", b"short", Some(&grants[0].1));
    });
    assert_eq!(rig.read(&a), Err(Error::NotFound));
    assert_eq!(rig.read(&b), Err(Error::NotFound));
    assert_eq!(rig.read(&c).unwrap(), "z");
    assert_eq!(rig.v().list_grants(&sys()).unwrap().len(), 2);
    assert_eq!(rig.log("store.damaged_row").len(), 4);
}

#[test]
fn nothing_readable_in_the_file() {
    let mut rig = Rig::new();
    let marks: Vec<String> = (0..8).map(|_| random()).collect();
    let mut i = input(&format!("dir/{}", marks[0]), Some(&marks[1]));
    i.description = marks[2].clone();
    i.tags.insert(marks[3].clone(), marks[4].clone());
    let id = rig
        .v()
        .create_secret(&user("ann"), i, None)
        .unwrap()
        .meta
        .id;
    rig.v()
        .reveal(&user("ann"), &id, &ask(Some(&marks[5])))
        .unwrap();
    let put = KvOp::Put {
        collection: "settings".into(),
        key: marks[6].clone(),
        value: SecretBytes::new(marks[7].clone().into_bytes()),
        expires_at: None,
        expected: None,
    };
    rig.v().kv_write(&sys(), vec![put], vec![]).unwrap();
    // Names typed while sealed must not reach the plain spool either.
    rig.v().seal(&sys()).unwrap();
    let mut e = AuditEvent::new("auth.ldap", sv_types::Outcome::Denied);
    e.target_name = Some(marks[0].clone());
    e.reason = Some(marks[5].clone());
    rig.v().record(&user("ann"), e).unwrap();
    rig.close();
    let file = std::fs::read(rig.path()).unwrap();
    let has = |text: &str| file.windows(text.len()).any(|w| w == text.as_bytes());
    assert!(has("versions"), "the search itself works");
    for (n, m) in marks.iter().enumerate() {
        assert!(!has(m), "mark {n} is in the file");
    }
    for word in ["password", "Display ann", "settings"] {
        assert!(!has(word), "{word}");
    }
    for s in &rig.shares {
        assert!(!has(s.expose()));
    }
}

#[test]
fn values_never_reach_the_audit_chain() {
    let rig = Rig::new();
    let v = random();
    let id = rig.secret("a", &v).meta.id;
    rig.read(&id).unwrap();
    let new = NewVersion {
        values: one("password", &random()),
        token: Some("t".into()),
        ..NewVersion::default()
    };
    rig.v().put_version(&user("ann"), &id, new, None).unwrap();
    let all = rig.v().audit_since(&sys(), 1, 1000).unwrap();
    let text = serde_json::to_string(&all).unwrap();
    assert!(text.contains("secret.reveal"));
    assert!(!text.contains(&v));
    for s in &rig.shares {
        assert!(!text.contains(&s.expose()[5..]));
    }
}
