use crate::common::*;
use sv_core::*;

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
