use super::super::ad_rules::*;
use crate::driver::{Certainty, DenyList, TestOutcome};

fn sid(parts: &[u32]) -> Vec<u8> {
    let mut out = vec![1, parts.len() as u8, 0, 0, 0, 0, 0, 5];
    for p in parts {
        out.extend_from_slice(&p.to_le_bytes());
    }
    out
}
fn domain_sid(rid: u32) -> Vec<u8> {
    sid(&[21, 11, 22, 33, rid])
}

fn user(sam: &str, rid: u32) -> Account {
    Account {
        dn: format!("CN={sam},OU=Apps,DC=example,DC=test"),
        sam: Some(sam.to_owned()),
        upn: Some(format!("{sam}@example.test")),
        classes: ["top", "person", "organizationalPerson", "user"]
            .map(str::to_owned)
            .to_vec(),
        control: Some(0x200),
        computed: Some(0),
        admin_count: None,
        sid: Some(domain_sid(rid)),
        primary_group: Some("513".to_owned()),
        expires: None,
    }
}
fn plain_groups() -> Groups {
    Groups {
        token: vec![domain_sid(513), sid(&[32, 545])],
        chain: vec![Some(domain_sid(1200))],
    }
}
fn code(account: &Account, groups: &Groups) -> Option<&'static str> {
    let me = domain_sid(1100);
    never_changed(&DenyList::new(["blocked"]), account, groups, &me)
        .err()
        .map(|e| e.code)
}

#[test]
fn attack_a_name_cannot_change_the_search_filter() {
    assert_eq!(escape("a*"), "a\\2a");
    assert_eq!(escape("x)(objectClass=*"), "x\\29\\28objectClass=\\2a");
    assert_eq!(escape("a\\b"), "a\\5cb");
    assert_eq!(escape("a\0b"), "a\\00b");
    assert_eq!(escape("Nguyễn Văn (kế toán)"), "Nguyễn Văn \\28kế toán\\29");
    let f = filter("*", "example.test");
    assert!(f.is_ok_and(|f| !f.contains('*') && f.contains("\\2a")));
}

#[test]
fn empty_and_unreadable_names_are_refused() {
    let long = "a".repeat(300);
    for name in [
        "",
        "  ",
        "a\0b",
        "a\nb",
        "EXAMPLE\\app",
        "@example.test",
        "app@",
        &long,
    ] {
        assert!(filter(name, "example.test").is_err(), "{name:?}");
    }
}

#[test]
fn the_filter_and_the_bind_name() {
    let both = "(|(sAMAccountName=app)(userPrincipalName=app@example.test))";
    assert_eq!(filter("app", "example.test").ok().as_deref(), Some(both));
    assert_eq!(
        filter("app@Example.Test", "example.test").ok().as_deref(),
        Some(both)
    );
    assert_eq!(
        filter("app@corp.test", "example.test").ok().as_deref(),
        Some("(userPrincipalName=app@corp.test)")
    );
    assert_eq!(bind_name("app", "example.test"), "app@example.test");
    for given in ["app@corp.test", "EXAMPLE\\app", "CN=app,DC=example,DC=test"] {
        assert_eq!(bind_name(given, "example.test"), given);
    }
    assert_eq!(
        domain_of("DC=example,DC=test").as_deref(),
        Some("example.test")
    );
    assert_eq!(domain_of("O=other"), None);
    assert_eq!(domain_of(""), None);
}

#[test]
fn attack_a_second_spelling_of_an_account_is_refused() {
    assert!(one_spelling("app@corp.test", "App").is_ok());
    assert!(one_spelling("APP", "app").is_ok());
    assert!(one_spelling("john.smith@corp.test", "jsmith").is_err());
}

#[test]
fn attack_every_spelling_of_an_account_has_one_key() {
    use super::ActiveDirectoryDriver;
    use crate::driver::{Driver, Target};
    let target = Target::one("192.0.2.10", 636, &Default::default());
    let driver = ActiveDirectoryDriver::new(DenyList::new(["blocked"]));
    let key = |name: &str| target.as_ref().ok().map(|t| driver.account_key(t, name));
    assert!(key("app").is_some());
    for same in ["APP", "app@example.test", "App@EXAMPLE.test"] {
        assert_eq!(key(same), key("app"), "{same}");
    }
    for other in ["a pp", "app-b", "'app'"] {
        assert_ne!(key(other), key("app"), "{other}");
        assert!(one_spelling(other, "app").is_err(), "{other}");
    }
}

#[test]
fn the_steps_before_the_change_end_before_the_engine_stops_waiting() {
    let driver = super::ActiveDirectoryDriver::new(DenyList::new(["blocked"]));
    let longest = driver.before_modify + driver.timeouts.command;
    assert!(longest < std::time::Duration::from_secs(60));
}

#[test]
fn the_password_value_is_quoted_utf16() {
    assert_eq!(
        unicode_pwd("Ab€").as_slice(),
        [b'"', 0, b'A', 0, b'b', 0, 0xac, 0x20, b'"', 0]
    );
}

#[test]
fn attack_protected_accounts_are_never_changed() {
    let groups = plain_groups();
    assert_eq!(code(&user("app", 1200), &groups), None);
    assert_eq!(
        code(&user("krbtgt", 1300), &groups),
        Some("privileged_account")
    );
    assert_eq!(
        code(&user("krbtgt_1234", 1300), &groups),
        Some("privileged_account")
    );
    for rid in [500, 501, 502] {
        assert_eq!(
            code(&user("renamed", rid), &groups),
            Some("denied_account"),
            "{rid}"
        );
    }
    assert_eq!(
        code(&user("blocked", 1200), &groups),
        Some("denied_account")
    );
    assert_eq!(
        code(&user("smile_pos", 1200), &groups),
        Some("denied_account")
    );
    let mut by_upn = user("app", 1200);
    by_upn.upn = Some("blocked@example.test".to_owned());
    assert_eq!(code(&by_upn, &groups), Some("denied_account"));
    assert_eq!(
        code(&user("app", 1100), &groups),
        Some("denied_account"),
        "itself"
    );
    for class in [
        "computer",
        "msDS-ManagedServiceAccount",
        "msDS-GroupManagedServiceAccount",
        "msDS-DelegatedManagedServiceAccount",
    ] {
        let mut a = user("svc", 1200);
        a.classes.push(class.to_owned());
        assert_eq!(code(&a, &groups), Some("denied_account"), "{class}");
    }
    assert_eq!(code(&user("pc$", 1200), &groups), Some("denied_account"));
    for control in [0x1000, 0x2000, 0x800, 0x100] {
        let mut a = user("trust", 1200);
        a.control = Some(0x200 | control);
        assert_eq!(code(&a, &groups), Some("denied_account"), "{control:x}");
    }
    let mut admin = user("app", 1200);
    admin.admin_count = Some("1".to_owned());
    assert_eq!(code(&admin, &groups), Some("privileged_account"));
    let protected = [
        domain_sid(512),
        domain_sid(516),
        domain_sid(518),
        domain_sid(519),
        domain_sid(520),
        domain_sid(521),
        domain_sid(526),
        domain_sid(527),
        sid(&[32, 552]),
        sid(&[32, 544]),
        sid(&[32, 548]),
        sid(&[32, 549]),
        sid(&[32, 550]),
        sid(&[32, 551]),
    ];
    for group in protected {
        let mut nested = plain_groups();
        nested.chain.push(Some(group.clone()));
        assert_eq!(
            code(&user("app", 1200), &nested),
            Some("privileged_account")
        );
        let mut token = plain_groups();
        token.token.push(group);
        assert_eq!(code(&user("app", 1200), &token), Some("privileged_account"));
    }
    for rid in ["512", "516", "518", "519"] {
        let mut primary = user("app", 1200);
        primary.primary_group = Some(rid.to_owned());
        assert_eq!(code(&primary, &groups), Some("privileged_account"), "{rid}");
    }
}

#[test]
fn what_cannot_be_read_is_refused() {
    let groups = plain_groups();
    let broken: [fn(&mut Account); 6] = [
        |a| a.sam = None,
        |a| a.control = None,
        |a| a.sid = None,
        |a| a.sid = Some(vec![1, 9, 0]),
        |a| a.primary_group = None,
        |a| a.classes.clear(),
    ];
    for (at, change) in broken.iter().enumerate() {
        let mut a = user("app", 1200);
        change(&mut a);
        assert!(code(&a, &groups).is_some(), "{at}");
    }
    let mut none = plain_groups();
    none.token.clear();
    assert_eq!(code(&user("app", 1200), &none), Some("missing_right"));
    for bad in [None, Some(vec![0, 1])] {
        let mut unread = plain_groups();
        unread.chain.push(bad);
        assert!(code(&user("app", 1200), &unread).is_some());
    }
    let mut a = user("app", 1200);
    a.computed = None;
    assert!(usable(&a, 0).is_err());
}

#[test]
fn an_account_that_cannot_be_used_is_refused() {
    let now = 1_800_000_000_000;
    assert!(usable(&user("app", 1), now).is_ok());
    for control in [0x2, 0x40, 0x4_0000] {
        let mut a = user("app", 1);
        a.control = Some(0x200 | control);
        assert_eq!(
            usable(&a, now).err().map(|e| e.code),
            Some("account_disabled")
        );
    }
    let mut locked = user("app", 1);
    locked.computed = Some(0x10);
    assert_eq!(
        usable(&locked, now).err().map(|e| e.code),
        Some("account_locked")
    );
    let mut a = user("app", 1);
    for (value, good) in [
        ("0", true),
        ("9223372036854775807", true),
        ("116444736000000000", false),
        ("x", false),
    ] {
        a.expires = Some(value.to_owned());
        assert_eq!(usable(&a, now).is_ok(), good, "{value}");
    }
}

#[test]
fn only_one_answer_says_the_password_is_wrong() {
    let text = |data: &str| {
        format!(
            "80090308: LdapErr: DSID-0C0903A9, comment: AcceptSecurityContext error, data {data}, v1db1"
        )
    };
    assert_eq!(bind_outcome(0, ""), TestOutcome::Accepted);
    assert_eq!(bind_outcome(49, &text("52e")), TestOutcome::Rejected);
    for data in [
        "525", "530", "531", "532", "533", "701", "773", "775", "abc",
    ] {
        assert!(
            matches!(bind_outcome(49, &text(data)), TestOutcome::Blocked(_)),
            "{data}"
        );
    }
    assert!(matches!(bind_outcome(49, ""), TestOutcome::Blocked(_)));
    for rc in [1, 8, 51, 52, 80] {
        assert!(matches!(bind_outcome(rc, ""), TestOutcome::Unreachable(_)));
    }
}

#[test]
fn an_answer_that_proves_nothing_is_unknown() {
    let of = |rc| {
        modify_result(rc, "text")
            .err()
            .map(|e| (e.certainty, e.code))
    };
    assert_eq!(of(0), None);
    assert_eq!(of(50), Some((Certainty::NotApplied, "missing_right")));
    assert_eq!(of(19), Some((Certainty::NotApplied, "password_policy")));
    assert_eq!(of(53), Some((Certainty::NotApplied, "password_policy")));
    assert_eq!(of(32), Some((Certainty::NotApplied, "account_not_found")));
    assert_eq!(of(10), Some((Certainty::NotApplied, "refused")));
    for rc in [1, 3, 51, 52, 80, 999] {
        assert_eq!(of(rc), Some((Certainty::Unknown, "no_answer")), "{rc}");
    }
}

#[test]
fn the_clock_of_the_server() {
    assert_eq!(time_of("19700101000000.0Z"), Some(0));
    assert_eq!(time_of("20270101021500.0Z"), Some(1_798_769_700_000));
    assert_eq!(time_of("20240229000000Z"), Some(1_709_164_800_000));
    for bad in [
        "",
        "2027",
        "20271301000000.0Z",
        "2027010102150x.0Z",
        "é0270101021500Z",
    ] {
        assert_eq!(time_of(bad), None, "{bad}");
    }
}
