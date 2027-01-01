//! RU7: what the forms of the console write is a text that the vault accepts.
use std::collections::BTreeMap;
use sv_core::resource_policy::{Ask, Policy};
use sv_types::{NotAdded, RuleForm, add_rule};

fn forms() -> Vec<RuleForm> {
    let text = |s: &str| s.to_owned();
    vec![
        RuleForm::OnlyMachines(vec![text("build-1"), text("web_2")]),
        RuleForm::OnlyNetworks(vec![text("192.0.2.0/24"), text("2001:db8::/32")]),
        RuleForm::OnlyLabel(text("AWSCURRENT")),
        RuleForm::NotTag(text("stage"), text("<b>old</b>")),
    ]
}

#[test]
fn ru7_every_form_writes_an_accepted_rule_that_only_refuses() {
    for form in forms() {
        let written = add_rule(None, &form).unwrap();
        let read = Policy::parse(&written).unwrap().statements();
        assert_eq!(read.len(), 1, "{written}");
        assert!(read[0].deny, "{written}");
        assert_eq!(read[0].actions, ["GetSecretValue"]);
    }
}

#[test]
fn ru7_a_rule_is_added_to_the_statements_that_are_there() {
    let one = r#"{"Version":"2012-10-17","Statement":{"Effect":"Deny","Principal":"*","Action":"*","Resource":"*"}}"#;
    let mut text = one.to_owned();
    for form in forms() {
        text = add_rule(Some(&text), &form).unwrap();
    }
    assert_eq!(Policy::parse(&text).unwrap().statements().len(), 5);
}

#[test]
fn ru7_an_unreadable_text_and_an_empty_form_change_nothing() {
    let form = RuleForm::OnlyLabel("AWSCURRENT".into());
    for old in ["", "{", "[]", "{}", r#"{"Statement":7}"#] {
        assert_eq!(add_rule(Some(old), &form), Err(NotAdded::Unfit), "{old}");
    }
    for empty in [
        RuleForm::OnlyMachines(Vec::new()),
        RuleForm::OnlyNetworks(vec![" ".into()]),
        RuleForm::OnlyLabel(String::new()),
        RuleForm::NotTag("stage".into(), String::new()),
    ] {
        assert_eq!(add_rule(None, &empty), Err(NotAdded::Unfit), "{empty:?}");
    }
}

/// True: the engine lets this machine, from this address, read a version with these labels.
fn reads(policy: &str, machine: &str, ip: &str, stages: &[&str]) -> bool {
    let stages: Vec<String> = stages.iter().map(|s| (*s).to_owned()).collect();
    !Policy::parse(policy).unwrap().denies(&Ask {
        action: "GetSecretValue",
        machine,
        source_ip: Some(ip),
        stages: &stages,
        tags: &BTreeMap::new(),
        now: 0,
    })
}

#[test]
fn ru9_only_this_label_holds_for_a_version_with_more_than_one() {
    let only = add_rule(None, &RuleForm::OnlyLabel("AWSCURRENT".into())).unwrap();
    let read = |stages: &[&str]| reads(&only, "build-1", "192.0.2.7", stages);
    assert!(read(&["AWSCURRENT"]));
    assert!(read(&["AWSCURRENT", "blue"]) && read(&["blue", "AWSCURRENT"]));
    assert!(!read(&["AWSPREVIOUS"]) && !read(&["AWSPREVIOUS", "blue"]) && !read(&[]));
    // A positive test holds as soon as one label matches.
    let not_old = r#"{"Statement":{"Effect":"Deny","Principal":"*","Action":"secretsmanager:GetSecretValue",
        "Resource":"*","Condition":{"StringEquals":{"secretsmanager:VersionStage":"old"}}}}"#;
    let read = |stages: &[&str]| reads(not_old, "build-1", "192.0.2.7", stages);
    assert!(!read(&["AWSCURRENT", "old"]));
    assert!(read(&["AWSCURRENT"]) && read(&[]));
}

#[test]
fn ru10_the_same_form_twice_lets_both_through() {
    let machine = |name: &str| RuleForm::OnlyMachines(vec![name.to_owned()]);
    let one = add_rule(None, &machine("build-1")).unwrap();
    let both = add_rule(Some(&one), &machine("build-2")).unwrap();
    let can = |name: &str| reads(&both, name, "192.0.2.7", &["AWSCURRENT"]);
    assert!(
        can("build-1") && can("build-2") && !can("build-3"),
        "{both}"
    );

    let network = |net: &str| RuleForm::OnlyNetworks(vec![net.to_owned()]);
    let one = add_rule(None, &network("192.0.2.0/24")).unwrap();
    let both = add_rule(Some(&one), &network("198.51.100.0/24")).unwrap();
    let can = |ip: &str| reads(&both, "build-1", ip, &["AWSCURRENT"]);
    assert!(
        can("192.0.2.7") && can("198.51.100.7") && !can("203.0.113.7"),
        "{both}"
    );

    // Written by hand, with a name of its own and the action as a list.
    let hand = r#"{"Statement":{"Sid":"mine","Effect":"Deny","NotPrincipal":{"AWS":"arn:aws:iam::000000000000:user/build-1"},
        "Action":["secretsmanager:GetSecretValue"],"Resource":"*"}}"#;
    let both = add_rule(Some(hand), &machine("build-2")).unwrap();
    let can = |name: &str| reads(&both, name, "192.0.2.7", &["AWSCURRENT"]);
    assert!(
        can("build-1") && can("build-2") && !can("build-3"),
        "{both}"
    );

    let label = |name: &str| RuleForm::OnlyLabel(name.to_owned());
    let one = add_rule(None, &label("AWSCURRENT")).unwrap();
    assert_eq!(add_rule(Some(&one), &label("blue")), Err(NotAdded::Twice));
    let again = add_rule(Some(&one), &label("AWSCURRENT")).unwrap();
    assert!(reads(&again, "build-1", "192.0.2.7", &["AWSCURRENT"]));
    assert_eq!(again, one);
}
