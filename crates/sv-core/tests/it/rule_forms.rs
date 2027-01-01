//! RU7: what the forms of the console write is a text that the vault accepts.
use sv_core::resource_policy::Policy;
use sv_types::{RuleForm, add_rule};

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
        assert_eq!(add_rule(Some(old), &form), None, "{old}");
    }
    for empty in [
        RuleForm::OnlyMachines(Vec::new()),
        RuleForm::OnlyNetworks(vec![" ".into()]),
        RuleForm::OnlyLabel(String::new()),
        RuleForm::NotTag("stage".into(), String::new()),
    ] {
        assert_eq!(add_rule(None, &empty), None, "{empty:?}");
    }
}
