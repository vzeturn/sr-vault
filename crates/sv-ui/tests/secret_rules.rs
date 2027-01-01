//! The sentences of the rules for machines and the reading of the form fields.
use sv_types::{RuleCondition, RuleFinding, RuleStatement};
use sv_ui::i18n::{Lang, texts};
use sv_ui::rules_logic::{place, sentence, words};
use sv_ui::said::said;

fn deny(machines: &[&str], except: bool, conditions: Vec<RuleCondition>) -> RuleStatement {
    RuleStatement {
        deny: true,
        everybody: machines.is_empty(),
        except,
        machines: machines.iter().map(|m| (*m).to_owned()).collect(),
        actions: vec!["GetSecretValue".into()],
        conditions,
    }
}

fn condition(kind: &str, key: Option<&str>, not: bool, value: &str) -> RuleCondition {
    RuleCondition {
        kind: kind.into(),
        key: key.map(str::to_owned),
        not,
        like: false,
        values: vec![value.into()],
    }
}

#[test]
fn ru1_a_statement_is_said_as_a_sentence() {
    let en = texts(Lang::En);
    let outside = condition("network", None, true, "192.0.2.0/24");
    assert_eq!(
        sentence(en, &deny(&["x"], false, vec![outside])),
        "Machine x may not read this secret from outside 192.0.2.0/24."
    );
    assert_eq!(
        sentence(en, &deny(&["a", "b"], true, Vec::new())),
        "Every machine except a, b may not read this secret."
    );
    let both = vec![
        condition("label", None, true, "AWSCURRENT"),
        condition("tag", Some("stage"), false, "old"),
    ];
    assert_eq!(
        sentence(en, &deny(&[], false, both)),
        "Every machine may not read this secret when the version carries a label other than AWSCURRENT \
         and when the tag stage is old."
    );
}

#[test]
fn ru1_a_value_is_shown_as_it_is() {
    let markup = condition("tag", Some("<b>{v}</b>"), false, "<script>{k}</script>");
    let said = sentence(texts(Lang::En), &deny(&[], false, vec![markup]));
    assert!(
        said.ends_with("when the tag <b>{v}</b> is <script>{k}</script>."),
        "{said}"
    );
}

#[test]
fn ru2_a_finding_says_where_it_is() {
    let found = |statement, line, column| RuleFinding {
        message: "x".into(),
        statement,
        line,
        column,
    };
    let en = texts(Lang::En);
    let at = |f| place(en, &f);
    assert_eq!(
        at(found(Some(2), None, None)).as_deref(),
        Some("Statement 2")
    );
    assert_eq!(
        at(found(None, Some(3), Some(9))).as_deref(),
        Some("Line 3, column 9")
    );
    assert_eq!(at(found(None, None, None)), None);
}

#[test]
fn ru7_addresses_are_read_from_one_field() {
    assert_eq!(
        words(" 192.0.2.0/24, 2001:db8::/32;\n198.51.100.7 "),
        ["192.0.2.0/24", "2001:db8::/32", "198.51.100.7"]
    );
    assert!(words(" ,; ").is_empty());
}

#[test]
fn ru2_every_refusal_of_a_text_is_said_in_vietnamese() {
    let source = include_str!("../../sv-core/src/resource_policy.rs");
    let refusals: Vec<&str> = ["Err(\"", "ok_or(\"", "Refusal = \""]
        .iter()
        .flat_map(|call| source.split(call).skip(1))
        .filter_map(|rest| rest.split_once('"').map(|(text, _)| text))
        .collect();
    assert!(refusals.len() >= 12, "{refusals:?}");
    for refusal in refusals {
        assert!(said(Lang::Vi, refusal).is_some(), "{refusal}");
    }
}
