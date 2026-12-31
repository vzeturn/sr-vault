//! The claim rules of a signed token, typed one per line (cases U1 and U2 of docs/tests/sv-server.md).
#![allow(clippy::unwrap_used)]
use sv_ui::logic::{claim_rules, claim_text};

/// U1
#[test]
fn one_rule_per_line() {
    let rules = claim_rules(" sub = repo:example/app:* \n\nenvironment=prod\nref=refs/heads/a=b\n");
    let rules = rules.unwrap();
    let pairs: Vec<_> = rules.iter().map(|r| (&*r.name, &*r.value)).collect();
    assert_eq!(
        pairs,
        [
            ("sub", "repo:example/app:*"),
            ("environment", "prod"),
            ("ref", "refs/heads/a=b"),
        ]
    );
    assert_eq!(claim_rules(&claim_text(&rules)), Some(rules));
    assert_eq!(claim_rules("  \n"), Some(Vec::new()));
}

/// U2
#[test]
fn a_line_that_is_no_rule_stops_the_form() {
    for text in ["sub", "=x", "sub=", "sub = a\nref"] {
        assert_eq!(claim_rules(text), None, "{text:?}");
    }
}
