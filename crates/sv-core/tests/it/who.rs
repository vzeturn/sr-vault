//! Who has a right on a secret: cases WH1 to WH5 and RU1 to RU3 in docs/tests/pages.md.
use crate::common::*;
use std::collections::BTreeMap;
use sv_core::resource_policy::{MAX_POLICY, Policy};
use sv_core::*;
use sv_types::*;

const NOW: i64 = 1_800_000_000_000;
const NAME: &str = "app/db/main";
const USER_ARN: &str = "arn:aws:iam::000000000000:user/";

fn person(id: &str, saml: &[&str], ldap: &[&str]) -> Candidate {
    let mut actor = Actor::user(id, id, AuthMethod::Saml);
    actor.saml_groups = saml.iter().map(|g| (*g).to_owned()).collect();
    actor.ldap_groups = ldap.iter().map(|g| (*g).to_owned()).collect();
    Candidate {
        actor,
        groups_unknown: false,
        off: false,
    }
}
fn machine(id: &str, name: &str) -> Candidate {
    Candidate {
        actor: Actor::machine(id, name, AuthMethod::SigV4),
        groups_unknown: false,
        off: false,
    }
}
fn put(rig: &Rig, g: Grant) {
    rig.v().put_grant(&sys(), g).unwrap();
}
fn until(g: Grant, end: i64) -> Grant {
    Grant {
        expires_at: Some(end),
        ..g
    }
}

/// Grants of every kind. One ends later, one ends at the first move of the clock.
fn world(rig: &Rig) -> (Secret, Vec<Candidate>) {
    use Capability::{List, Manage, Reveal, Rotate, Use, Write};
    use SubjectKind::{LdapGroup, Machine, SamlGroup, User};
    let s = rig.secret(NAME, &random());
    put(rig, grant(User, "bob", "app", &[List, Reveal]));
    put(rig, grant(User, "one", "#app/db/main", &[Write]));
    put(rig, grant(User, "other", "elsewhere", &[Manage]));
    put(rig, grant(User, "sib", "#app/db", &[Manage]));
    put(rig, until(grant(User, "late", "/", &[Rotate]), NOW + 1000));
    put(rig, until(grant(User, "ends", "/", &[Rotate]), NOW + 10));
    put(rig, grant(SamlGroup, "ops", "app/db", &[Manage]));
    put(rig, grant(LdapGroup, "CN=Dev,DC=example", "app", &[Use]));
    put(rig, grant(Machine, "m-1", "app", &[Use, Write]));
    put(rig, grant(Machine, "m-2", "/", &[List]));
    put(rig, role("audit", SystemRole::Auditor));
    put(rig, role("root", SystemRole::Admin));
    let known = vec![
        person("ann", &[], &[]),
        person("bob", &[], &[]),
        person("carl", &["ops"], &[]),
        person("dora", &[], &["cn=dev,dc=example"]),
        person("eve", &["nothing"], &[]),
        person("other", &[], &[]),
        machine("m-1", "billing"),
        machine("m-2", "lister"),
        machine("m-3", "nobody"),
    ];
    (s, known)
}

#[test]
fn wh1_wh2_every_row_is_what_a_request_would_get() {
    let (clock, time) = clock();
    let rig = Rig::with(|o| o.clock = clock);
    let (s, known) = world(&rig);
    time.fetch_add(10, std::sync::atomic::Ordering::SeqCst);
    let who = rig.v().who_may(&user("ann"), &s.meta.id, &known).unwrap();
    assert_eq!(who.name, NAME);
    let row = |subject: &str| who.rows.iter().find(|r| r.subject == subject);
    for c in &known {
        let real = rig.v().capabilities(&c.actor, NAME).unwrap();
        let told = row(&c.actor.id).map(|r| r.capabilities.clone());
        assert_eq!(told.unwrap_or_default(), real, "{}", c.actor.id);
        // And the request itself agrees with both.
        let found = rig
            .v()
            .get_secret(&ctx(c.actor.clone()), &SecretRef::Id(s.meta.id.clone()));
        assert_eq!(found.is_ok(), !real.is_empty(), "{}", c.actor.id);
    }
    for absent in ["eve", "other", "sib", "ends", "audit", "root", "m-3"] {
        assert!(row(absent).is_none(), "{absent}");
    }
    // Subjects of grants that the server does not know are rows too.
    for (subject, cap) in [("one", Capability::Write), ("late", Capability::Rotate)] {
        assert_eq!(row(subject).unwrap().capabilities, [cap]);
    }
    assert_eq!(row("late").unwrap().grants[0].expires_at, Some(NOW + 1000));
    assert_eq!(row("one").unwrap().grants[0].folder, "#app/db/main");
    assert_eq!(row("ops").unwrap().kind, SubjectKind::SamlGroup);
    assert_eq!(
        row("cn=dev,dc=example").unwrap().kind,
        SubjectKind::LdapGroup
    );
    let carl = row("carl").unwrap();
    assert_eq!(carl.grants.len(), 1);
    assert_eq!(carl.grants[0].subject_kind, SubjectKind::SamlGroup);
    assert_eq!(carl.grants[0].folder, "app/db");
}

#[test]
fn wh3_what_a_rule_takes_from_a_machine() {
    let rig = Rig::new();
    let (s, known) = world(&rig);
    let policy = format!(
        r#"{{"Statement":[
        {{"Effect":"Deny","Principal":{{"AWS":"{USER_ARN}billing"}},"Action":"secretsmanager:GetSecretValue","Resource":"*"}},
        {{"Effect":"Deny","Principal":"*","Action":"secretsmanager:PutSecretValue","Resource":"*",
          "Condition":{{"NotIpAddress":{{"aws:SourceIp":"10.0.0.0/8"}}}}}}]}}"#
    );
    let ids = BTreeMap::from([("billing".to_owned(), "m-1".to_owned())]);
    rig.v()
        .set_resource_policy(&user("ann"), &s.meta.id, Some(policy), ids)
        .unwrap();
    let who = rig.v().who_may(&user("ann"), &s.meta.id, &known).unwrap();
    let row = |subject: &str| who.rows.iter().find(|r| r.subject == subject).unwrap();
    let taken = |subject: &str| {
        let all = row(subject).taken.iter();
        all.map(|t| (t.action.clone(), t.always))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        taken("m-1"),
        [
            ("GetSecretValue".to_owned(), true),
            ("PutSecretValue".to_owned(), false)
        ]
    );
    assert!(taken("m-2").is_empty(), "{:?}", taken("m-2"));
    assert!(taken("ann").is_empty() && taken("ops").is_empty());
    let target = SecretRef::Id(s.meta.id.clone());
    let read = |c: &Candidate| {
        let read = rig
            .v()
            .read_for_app(&ctx(c.actor.clone()), &target, &VersionSelector::Current);
        read.is_ok()
    };
    let by = |id: &str| known.iter().find(|c| c.actor.id == id).unwrap();
    assert!(!read(by("m-1")), "always taken");
    // A person reads by the way of persons; the read of programs refuses every person.
    let bob = ctx(by("bob").actor.clone());
    let seen = rig.v().reveal(&bob, &s.meta.id, &ask(Some("a test")));
    assert!(seen.is_ok(), "a person is never kept out by a rule");
}

#[test]
fn wh4_only_managers_and_the_auditor_are_told() {
    let rig = Rig::new();
    let (s, known) = world(&rig);
    let ask = |who: &str| rig.v().who_may(&user(who), &s.meta.id, &known);
    assert!(ask("ann").is_ok() && ask("audit").is_ok() && ask("ops").is_err());
    assert!(matches!(ask("bob"), Err(Error::Denied)));
    for nobody in ["eve", "other", "root"] {
        assert!(matches!(ask(nobody), Err(Error::NotFound)), "{nobody}");
    }
    assert!(!rig.log("secret.who").is_empty());
    for id in ["not-an-id", "00000000-0000-0000-0000-000000000000"] {
        let none = rig.v().who_may(&user("ann"), id, &known);
        assert!(matches!(none, Err(Error::NotFound)), "{id}");
    }
}

#[test]
fn wh5_marks_are_passed_on() {
    let rig = Rig::new();
    let (s, mut known) = world(&rig);
    for c in &mut known {
        c.groups_unknown = c.actor.id == "bob";
        c.off = c.actor.id == "m-1";
    }
    let who = rig.v().who_may(&user("ann"), &s.meta.id, &known).unwrap();
    for r in &who.rows {
        assert_eq!(r.groups_unknown, r.subject == "bob", "{}", r.subject);
        assert_eq!(r.off, r.subject == "m-1", "{}", r.subject);
    }
}

fn only_billing() -> String {
    format!(
        r#"{{"Statement":{{"Effect":"Deny","NotPrincipal":{{"AWS":"{USER_ARN}billing"}},"Action":"secretsmanager:GetSecretValue","Resource":"*"}}}}"#
    )
}

#[test]
fn ru1_not_principal_keeps_everybody_else_out() {
    let rig = Rig::new();
    let s = rig.secret(NAME, &random());
    for id in ["m-1", "m-2", "m-9"] {
        put(
            &rig,
            grant(SubjectKind::Machine, id, "app", &[Capability::Use]),
        );
    }
    let ids = BTreeMap::from([("billing".to_owned(), "m-1".to_owned())]);
    rig.v()
        .set_resource_policy(&user("ann"), &s.meta.id, Some(only_billing()), ids)
        .unwrap();
    let target = SecretRef::Id(s.meta.id.clone());
    let read = |id: &str, name: &str| {
        let m = ctx(Actor::machine(id, name, AuthMethod::SigV4));
        rig.v()
            .read_for_app(&m, &target, &VersionSelector::Current)
            .is_ok()
    };
    assert!(read("m-1", "billing"));
    assert!(read("m-1", "billing-renamed"), "named by its id");
    assert!(!read("m-2", "other"));
    assert!(!read("m-9", "billing"), "a new machine under the old name");

    let named = format!(r#""NotPrincipal":{{"AWS":"{USER_ARN}billing"}}"#);
    for wrong in [
        only_billing().replace("Deny", "Allow"),
        only_billing().replace(&named, r#""NotPrincipal":"*""#),
        only_billing().replace(&named, &format!(r#""Principal":"*",{named}"#)),
    ] {
        assert!(Policy::parse(&wrong).is_err(), "{wrong}");
    }
}

#[test]
fn ru2_statements_are_told() {
    let text = format!(
        r#"{{"Statement":[{{"Effect":"Deny","NotPrincipal":{{"AWS":"{USER_ARN}billing"}},"Action":"secretsmanager:getsecretvalue","Resource":"*"}},
        {{"Effect":"Deny","Principal":"*","Action":["*","secretsmanager:Put*"],"Resource":"*","Condition":{{
          "NotIpAddress":{{"aws:SourceIp":"192.0.2.0/24"}},
          "StringEquals":{{"secretsmanager:ResourceTag/env":"prod"}},
          "StringNotEquals":{{"secretsmanager:VersionStage":"AWSCURRENT"}},
          "DateLessThan":{{"aws:CurrentTime":"2030-01-01T00:00:00Z"}}}}}}]}}"#
    );
    let told = Policy::parse(&text).unwrap().statements();
    assert!(told[0].deny && told[0].except && !told[0].everybody);
    assert_eq!(told[0].machines, ["billing"]);
    assert_eq!(told[0].actions, ["GetSecretValue"]);
    assert!(told[1].everybody && told[1].machines.is_empty());
    assert_eq!(told[1].actions, ["*", "put*"]);
    let of = |kind: &str| told[1].conditions.iter().find(|c| c.kind == kind).unwrap();
    assert_eq!(of("network").values, ["192.0.2.0/24"]);
    assert!(of("network").not);
    assert_eq!(of("tag").key.as_deref(), Some("env"));
    assert!(!of("tag").not);
    assert!(of("label").not);
    assert_eq!(of("date").key.as_deref(), Some("before"));
    assert_eq!(of("date").values, ["2030-01-01T00:00:00Z"]);
}

#[test]
fn ru3_a_refused_text_says_why_and_where() {
    let at = |text: &str| Policy::finding(text).unwrap();
    assert!(Policy::finding(&only_billing()).is_none());
    let long = format!("{}{}", only_billing(), " ".repeat(MAX_POLICY));
    assert!(at(&long).message.contains("longer than"));
    let cut = at("{\"Statement\":\n [}");
    assert_eq!(cut.line, Some(2));
    assert!(cut.column.is_some() && cut.statement.is_none());
    let deep = format!("{}{}", "[".repeat(5000), "]".repeat(5000));
    assert!(Policy::finding(&deep).is_some());
    let good = r#"{"Effect":"Deny","Principal":"*","Action":"*","Resource":"*"}"#;
    let bad = good.replace("Resource", "Other");
    assert_eq!(
        at(&format!(r#"{{"Statement":[{good},{bad}]}}"#)).statement,
        Some(2)
    );
    assert_eq!(at(&format!(r#"{{"Statement":{bad}}}"#)).statement, Some(1));
    for text in [
        "",
        "7",
        "{}",
        r#"{"Extra":1,"Statement":[]}"#,
        r#"{"Statement":[],"Statement":[]}"#,
    ] {
        assert!(Policy::finding(text).is_some(), "{text}");
    }
}

#[test]
fn ru11_a_rule_about_the_batch_call_is_told() {
    let rig = Rig::new();
    let (s, known) = world(&rig);
    let policy = r#"{"Statement":{"Effect":"Deny","Principal":"*","Action":"secretsmanager:BatchGetSecretValue","Resource":"*"}}"#;
    rig.v()
        .set_resource_policy(
            &user("ann"),
            &s.meta.id,
            Some(policy.into()),
            BTreeMap::new(),
        )
        .unwrap();
    let who = rig.v().who_may(&user("ann"), &s.meta.id, &known).unwrap();
    let row = who.rows.iter().find(|r| r.subject == "m-1").unwrap();
    let taken: Vec<_> = row
        .taken
        .iter()
        .map(|t| (t.action.as_str(), t.always))
        .collect();
    assert_eq!(taken, [("BatchGetSecretValue", true)]);
}
