//! Who a SAML person is: the object id and the link to the directory account, never the name.
use super::flow::*;
use super::*;
use sv_auth::PersonMatch;
use sv_auth::alert::Alert;
use sv_auth::session::{NewSession, StepUpPurpose};
use sv_auth::totp::code_for_tests;

const TEXT: &str = "03020100-0504-0706-0809-0a0b0c0d0e0f";
const PERSON: &str = "ldap:corp.test|03020100-0504-0706-0809-0a0b0c0d0e0f";

fn refusal<T>(r: Result<T, AuthError>) -> Option<Refusal> {
    r.err().and_then(|e| e.refusal())
}

/// R4: another object id with the name of ann.
#[test]
fn r4_the_same_name_is_not_the_same_person() {
    let f = flow();
    let ann = f.sign_in();
    let token = ann.token.expose();
    f.step_up_for(StepUpPurpose::Enrol, token, |_| {}).unwrap();
    f.enrol(token).unwrap();
    f.clock.advance(6 * 60_000);
    let r = f.step_up(token, |a| a.attribute(OID, &["another-object"]));
    assert_eq!(refusal(r), Some(Refusal::StepUpMismatch));
    assert!(!f.is_fresh(token));
    let eve = f
        .sign_in_as(|a| a.attribute(OID, &["another-object"]))
        .unwrap()
        .session
        .principal;
    assert_eq!(eve.login, ann.session.principal.login);
    assert!(!f.signin.totp().is_enrolled(eve.factor_key()).unwrap());
    let people = f.signin.people();
    let same = |b: &str| {
        let a = &ann.session.principal.id;
        people.same_or_unlinked_person(a, b).unwrap()
    };
    assert_eq!(same(&eve.id), PersonMatch::Different);
    assert_eq!(same(PERSON), PersonMatch::NotProvedDifferent);
}

/// R5: letters that look like, or fold to, the ones of somebody else.
#[test]
fn r5_names_outside_ascii_are_refused() {
    for name in [
        "\u{212a}ate@example.test",
        "\u{430}nn@example.test",
        "ann\u{301}",
        "\u{17f}am",
    ] {
        let r = run(|a| a.attribute(NAME, &[name]));
        assert_eq!(why(r), Refusal::SamlSubject, "{name}");
        let r = run(|a| {
            a.attributes.retain(|(n, _)| n != NAME);
            a.name_id = name.into();
        });
        assert_eq!(why(r), Refusal::SamlSubject, "{name}");
    }
}

/// R7.
#[test]
fn r7_the_guid_claim_makes_one_person() {
    let braces = format!("{{{}}}", TEXT.to_uppercase());
    for form in [TEXT, &braces, "AAECAwQFBgcICQoLDA0ODw=="] {
        let f = flow();
        let new = f.sign_in_as(|a| a.attribute(GUID, &[form])).unwrap();
        let who = &new.session.principal;
        assert_eq!(who.id, format!("saml:{IDP}|11111111-aaaa"));
        assert_eq!(who.person, PERSON, "{form}");
        let people = f.signin.people();
        let same = people.same_or_unlinked_person(&who.id, PERSON).unwrap();
        assert_eq!(same, PersonMatch::Same);
        // One second factor for both ways in.
        let token = new.token.expose();
        f.step_up_for(StepUpPurpose::Enrol, token, |a| a.attribute(GUID, &[form]))
            .unwrap();
        f.enrol(new.token.expose()).unwrap();
        assert!(f.signin.totp().is_enrolled(PERSON).unwrap());
        let linked = Alert::PersonsLinked {
            identity: who.id.clone(),
            person: PERSON.into(),
            by: None,
        };
        assert_eq!(f.alerts.0.lock().unwrap()[0], linked);
    }
    let bad: [&[&str]; 5] = [
        &[TEXT, "13020100-0504-0706-0809-0a0b0c0d0e0f"],
        &["ann"],
        &[""],
        &["00000000-0000-0000-0000-000000000000"],
        &["AAECAwQFBgcICQoLDA0O"],
    ];
    for values in bad {
        let r = run(|a| a.attribute(GUID, values));
        assert_eq!(why(r), Refusal::SamlSubject, "{values:?}");
    }
    let who = flow().sign_in().session.principal;
    assert_eq!(who.person, who.id, "no claim, no link");
}

/// R7: sessions from before the link belong to nobody known any more.
#[test]
fn r7_a_new_link_ends_older_sessions() {
    let f = flow();
    let before = f.sign_in();
    f.sign_in_as(|a| a.attribute(GUID, &[TEXT])).unwrap();
    let r = f.signin.sessions().check(before.token.expose(), true);
    assert_eq!(refusal(r), Some(Refusal::SessionInvalid));
}

/// R8.
#[test]
fn r8_a_claim_cannot_move_a_person() {
    let f = flow();
    let ann = f.sign_in_as(|a| a.attribute(GUID, &[TEXT])).unwrap();
    let other = "13020100-0504-0706-0809-0a0b0c0d0e0f";
    let again = || f.sign_in_as(|a| a.attribute(GUID, &[other]));
    let e = again().unwrap_err();
    assert_eq!(e.refusal(), Some(Refusal::PersonConflict));
    assert_eq!(e.public_code(), "person_conflict");
    let admin = f
        .sign_in_as(|a| a.attribute(OID, &["the-administrator"]))
        .unwrap();
    let (admin, id) = (admin.token.expose(), &ann.session.principal.id);
    // Not by ann herself.
    let r = f.signin.unlink_person(ann.token.expose(), id);
    assert_eq!(refusal(r), Some(Refusal::LinkNotAllowed));
    assert!(f.signin.unlink_person(admin, id).unwrap());
    let person = again().unwrap().session.principal.person;
    assert_eq!(person, format!("ldap:corp.test|{other}"));
}

/// Eve, by mistake linked to the directory account of somebody else, and the administrator who did it.
fn wrong_link(f: &Flow) -> (NewSession, NewSession, String) {
    let admin = f
        .sign_in_as(|a| a.attribute(OID, &["the-administrator"]))
        .unwrap();
    let id = f.sign_in().session.principal.id;
    let token = admin.token.expose();
    f.signin.link_persons(token, &id, PERSON).unwrap();
    let eve = f.sign_in();
    assert_eq!(eve.session.principal.person, PERSON);
    f.step_up_for(StepUpPurpose::Enrol, eve.token.expose(), |_| {})
        .unwrap();
    (admin, eve, id)
}

/// R36: the owner of the directory account must not keep the phone of eve.
#[test]
fn r36_a_removed_link_takes_its_factor_along() {
    let f = flow();
    let (admin, eve, id) = wrong_link(&f);
    let new = f.enrol(eve.token.expose()).unwrap();
    assert!(f.signin.totp().is_enrolled(PERSON).unwrap());
    assert!(f.signin.unlink_person(admin.token.expose(), &id).unwrap());
    assert!(!f.signin.totp().is_enrolled(PERSON).unwrap());
    for old in [&eve, &new] {
        let r = f.signin.sessions().check(old.token.expose(), true);
        assert_eq!(refusal(r), Some(Refusal::SessionInvalid));
    }
}

/// R36: the enrolment had begun, and its last step comes after the link was removed. The second time the
/// ticket and the secret are there again, as if they had been written after the administrator looked.
#[test]
fn r36_an_enrolment_under_way_ends_with_the_link() {
    for late in [false, true] {
        let f = flow();
        let (admin, eve, id) = wrong_link(&f);
        let session = f.signin.sessions().check(eve.token.expose(), true).unwrap();
        let start = f.signin.enrol_from_session(&session).unwrap();
        let tables = [Table::Ticket, Table::TotpPending];
        let kept = tables.map(|t| (t, f.world.store.list(t, T0).unwrap()));
        assert!(f.signin.unlink_person(admin.token.expose(), &id).unwrap());
        for (table, rows) in kept.into_iter().filter(|_| late) {
            for (key, raw) in rows {
                let end = Some(T0 + 300_000);
                let back = f.world.store.insert_new(table, &key, &raw, end, T0);
                assert!(back.unwrap());
            }
        }
        let secret = start.enrolment.secret_base32.expose();
        let code = code_for_tests(secret, T0).unwrap();
        let r = f.signin.enrol_confirm(start.ticket.expose(), &code, ip());
        assert_eq!(refusal(r), Some(Refusal::TicketInvalid), "{late}");
        assert!(!f.signin.totp().is_enrolled(PERSON).unwrap(), "{late}");
        assert!(!f.signin.totp().is_enrolled(&id).unwrap());
    }
}

/// With a claim that no directory stands behind, or without the setting, nothing is linked.
#[test]
fn the_guid_as_the_only_lasting_id() {
    let done = run(|a| {
        a.attributes.retain(|(n, _)| n != OID);
        a.attribute(GUID, &[TEXT]);
    })
    .unwrap();
    assert_eq!(done.principal.id, format!("saml:{IDP}|{TEXT}"));
    let mut s = settings(metadata(&[&MAIN], SSO));
    s.object_guid_claim = String::new();
    let clock = Arc::new(ManualClock::new(T0));
    let store = Arc::new(MemoryStore::default());
    let saml = SamlService::new(&s, store.clone(), clock.clone()).unwrap();
    let w = World { clock, store, saml };
    let open = w.open();
    let mut a = Answer::new(&open.id, T0);
    a.attribute(GUID, &["not a guid"]);
    let done = w.finish(&a.xml(&MAIN), &open).unwrap();
    assert_eq!(done.directory_guid, None);
}
