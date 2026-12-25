//! Who a Microsoft account is and what it may do: P1 to P10.
use super::*;
use serde_json::json;
use sv_auth::PersonMatch;
use sv_auth::signin::{OidcOutcome, Realm};

const ANN_AD: &str = "ldap:corp.test|ann";

async fn linked() -> (World, Arc<Directory>) {
    let d = Directory::new();
    let (w, _) = World::ready(Some(d.clone()), T0).await;
    w.link(ANN, "ann", &d.password).await;
    (w, d)
}

#[tokio::test]
async fn p1_the_first_sign_in_opens_only_the_link() {
    let d = Directory::new();
    let (w, _) = World::ready(Some(d.clone()), T0).await;
    let round = w.start_to(None, Some("/audit"));
    let token = MAIN.token(&w.claims(ANN, &round));
    let done = w.finish(&round, &token).await.unwrap();
    let OidcOutcome::LinkNeeded {
        ticket,
        principal,
        return_path,
    } = done
    else {
        panic!("signed in without a link")
    };
    assert_eq!(
        (return_path.as_str(), principal.login.as_str()),
        ("/audit", "ann@example.test")
    );
    assert!(principal.groups.is_empty());
    // The ticket opens no other door.
    let t = ticket.expose();
    let no = Some(Refusal::TicketInvalid);
    assert_eq!(why(w.s.second_factor(t, "123456", ip(1))), no);
    assert_eq!(why(w.s.enrol_begin(t, "123456", ip(1))), no);
    assert_eq!(why(w.s.enrol_confirm(t, "123456", ip(1))), no);
    assert_eq!(
        why(w.s.sessions().check(t, true)),
        Some(Refusal::SessionInvalid)
    );
    let new = w.s.oidc_link(t, "ann", &d.password, ip(1)).await.unwrap();
    let who = &new.session.principal;
    assert_eq!(
        (who.person.as_str(), who.login.as_str()),
        (ANN_AD, "ann@corp.test")
    );
    assert_eq!(who.id, format!("oidc:{TENANT}|{ANN}"));
    assert_eq!(who.groups, ["cn=ann-team,dc=corp,dc=test"]);
    assert_eq!(who.group_kind(), Some(sv_types::SubjectKind::LdapGroup));
    assert!(new.session.step_up_until.is_none());
    let told = w.alerts.0.lock().unwrap().clone();
    assert!(told.contains(&sv_auth::Alert::PersonsLinked {
        identity: who.id.clone(),
        person: ANN_AD.into(),
        by: Some(ANN_AD.into()),
    }));
    // Used once.
    assert_eq!(why(w.s.oidc_link(t, "ann", &d.password, ip(1)).await), no);
}

#[tokio::test]
async fn p2_the_link_needs_the_password() {
    let d = Directory::new();
    let (w, _) = World::ready(Some(d.clone()), T0).await;
    d.change("bob", |a| a.closed = Some(Refusal::AccountDisabled));
    let wrong = random_token().unwrap();
    let ticket = w.ticket(ANN).await;
    let link = |name: &'static str, password: Secret, from: u8| {
        let (s, t) = (&w.s, ticket.expose());
        async move { why(s.oidc_link(t, name, &password, ip(from)).await) }
    };
    assert_eq!(
        link("ann", wrong.clone(), 2).await,
        Some(Refusal::BadCredentials)
    );
    assert_eq!(
        link("nobody", wrong.clone(), 2).await,
        Some(Refusal::UnknownAccount)
    );
    assert_eq!(
        link("bob", d.password.clone(), 2).await,
        Some(Refusal::AccountDisabled)
    );
    // Down: nobody looked at the password, however often it is sent.
    d.down.store(true, Ordering::SeqCst);
    for _ in 0..10 {
        let r =
            w.s.oidc_link(ticket.expose(), "ann", &d.password, ip(3))
                .await;
        assert!(matches!(r, Err(AuthError::Unavailable(_))));
    }
    d.down.store(false, Ordering::SeqCst);
    assert_eq!(
        link("carl", wrong.clone(), 4).await,
        Some(Refusal::BadCredentials)
    );
    assert_eq!(
        link("dora", wrong.clone(), 5).await,
        Some(Refusal::BadCredentials)
    );
    // The fifth was the last one, so the right password comes too late.
    assert_eq!(
        link("ann", d.password.clone(), 6).await,
        Some(Refusal::TicketInvalid)
    );
    assert!(w.s.people().list().unwrap().is_empty());
    assert_eq!(w.alerts.count("persons_linked"), 0);
    // Guesses count for the account like those of the sign-in with a password.
    for _ in 0..4 {
        let t = w.ticket(ANN).await;
        let r = w.s.oidc_link(t.expose(), "ann", &wrong, ip(7)).await;
        assert!(r.is_err());
    }
    let r =
        w.s.password(Realm::Directory, "ann", &d.password, ip(7))
            .await;
    assert!(matches!(r, Err(AuthError::Throttled { .. })));
}

#[tokio::test]
async fn p3_one_microsoft_account_for_each_directory_account() {
    let (w, d) = linked().await;
    let ticket = w.ticket(BOB).await;
    let r =
        w.s.oidc_link(ticket.expose(), "ann", &d.password, ip(1))
            .await;
    let e = r.err().unwrap();
    assert_eq!(e.public_code(), "person_conflict");
    assert_eq!(w.s.people().list().unwrap().len(), 1);
    // Bob is not hurt by it.
    let bob = w.link(BOB, "bob", &d.password).await;
    assert_eq!(bob.session.principal.person, "ldap:corp.test|bob");
    // Two tickets of one Microsoft account, for two directory accounts.
    const CARL: &str = "c0000000-0000-4000-8000-000000000003";
    let (one, two) = (w.ticket(CARL).await, w.ticket(CARL).await);
    let first =
        w.s.oidc_link(one.expose(), "carl", &d.password, ip(1))
            .await;
    assert!(first.is_ok());
    let second =
        w.s.oidc_link(two.expose(), "dora", &d.password, ip(1))
            .await;
    assert!(second.is_err());
    let person =
        w.s.people()
            .person_of(&format!("oidc:{TENANT}|{CARL}"))
            .unwrap();
    assert_eq!(person, "ldap:corp.test|carl");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p3_of_two_at_once_at_most_one_gets_the_account() {
    for _ in 0..30 {
        let d = Directory::new();
        let (w, _) = World::ready(Some(d.clone()), T0).await;
        let w = Arc::new(w);
        let mut all = Vec::new();
        for oid in [ANN, BOB] {
            let ticket = w.ticket(oid).await;
            let (w, d) = (w.clone(), d.clone());
            all.push(tokio::spawn(async move {
                let r = w.s.oidc_link(ticket.expose(), "ann", &d.password, ip(1));
                r.await.is_ok()
            }));
        }
        let mut good = 0;
        for one in all {
            good += usize::from(one.await.unwrap());
        }
        let links = w.s.people().list().unwrap().len();
        assert!(
            good <= 1 && links == good,
            "{good} signed in, {links} links"
        );
    }
}

#[tokio::test]
async fn p4_rights_are_those_of_now() {
    let (w, d) = linked().await;
    d.change("ann", |a| a.groups = vec!["cn=new".into()]);
    let done = w.come_as(&MAIN, ANN, |c| {
        c["groups"] = json!(["cn=owners"]);
        c["roles"] = json!(["Vault.Owner"]);
        c["wids"] = json!(["62e90394-69f5-4237-9190-012177145e10"]);
    });
    let Ok(OidcOutcome::SignedIn { session, .. }) = done.await else {
        panic!("not signed in")
    };
    let who = session.session.principal;
    assert_eq!(who.groups, ["cn=new"]);
    assert_eq!(who.microsoft.unwrap().app_roles, ["Vault.Owner"]);
}

#[tokio::test]
async fn p5_no_rights_without_the_directory() {
    let (w, d) = linked().await;
    for closed in [
        Refusal::AccountDisabled,
        Refusal::AccountExpired,
        Refusal::AccountLocked,
        Refusal::UnknownAccount,
    ] {
        d.change("ann", |a| a.closed = Some(closed));
        let e = w.come(ANN).await.err().unwrap();
        assert_eq!(e.refusal(), Some(closed));
        assert_eq!(e.public_code(), "sign_in_refused");
    }
    d.change("ann", |a| a.closed = None);
    d.down.store(true, Ordering::SeqCst);
    let r = w.come(ANN).await;
    assert!(matches!(r, Err(AuthError::Unavailable("ldap_connection"))));
    d.down.store(false, Ordering::SeqCst);
    assert!(w.come(ANN).await.is_ok());
    // The directory is switched off, or another one is set.
    let off = World::on(w.store.clone(), None, T0 + 60_000, &settings());
    let r = off.come(ANN).await;
    assert!(matches!(r, Err(AuthError::Unavailable("directory_off"))));
    let other = Arc::new(Directory {
        name: "other.test".into(),
        accounts: Mutex::default(),
        down: AtomicBool::new(false),
        password: random_token().unwrap(),
    });
    let other = World::on(w.store.clone(), Some(other), T0 + 60_000, &settings());
    assert_eq!(why(other.come(ANN).await), Some(Refusal::UnknownAccount));
}

#[tokio::test]
async fn p6_a_removed_link_ends_everything_that_came_through_it() {
    let d = Directory::new();
    let (w, root) = World::ready(Some(d.clone()), T0).await;
    let ann = w.link(ANN, "ann", &d.password).await;
    let token = ann.token.expose();
    let code = w.s.issue_enrol_code(ANN_AD).unwrap();
    let start =
        w.s.oidc_enrol_begin(token, code.expose(), ip(1))
            .await
            .unwrap();
    let totp = w.code(start.enrolment.secret_base32.expose());
    let after =
        w.s.enrol_confirm(start.ticket.expose(), &totp, ip(1))
            .unwrap();
    assert!(w.s.totp().is_enrolled(ANN_AD).unwrap());
    let id = format!("oidc:{TENANT}|{ANN}");
    assert!(w.s.unlink_person(root.token.expose(), &id).unwrap());
    for t in [token, after.token.expose()] {
        assert_eq!(
            why(w.s.sessions().check(t, true)),
            Some(Refusal::SessionInvalid)
        );
    }
    assert!(!w.s.totp().is_enrolled(ANN_AD).unwrap());
    w.link(ANN, "ann", &d.password).await;
}

#[tokio::test]
async fn p7_without_a_directory_the_person_stands_alone() {
    let (w, _) = World::ready(None, T0).await;
    let done = w.come_as(&MAIN, ANN, |c| c["roles"] = json!(["Vault.Reader"]));
    let Ok(OidcOutcome::SignedIn { session, .. }) = done.await else {
        panic!("not signed in")
    };
    let who = session.session.principal;
    assert_eq!(
        (who.person.as_str(), who.groups.len()),
        (who.id.as_str(), 0)
    );
    assert_eq!(who.microsoft.unwrap().app_roles, ["Vault.Reader"]);
    // Names from the token are cleaned, and decide nothing.
    let done = w.come_as(&MAIN, ANN, |c| {
        c["name"] = "A\u{0}nn\n".into();
        c["preferred_username"] = "\u{212A}arl@example.test".into();
    });
    let Ok(OidcOutcome::SignedIn { session, .. }) = done.await else {
        panic!("not signed in")
    };
    let who = session.session.principal;
    assert_eq!((who.display.as_str(), who.login.as_str()), ("Ann", ANN));
}

#[tokio::test]
async fn p8_only_the_code_of_the_vault_is_a_step_up() {
    let d = Directory::new();
    let (w, _) = World::ready(Some(d.clone()), T0).await;
    let (_, secret) = w.with_password(Realm::Directory, "ann", &d.password).await;
    let ann = w.link(ANN, "ann", &d.password).await;
    w.make_admin(&ann);
    let token = ann.token.expose();
    let fresh = |t: &str| {
        let s = w.s.sessions().check(t, true).unwrap();
        s.step_up_until.is_some() || s.enrol_until.is_some()
    };
    assert!(!fresh(token));
    let critical = || w.s.unlink_person(token, "oidc:x|y");
    assert_eq!(why(critical()), Some(Refusal::StepUpRequired));
    // Once more at Microsoft.
    let again = w.session(&MAIN, ANN).await;
    assert!(!fresh(token) && !fresh(again.token.expose()));
    assert!(w.s.step_up_totp(token, "000000", ip(1)).is_err());
    assert!(!fresh(token));
    w.s.step_up_totp(token, &w.code(&secret), ip(1)).unwrap();
    assert!(fresh(token) && !fresh(again.token.expose()));
    assert!(!critical().unwrap());
}

#[tokio::test]
async fn p9_enrolment_needs_the_code_of_an_administrator() {
    let d = Directory::new();
    let (w, root) = World::ready(Some(d.clone()), T0).await;
    let ann = w.link(ANN, "ann", &d.password).await;
    let token = ann.token.expose();
    let no = Some(Refusal::EnrolmentNotAllowed);
    assert_eq!(why(w.s.enrol_from_session(&ann.session)), no);
    let wrong = random_token().unwrap();
    assert_eq!(
        why(w.s.oidc_enrol_begin(token, wrong.expose(), ip(1)).await),
        no
    );
    // Not the way for a session that did not come through Microsoft.
    let r =
        w.s.oidc_enrol_begin(root.token.expose(), wrong.expose(), ip(1))
            .await;
    assert_eq!(why(r), no);
    let code = w.s.issue_enrol_code(ANN_AD).unwrap();
    d.change("ann", |a| a.closed = Some(Refusal::AccountDisabled));
    let r = w.s.oidc_enrol_begin(token, code.expose(), ip(1)).await;
    assert_eq!(why(r), Some(Refusal::AccountDisabled));
    d.change("ann", |a| {
        a.closed = None;
        a.groups = vec!["cn=new".into()];
    });
    let start =
        w.s.oidc_enrol_begin(token, code.expose(), ip(1))
            .await
            .unwrap();
    let totp = w.code(start.enrolment.secret_base32.expose());
    let new =
        w.s.enrol_confirm(start.ticket.expose(), &totp, ip(1))
            .unwrap();
    assert!(new.session.step_up_until.is_some());
    assert_eq!(
        new.session.principal.groups,
        ["cn=new"],
        "no rights from before"
    );
    assert_eq!(
        new.session.principal.microsoft,
        ann.session.principal.microsoft
    );
}

#[tokio::test]
async fn p10_who_may_approve() {
    let (w, d) = linked().await;
    w.link(BOB, "bob", &d.password).await;
    let people = w.s.people();
    let ask = |a: &str, b: &str| people.same_or_unlinked_person(a, b).unwrap();
    let (ann, bob) = (
        format!("oidc:{TENANT}|{ANN}"),
        format!("oidc:{TENANT}|{BOB}"),
    );
    assert_eq!(ask(&ann, ANN_AD), PersonMatch::Same);
    assert_eq!(ask(&ann, &bob), PersonMatch::Different);
    assert_eq!(ask(&ann, "ldap:corp.test|bob"), PersonMatch::Different);
    // A Microsoft account that is not linked could be anybody of the directory.
    let carl = format!("oidc:{TENANT}|c0000000-0000-4000-8000-000000000003");
    assert_eq!(
        ask(&carl, "ldap:corp.test|carl"),
        PersonMatch::NotProvedDifferent
    );
    assert_eq!(
        ask(&carl, "saml:https://idp.test|x"),
        PersonMatch::NotProvedDifferent
    );
}
