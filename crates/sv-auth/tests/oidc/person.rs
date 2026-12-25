//! Who a Microsoft account is and what it may do: P1 to P17.
use super::*;
use serde_json::json;
use sv_auth::oidc::OidcSettings;
use sv_auth::signin::{FirstFactor, OidcOutcome, Realm};
use sv_auth::store::{Store, Table};
use sv_auth::totp::code_for_tests;
use sv_auth::{Clock, PersonMatch};

const ANN_AD: &str = "ldap:corp.test|ann";

fn microsoft(oid: &str) -> String {
    format!("oidc:{TENANT}|{oid}")
}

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
    let first = w.s.oidc_link(t, "ann", &d.password, ip(1)).await.unwrap();
    // The link comes with a session of the directory account: both factors were given.
    let new = w.second(&first).unwrap().session;
    assert_eq!(
        (new.principal.id.as_str(), new.principal.microsoft),
        (ANN_AD, None)
    );
    assert!(new.used_totp && new.step_up_until.is_some());
    // From now on Microsoft is enough.
    let new = w.session(&MAIN, ANN).await;
    let who = &new.session.principal;
    assert_eq!(
        (who.person.as_str(), who.login.as_str()),
        (ANN_AD, "ann@corp.test")
    );
    assert_eq!(who.id, format!("oidc:{TENANT}|{ANN}"));
    assert_eq!(who.groups, ["cn=ann-team,dc=corp,dc=test"]);
    assert_eq!(who.group_kind(), Some(sv_types::SubjectKind::LdapGroup));
    assert!(new.session.step_up_until.is_none() && !new.session.used_totp);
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
    let carl =
        w.s.oidc_link(one.expose(), "carl", &d.password, ip(1))
            .await
            .unwrap();
    let dora =
        w.s.oidc_link(two.expose(), "dora", &d.password, ip(1))
            .await
            .unwrap();
    let three = w.ticket(CARL).await;
    assert!(w.second(&carl).is_ok());
    // Everything else that was under way with this Microsoft account is over.
    let no = Some(Refusal::TicketInvalid);
    assert_eq!(why(w.second(&dora)), no);
    let r =
        w.s.oidc_link(three.expose(), "dora", &d.password, ip(1))
            .await;
    assert_eq!(why(r), no);
    let person =
        w.s.people()
            .person_of(&format!("oidc:{TENANT}|{CARL}"))
            .unwrap();
    assert_eq!(person, "ldap:corp.test|carl");
}

/// Two Microsoft accounts come for one directory account, and both have the password and a code.
#[tokio::test]
async fn p3_of_two_at_once_at_most_one_gets_the_account() {
    let d = Directory::new();
    for at_once in (0..30).map(|n| n > 0) {
        let (w, _) = World::ready(Some(d.clone()), T0).await;
        let (_, secret) = w.with_password(Realm::Directory, "ann", &d.password).await;
        let mut firsts = Vec::new();
        for oid in [ANN, BOB] {
            let ticket = w.ticket(oid).await;
            let first = w.s.oidc_link(ticket.expose(), "ann", &d.password, ip(1));
            firsts.push(first.await.unwrap());
        }
        // Two codes that are good at the same time.
        let one = w.code(&secret);
        let next = code_for_tests(&secret, w.clock.now_ms() + 30_000).unwrap();
        let finish = |first: &FirstFactor, code: &str| {
            let t = first.ticket.expose();
            w.s.second_factor(t, code, ip(1)).map(|_| ())
        };
        let done = if at_once {
            std::thread::scope(|s| {
                let a = s.spawn(|| finish(&firsts[0], &one));
                let b = s.spawn(|| finish(&firsts[1], &next));
                [a.join().unwrap(), b.join().unwrap()]
            })
        } else {
            let a = finish(&firsts[0], &one);
            let b = finish(&firsts[1], &next);
            assert_eq!(
                b.as_ref().err().and_then(AuthError::refusal),
                Some(Refusal::PersonConflict)
            );
            let told = w.alerts.count("persons_linked");
            assert_eq!(told, 1, "the second link was never made");
            [a, b]
        };
        let good = done.iter().filter(|r| r.is_ok()).count();
        let links = w.s.people().list().unwrap().len();
        assert!(
            good <= 1 && links == good,
            "{good} signed in, {links} links"
        );
    }
}

/// P13: a stolen password alone links nothing.
#[tokio::test]
async fn p13_the_link_needs_both_factors() {
    let d = Directory::new();
    let (w, _) = World::ready(Some(d.clone()), T0).await;
    let begin = async || {
        let ticket = w.ticket(ANN).await;
        let first = w.s.oidc_link(ticket.expose(), "ann", &d.password, ip(1));
        first.await.unwrap()
    };
    // Still not linked: the next Microsoft sign-in asks for the link again.
    let nothing = async || {
        assert!(w.s.people().list().unwrap().is_empty());
        assert_eq!(w.alerts.count("persons_linked"), 0);
        w.ticket(ANN).await;
    };
    // No factor yet: only the code of an administrator opens the enrolment.
    let first = begin().await;
    let t = first.ticket.expose();
    assert!(!first.enrolled);
    let no = Some(Refusal::TicketInvalid);
    assert_eq!(why(w.s.second_factor(t, "123456", ip(1))), no);
    assert_eq!(why(w.s.enrol_confirm(t, "123456", ip(1))), no);
    assert_eq!(why(w.s.oidc_link(t, "ann", &d.password, ip(1)).await), no);
    let invented = random_token().unwrap();
    let r = w.s.enrol_begin(t, invented.expose(), ip(1));
    assert_eq!(why(r), Some(Refusal::EnrolmentNotAllowed));
    nothing().await;
    // The enrolment is only begun: still nothing.
    let admin = w.s.issue_enrol_code(ANN_AD).unwrap();
    let start = w.s.enrol_begin(t, admin.expose(), ip(1)).unwrap();
    let r = w.s.enrol_confirm(start.ticket.expose(), "000000", ip(1));
    assert_eq!(why(r), Some(Refusal::BadTotp));
    nothing().await;
    let done = w.confirm(ANN_AD, &start).unwrap();
    assert_eq!(done.session.principal.id, ANN_AD);
    assert_eq!(w.s.people().person_of(&microsoft(ANN)).unwrap(), ANN_AD);
    // With a factor: password and a wrong code.
    let bob = async || {
        let ticket = w.ticket(BOB).await;
        let first = w.s.oidc_link(ticket.expose(), "bob", &d.password, ip(1));
        first.await.unwrap()
    };
    w.with_password(Realm::Directory, "bob", &d.password).await;
    let first = bob().await;
    let t = first.ticket.expose();
    assert!(first.enrolled);
    assert_eq!(
        why(w.s.second_factor(t, "000000", ip(1))),
        Some(Refusal::BadTotp)
    );
    let r = w.s.enrol_begin(t, invented.expose(), ip(1));
    assert_eq!(why(r), no);
    assert_eq!(w.s.people().list().unwrap().len(), 1);
    w.ticket(BOB).await;
    w.second(&first).unwrap();
    assert_eq!(w.s.people().list().unwrap().len(), 2);
}

/// P14: what an administrator takes away between the two factors.
#[tokio::test]
async fn p14_changes_between_the_factors() {
    let d = Directory::new();
    let (w, root) = World::ready(Some(d.clone()), T0).await;
    w.accept(&root, &[&NEXT]);
    w.with_password(Realm::Directory, "ann", &d.password).await;
    let begin = async |signer: &Signer| {
        let done = w.come_as(signer, ANN, |_| {}).await.unwrap();
        let OidcOutcome::LinkNeeded { ticket, .. } = done else {
            panic!("linked")
        };
        let first = w.s.oidc_link(ticket.expose(), "ann", &d.password, ip(1));
        first.await.unwrap()
    };
    // The Microsoft sign-in is switched off.
    let first = begin(&MAIN).await;
    let off = OidcSettings {
        enabled: false,
        ..settings()
    };
    let now = w.clock.now_ms() + 30_000;
    let without = World::on(w.store.clone(), Some(d.clone()), now, &off);
    let secret = w.apps.lock().unwrap()[ANN_AD].clone();
    let code = code_for_tests(secret.expose(), now).unwrap();
    let r = without.s.second_factor(first.ticket.expose(), &code, ip(1));
    assert!(matches!(r, Err(AuthError::Config(_))));
    w.clock.advance(30_000);
    // The key of the Microsoft sign-in is removed. The other one stays.
    let (on_main, on_next) = (begin(&MAIN).await, begin(&NEXT).await);
    let main = w.fingerprint(&MAIN);
    assert!(w.s.oidc_remove_key(root.token.expose(), &main).unwrap());
    let gone = Some(Refusal::TicketInvalid);
    assert_eq!(why(w.second(&on_main)), gone);
    // The phone is lost.
    w.s.reset_factor(ANN_AD).unwrap();
    assert_eq!(why(w.second(&on_next)), gone);
    assert!(w.s.people().list().unwrap().is_empty());
    let first = begin(&NEXT).await;
    assert!(!first.enrolled);
    w.second(&first).unwrap();
    assert_eq!(w.s.people().list().unwrap().len(), 1);
}

/// P16: the same moment, but the link is made already and the session is not open yet.
#[tokio::test]
async fn p16_changes_while_the_link_is_made() {
    enum Change {
        Factor,
        Key,
        OtherLink,
    }
    let d = Directory::new();
    for change in [Change::Factor, Change::Key, Change::OtherLink] {
        let (w, root) = World::ready(Some(d.clone()), T0).await;
        w.with_password(Realm::Directory, "ann", &d.password).await;
        let ticket = w.ticket(ANN).await;
        let first = w.s.oidc_link(ticket.expose(), "ann", &d.password, ip(1));
        let first = first.await.unwrap();
        // Another thread of the same server.
        let now = w.clock.now_ms();
        let other = World::on(w.store.clone(), Some(d.clone()), now, &settings());
        other.make_admin(&root);
        let main = w.fingerprint(&MAIN);
        let expected = match change {
            Change::OtherLink => Refusal::PersonConflict,
            Change::Factor | Change::Key => Refusal::TicketInvalid,
        };
        let left = usize::from(expected == Refusal::PersonConflict);
        let expected_before = !matches!(change, Change::Factor);
        let run = move || match change {
            Change::Factor => assert!(other.s.reset_factor(ANN_AD).unwrap()),
            Change::Key => {
                let admin = root.token.expose();
                assert!(other.s.oidc_remove_key(admin, &main).unwrap());
            }
            Change::OtherLink => {
                let (store, table) = (&other.store, Table::PersonLink);
                let link = store.get(table, &microsoft(ANN), now).unwrap().unwrap();
                let new = store.insert_new(table, &microsoft(BOB), &link, None, now);
                assert!(new.unwrap());
            }
        };
        *w.alerts.1.lock().unwrap() = Some(("persons_linked", Box::new(run)));
        assert_eq!(why(w.second(&first)), Some(expected));
        assert!(w.alerts.1.lock().unwrap().is_none(), "nothing happened");
        let links = w.s.people().list().unwrap();
        assert_eq!(links.len(), left);
        assert!(links.iter().all(|l| l.identity == microsoft(BOB)));
        let sessions = w.store.list(Table::Session, w.clock.now_ms()).unwrap();
        let of_ann = sessions.iter().filter(|(_, raw)| {
            let text = String::from_utf8_lossy(raw);
            text.contains(ANN_AD) || text.contains(ANN)
        });
        // The one from before; losing the factor ends it too.
        let before = usize::from(expected_before);
        assert_eq!(of_ann.count(), before);
    }
}

/// P17: the key goes while the directory is asked, and an answer about somebody else.
#[tokio::test]
async fn p17_changes_while_the_directory_answers() {
    let d = Directory::new();
    let (w, root) = World::ready(Some(d.clone()), T0).await;
    w.link(ANN, "ann", &d.password).await;
    *d.meanwhile.lock().unwrap() = Some(Box::new(|who| {
        who.id = "ldap:corp.test|bob".into();
    }));
    assert!(matches!(w.come(ANN).await, Err(AuthError::Internal(_))));
    let now = w.clock.now_ms();
    let other = World::on(w.store.clone(), None, now, &settings());
    other.make_admin(&root);
    let main = w.fingerprint(&MAIN);
    *d.meanwhile.lock().unwrap() = Some(Box::new(move |_| {
        let admin = root.token.expose();
        assert!(other.s.oidc_remove_key(admin, &main).unwrap());
    }));
    assert_eq!(why(w.come(ANN).await), Some(Refusal::TicketInvalid));
}

/// P17: signing keys that are gone, without the end of the tickets that comes with a removal.
#[tokio::test]
async fn p17_no_link_on_a_key_that_is_gone() {
    let d = Directory::new();
    let (w, _) = World::ready(Some(d.clone()), T0).await;
    let ticket = w.ticket(ANN).await;
    let first = w.s.oidc_link(ticket.expose(), "ann", &d.password, ip(1));
    let first = first.await.unwrap();
    let now = w.clock.now_ms();
    for (id, _) in w.store.list(Table::OidcKeys, now).unwrap() {
        w.store.take(Table::OidcKeys, &id, now).unwrap();
    }
    assert_eq!(why(w.second(&first)), Some(Refusal::TicketInvalid));
    assert_eq!(w.alerts.count("persons_linked"), 0, "not for a moment");
}

/// P15: whoever has the Microsoft account gets the rights of the directory account.
#[tokio::test]
async fn p15_an_administrator_cannot_link_for_the_person() {
    let d = Directory::new();
    let (w, root) = World::ready(Some(d.clone()), T0).await;
    let (admin, id) = (root.token.expose(), microsoft(ANN));
    for (a, b) in [(id.as_str(), ANN_AD), (ANN_AD, id.as_str())] {
        assert_eq!(
            why(w.s.link_persons(admin, a, b)),
            Some(Refusal::LinkNotAllowed)
        );
    }
    w.ticket(ANN).await;
    // A break-glass account may be joined with both: it takes no rights from them.
    let own = w.root("own").await.session.principal.id;
    w.s.link_persons(admin, &own, &id).unwrap();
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
        meanwhile: Mutex::default(),
    });
    let other = World::on(w.store.clone(), Some(other), T0 + 60_000, &settings());
    assert_eq!(why(other.come(ANN).await), Some(Refusal::UnknownAccount));
}

#[tokio::test]
async fn p6_a_removed_link_ends_everything_that_came_through_it() {
    let d = Directory::new();
    let (w, root) = World::ready(Some(d.clone()), T0).await;
    let admin = root.token.expose();
    let id = microsoft(ANN);
    let ended = |t: &str| {
        let r = w.s.sessions().check(t, true);
        assert_eq!(why(r), Some(Refusal::SessionInvalid));
    };
    let ann = w.link(ANN, "ann", &d.password).await;
    let (own, _) = w.with_password(Realm::Directory, "ann", &d.password).await;
    assert!(w.s.unlink_person(admin, &id).unwrap());
    ended(ann.token.expose());
    ended(own.token.expose());
    // This factor was enrolled by the directory account itself.
    assert!(w.s.totp().is_enrolled(ANN_AD).unwrap());
    let ann = w.link(ANN, "ann", &d.password).await;
    // This one is enrolled through the link.
    w.s.reset_factor(ANN_AD).unwrap();
    ended(ann.token.expose());
    let ann = w.session(&MAIN, ANN).await;
    let after = w.with_totp(w.session(&MAIN, ANN).await).await;
    assert!(w.s.totp().is_enrolled(ANN_AD).unwrap());
    assert!(w.s.unlink_person(admin, &id).unwrap());
    for t in [&ann.token, &after.token] {
        ended(t.expose());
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
    w.link(ANN, "ann", &d.password).await;
    // The phone is lost.
    w.s.reset_factor(ANN_AD).unwrap();
    let ann = w.session(&MAIN, ANN).await;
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
