//! Whose word about a signing key counts, and what goes when a key goes: K11 to K17.
use super::keys::{DAY, both};
use super::*;
use serde_json::json;
use sv_auth::Clock;
use sv_auth::machine::{MachineInput, Machines};
use sv_auth::oidc::KeyState;
use sv_auth::session::NewSession;
use sv_auth::signin::Realm;
use sv_auth::totp::code_for_tests;

pub(super) const ANN_AD: &str = "ldap:corp.test|ann";
pub(super) const BOB_AD: &str = "ldap:corp.test|bob";

pub(super) async fn ready() -> (World, Arc<Directory>, NewSession) {
    let d = Directory::new();
    let (w, root) = World::ready(Some(d.clone()), T0).await;
    (w, d, root)
}

impl World {
    /// Whose reports about this key are open.
    pub(super) fn word_of(&self, key: &Signer) -> Vec<String> {
        let wanted = self.fingerprint(key);
        let found = self.keys().into_iter().find(|k| k.fingerprint == wanted);
        found.map(|k| k.reported_by).unwrap_or_default()
    }

    pub(super) fn dismiss(&self, person: &str) {
        self.admins.0.lock().unwrap().remove(person);
    }
}

/// K11: a report is worth what its author is worth when the second one comes.
#[tokio::test]
async fn k11_a_withdrawn_administrator_has_no_say() {
    type Change = fn(&World, &Directory, &NewSession);
    let ways: [(&str, Change); 7] = [
        ("nothing", |_, _, _| {}),
        ("role lost", |w, _, _| w.dismiss(ANN_AD)),
        ("role lost and told", |w, _, _| {
            w.dismiss(ANN_AD);
            w.s.withdraw(ANN_AD).unwrap();
        }),
        // She may be an administrator again: the word of before does not come back.
        ("withdrawn, role given back", |w, _, _| {
            w.s.withdraw(ANN_AD).unwrap();
        }),
        ("factor reset", |w, _, _| {
            assert!(w.s.reset_factor(ANN_AD).unwrap());
        }),
        ("account disabled", |_, d, _| {
            d.change("ann", |a| a.closed = Some(Refusal::AccountDisabled));
        }),
        ("everything", |w, d, _| {
            w.dismiss(ANN_AD);
            w.s.reset_factor(ANN_AD).unwrap();
            d.change("ann", |a| a.closed = Some(Refusal::UnknownAccount));
        }),
    ];
    // For a new key, and against an old one.
    for removal in [false, true] {
        for (name, change) in &ways {
            let (w, d, root) = ready().await;
            w.accept(&root, &[&NEXT]);
            let third = Signer::new("third-key");
            let text = if removal {
                list(&[&MAIN])
            } else {
                list(&[&MAIN, &NEXT, &third])
            };
            let key = if removal { &*NEXT } else { &third };
            let before = removal.then_some(KeyState::Accepted);
            let ann = w.admin(&d.password, "ann").await;
            assert!(w.report(&ann, &text).accepted.is_empty());
            assert_eq!(w.word_of(key), [ANN_AD], "{name}");
            change(&w, &d, &ann);
            w.clock.advance(6 * DAY);
            let bob = w.admin(&d.password, "bob").await;
            let done = w.report(&bob, &text);
            let turned = done.accepted.len() + done.removed.len();
            if *name == "nothing" {
                assert_eq!(turned, 1, "{name}");
                continue;
            }
            assert_eq!(turned, 0, "{name}");
            assert_eq!(w.state(key), before.or(Some(KeyState::Reported)));
            assert_eq!(w.word_of(key), [BOB_AD], "{name}");
            // A third one who is an administrator does it.
            let carl = w.admin(&d.password, "carl").await;
            let done = w.report(&carl, &text);
            assert_eq!(done.accepted.len() + done.removed.len(), 1, "{name}");
        }
    }
}

/// K11: the same for somebody who came through Microsoft.
#[tokio::test]
async fn k11_a_removed_link_takes_the_reports_along() {
    let (w, d, root) = ready().await;
    let ann = w.link(ANN, "ann", &d.password).await;
    let ann = w.with_totp(ann).await;
    w.make_admin(&ann);
    let identity = format!("oidc:{TENANT}|{ANN}");
    w.report(&ann, &both());
    assert_eq!(w.word_of(&NEXT), [identity.as_str()]);
    w.second_code(&root);
    assert!(w.s.unlink_person(root.token.expose(), &identity).unwrap());
    assert_eq!(w.state(&NEXT), None);
    let bob = w.admin(&d.password, "bob").await;
    assert!(w.report(&bob, &both()).accepted.is_empty());
    assert_eq!(w.word_of(&NEXT), [BOB_AD]);
}

/// K11: a report through Microsoft ends with the person and with the key as well, although both could be
/// good again when it is read.
#[tokio::test]
async fn k11_a_report_ends_with_all_it_rests_on() {
    type Change = fn(&World, &NewSession);
    let ways: [(&str, Change); 2] = [
        ("person", |w, _| w.s.withdraw(ANN_AD).unwrap()),
        ("key", |w, root| assert!(w.remove(root, &MAIN).unwrap())),
    ];
    for (name, change) in ways {
        let (w, d, root) = ready().await;
        let ann = w.link(ANN, "ann", &d.password).await;
        let ann = w.with_totp(ann).await;
        w.make_admin(&ann);
        w.report(&ann, &both());
        assert_eq!(w.word_of(&NEXT).len(), 1, "{name}");
        change(&w, &root);
        assert_eq!(w.state(&NEXT), None, "{name}");
    }
}

/// K11: break-glass accounts prove nobody, but what they reported goes as well.
#[tokio::test]
async fn k11_a_changed_break_glass_account_has_no_say() {
    let (w, _, _) = ready().await;
    for n in 0..3 {
        let name = format!("spare{n}");
        let spare = w.root(&name).await;
        let id = spare.session.principal.id.clone();
        w.report(&spare, &both());
        assert_eq!(w.word_of(&NEXT), [id]);
        match n {
            0 => w.s.set_local_enabled(&name, false).unwrap(),
            1 => assert!(w.s.delete_local(&name).unwrap()),
            _ => {
                let new = random_token().unwrap();
                w.s.set_local_password(&name, new).await.unwrap();
            }
        }
        assert_eq!(w.state(&NEXT), None, "way {n}");
    }
}

/// K12: no answer is no "yes" and no "no".
#[tokio::test]
async fn k12_nobody_counts_while_the_directory_is_silent() {
    let (w, d, root) = ready().await;
    let ann = w.admin(&d.password, "ann").await;
    let bob = w.admin(&d.password, "bob").await;
    w.report(&ann, &both());
    d.down.store(true, Ordering::SeqCst);
    for one in [&bob, &ann, &bob] {
        assert!(w.report(one, &both()).accepted.is_empty());
    }
    assert_eq!(w.state(&NEXT), Some(KeyState::Reported));
    assert_eq!(w.word_of(&NEXT).len(), 2, "nobody is lost");
    // One of them cannot let a key in at such a time, but can throw one out.
    let next = [w.fingerprint(&NEXT)];
    let r = w.try_accept(&ann, &next, None);
    assert!(matches!(r, Err(AuthError::Unavailable("directory_silent"))));
    assert_eq!(w.state(&MAIN), Some(KeyState::Accepted));
    w.accept(&root, &[&*Box::new(Signer::new("third-key"))]);
    assert!(w.remove(&ann, &MAIN).unwrap());
    d.down.store(false, Ordering::SeqCst);
    assert_eq!(w.report(&ann, &both()).accepted.len(), 1);
}

/// K13: the first is withdrawn while the directory is asked about the second, and the second one too.
#[tokio::test]
async fn k13_changes_in_the_middle_of_a_report() {
    for (who, role) in [("ann", false), ("ann", true), ("bob", false), ("bob", true)] {
        let (w, d, _) = ready().await;
        let ann = w.admin(&d.password, "ann").await;
        let bob = w.admin(&d.password, "bob").await;
        w.report(&ann, &both());
        let other = w.twin(None);
        let person = format!("ldap:corp.test|{who}");
        let gone = person.clone();
        *d.meanwhile.lock().unwrap() = Some(Box::new(move |_| {
            if role {
                other.dismiss(&gone);
                other.s.withdraw(&gone).unwrap();
            } else {
                assert!(other.s.reset_factor(&gone).unwrap());
            }
        }));
        let done = w.try_report(&bob, &both());
        assert!(d.meanwhile.lock().unwrap().is_none());
        assert!(!done.is_ok_and(|c| !c.accepted.is_empty()), "{who} {role}");
        assert_ne!(w.state(&NEXT), Some(KeyState::Accepted));
        assert!(!w.word_of(&NEXT).contains(&person), "{who} {role}");
    }
}

/// K13 with two servers at the same time: either the key was accepted before, or the word is gone.
#[tokio::test]
async fn k13_withdrawn_at_the_same_moment() {
    for _ in 0..40 {
        let (w, d, _) = ready().await;
        let ann = w.admin(&d.password, "ann").await;
        let bob = w.admin(&d.password, "bob").await;
        w.report(&ann, &both());
        let other = w.twin(Some(d.clone()));
        std::thread::scope(|s| {
            s.spawn(|| other.s.withdraw(ANN_AD).unwrap());
            s.spawn(|| w.try_report(&bob, &both()).unwrap());
            s.spawn(|| w.try_report(&ann, &both()).map(|_| ()));
        });
        if w.state(&NEXT) != Some(KeyState::Accepted) {
            assert!(!w.word_of(&NEXT).contains(&ANN_AD.to_owned()));
        }
    }
}

/// K14: a stolen session, taken right after the sign-in, leaves no key behind.
#[tokio::test]
async fn k14_a_key_needs_a_code_in_the_call() {
    let (w, d, _) = ready().await;
    let (ann, secret) = w.with_password(Realm::Directory, "ann", &d.password).await;
    w.make_admin(&ann);
    assert!(ann.session.step_up_until.is_some());
    let evil = Signer::new("evil-key");
    let (all, text) = (vec![w.fingerprint(&evil)], list(&[&evil]));
    let token = ann.token.expose();
    let accept = |code: &str| at_once(w.s.oidc_accept_keys(token, code, &all, Some(&text), ip(1)));
    let remove = |code: &str| {
        let main = w.fingerprint(&MAIN);
        w.s.oidc_remove_key(token, code, &main, ip(1))
    };
    let used = code_for_tests(&secret, w.clock.now_ms()).unwrap();
    assert_eq!(why(accept(&used)), Some(Refusal::TotpReplayed));
    assert_eq!(why(remove(&used)), Some(Refusal::TotpReplayed));
    for code in ["", "000000"] {
        // After a few wrong codes the next try has to wait.
        w.clock.advance(60_000);
        assert_eq!(why(accept(code)), Some(Refusal::BadTotp));
        w.clock.advance(60_000);
        assert_eq!(why(remove(code)), Some(Refusal::BadTotp));
    }
    // These calls are no faster way to guess.
    assert!(matches!(accept("000000"), Err(AuthError::Throttled { .. })));
    assert!(matches!(remove("000000"), Err(AuthError::Throttled { .. })));
    assert_eq!(w.state(&evil), None);
    assert_eq!(w.state(&MAIN), Some(KeyState::Accepted));
    w.clock.advance(10 * 60_000);
    assert_eq!(accept(&w.code_for(&ann)).unwrap().len(), 1);
    // The code of one call is not good for the next.
    let used = code_for_tests(&secret, w.clock.now_ms()).unwrap();
    assert_eq!(why(remove(&used)), Some(Refusal::TotpReplayed));
    assert!(remove(&w.code_for(&ann)).unwrap());
    // Whoever may not do this at all does not lose a code.
    let (bob, secret) = w.with_password(Realm::Directory, "bob", &d.password).await;
    let (token, code) = (bob.token.expose(), w.code(&secret));
    let r = at_once(w.s.oidc_accept_keys(token, &code, &all, None, ip(1)));
    assert_eq!(why(r), Some(Refusal::NotAdministrator));
    assert!(w.s.step_up_totp(token, &code, ip(1)).is_ok());
}

/// K14 and K11: the session says administrator, the directory does not any more.
#[tokio::test]
async fn k14_accepting_looks_at_the_person_of_now() {
    let (w, d, root) = ready().await;
    let ann = w.admin(&d.password, "ann").await;
    let next = [w.fingerprint(&NEXT)];
    let text = both();
    d.change("ann", |a| a.closed = Some(Refusal::AccountDisabled));
    let r = w.try_accept(&ann, &next, Some(&text));
    assert_eq!(why(r), Some(Refusal::AccountDisabled));
    d.change("ann", |a| a.closed = None);
    // Ended while the directory is asked.
    let other = w.twin(None);
    *d.meanwhile.lock().unwrap() = Some(Box::new(move |_| other.s.withdraw(ANN_AD).unwrap()));
    assert!(w.try_accept(&ann, &next, Some(&text)).is_err());
    assert_eq!(w.state(&NEXT), None);
    assert_eq!(w.accept(&root, &[&NEXT]).len(), 1);
}

/// K15: what rests on a key goes with it, whoever takes it away.
#[tokio::test]
async fn k15_a_key_removed_by_reports_leaves_nothing() {
    let (w, d, root) = ready().await;
    w.accept(&root, &[&NEXT]);
    let third = Signer::new("third-key");
    let on_main = w.link(ANN, "ann", &d.password).await;
    let on_main = w.with_totp(on_main).await;
    w.make_admin(&on_main);
    w.report(&on_main, &list(&[&MAIN, &NEXT, &third]));
    let on_next = w.session(&NEXT, ANN).await;
    let ticket = w.ticket(BOB).await;
    w.rename(DORA, "somebody@corp.test");
    w.ask_link(DORA, "dora", &d.password).await;
    let waiting = || w.s.oidc_link_requests(root.token.expose()).unwrap().len();
    assert_eq!((waiting(), w.word_of(&third).len()), (1, 1));
    let bob = w.admin(&d.password, "bob").await;
    let carl = w.admin(&d.password, "carl").await;
    let only = list(&[&NEXT, &third]);
    w.report(&bob, &only);
    let sessions = w.s.sessions();
    assert!(sessions.check(on_main.token.expose(), true).is_ok());
    assert_eq!(w.report(&carl, &only).removed.len(), 1);
    let ended = why(sessions.check(on_main.token.expose(), true));
    assert_eq!(ended, Some(Refusal::SessionInvalid));
    assert!(sessions.check(on_next.token.expose(), true).is_ok());
    let r = w.begin(&ticket, "bob", &d.password, 1).await;
    assert_eq!(why(r), Some(Refusal::TicketInvalid));
    assert_eq!(waiting(), 0);
    let of_ann = format!("oidc:{TENANT}|{ANN}");
    assert!(!w.word_of(&third).contains(&of_ann));
}

/// K16: made-up key ids do not hide the new key of Microsoft.
#[tokio::test]
async fn k16_every_unknown_key_id_is_told() {
    let (w, _, _) = ready().await;
    let come = async |kid: &str| {
        let round = w.start();
        let header = json!({"typ": "JWT", "alg": "RS256", "kid": kid});
        let token = MAIN.token_with(&header, &w.claims(ANN, &round));
        let r = w.finish(&round, &token).await;
        assert_eq!(why(r), Some(Refusal::OidcKeyUnknown));
    };
    let told = || {
        let one = w.alerts.count("signing_key_unknown");
        (one, w.alerts.count("signing_keys_unknown"))
    };
    for _ in 0..3 {
        come("made-up").await;
        come(&NEXT.kid).await;
    }
    assert_eq!(told(), (2, 0));
    for n in 0..100 {
        come(&format!("made-up-{n}")).await;
    }
    assert_eq!(told(), (50, 1));
    w.clock.advance(10 * 60_000);
    come(&NEXT.kid).await;
    assert_eq!(told(), (51, 1));
}

/// K17: the crate checks the role itself.
#[tokio::test]
async fn k17_only_administrators_see_the_keys() {
    let (w, d, root) = ready().await;
    let (bob, _) = w.with_password(Realm::Directory, "bob", &d.password).await;
    let machines = Machines::new(w.store.clone(), w.clock.clone());
    let (_, given) = machines
        .create(&MachineInput {
            name: "ERP".into(),
            allowed_cidrs: vec!["10.0.0.0/8".into()],
            cert_fingerprints: vec![],
            token_ttl_secs: 900,
        })
        .unwrap();
    let secret = Secret::from(given.secret_id.as_str());
    let who = machines.check_secret(&given.role_id, &secret, ip(9));
    let erp = w.s.sessions().open_machine(&who.unwrap()).unwrap();
    w.make_admin(&erp);
    let no = Refusal::NotAdministrator;
    for (token, expected) in [
        (bob.token.expose(), no),
        (erp.token.expose(), no),
        ("nothing", Refusal::SessionInvalid),
    ] {
        let expected = Some(expected);
        assert_eq!(why(w.s.oidc_keys(token)), expected);
        assert_eq!(why(w.s.oidc_read_keys(token, &both())), expected);
        assert_eq!(why(w.s.oidc_link_requests(token)), expected);
        assert_eq!(why(w.s.oidc_refuse_link(token, "a", "b")), expected);
    }
    let token = root.token.expose();
    assert_eq!(w.s.oidc_keys(token).unwrap().len(), 1);
    assert_eq!(w.s.oidc_read_keys(token, &both()).unwrap().len(), 2);
}
