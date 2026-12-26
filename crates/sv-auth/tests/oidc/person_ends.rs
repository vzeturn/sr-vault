//! What ends the way through Microsoft, and what the audit gets to know: P26 to P28.
use super::*;
use sv_auth::Clock;
use sv_auth::oidc::OidcSettings;
use sv_auth::signin::Realm;

const ANN_AD: &str = "ldap:corp.test|ann";

async fn linked() -> (World, Arc<Directory>) {
    let d = Directory::new();
    let (w, _) = World::ready(Some(d.clone()), T0).await;
    w.link(ANN, "ann", &d.password).await;
    (w, d)
}

#[tokio::test]
async fn p26_other_settings_close_the_sessions() {
    let other = "99999999-2222-4333-8444-555555555555";
    let base = settings();
    for changed in [
        OidcSettings {
            enabled: false,
            ..base.clone()
        },
        OidcSettings {
            client_id: other.into(),
            ..base.clone()
        },
        OidcSettings {
            tenant_id: other.into(),
            ..base.clone()
        },
    ] {
        let (w, d) = linked().await;
        let through = w.session(&MAIN, ANN).await;
        let (own, _) = w.with_password(Realm::Directory, "ann", &d.password).await;
        w.with_password(Realm::Directory, "bob", &d.password).await;
        let ticket = w.ticket(BOB).await;
        let begun = w.begin(&ticket, "bob", &d.password, 1).await.unwrap();
        let is_open = |w: &World, t: &Secret| w.s.sessions().check(t.expose(), true).is_ok();
        // A restart with the same settings closes nothing.
        let on =
            |s: &OidcSettings| World::on(w.store.clone(), Some(d.clone()), w.clock.now_ms(), s);
        let same = on(&base);
        assert!(is_open(&same, &through.token) && is_open(&same, &own.token));
        let new = on(&changed);
        assert!(!is_open(&new, &through.token) && is_open(&new, &own.token));
        // The instance from before was still answering.
        let late = w.session(&MAIN, ANN).await;
        assert_eq!(new.s.close_unbacked_sessions().unwrap(), 1);
        assert!(!is_open(&new, &late.token) && is_open(&new, &own.token));
        // Neither does a link that was half done.
        let code = w.code_of(&begun.principal.id);
        new.clock.advance(30_000);
        let r = new.s.second_factor(begun.ticket.expose(), &code, ip(1));
        assert!(r.is_err());
        assert_eq!(w.s.people().list().unwrap().len(), 1);
        // Back again: people sign in once more, the closed sessions stay closed.
        let back = on(&base);
        assert!(!is_open(&back, &through.token) && !is_open(&back, &late.token));
        assert!(back.come(ANN).await.is_ok());
    }
}

/// P26: a key stands for one app registration only, also where another one knows the same key.
#[tokio::test]
async fn p26_the_same_key_in_another_registration() {
    let (w, d) = linked().await;
    let changed = OidcSettings {
        client_id: "99999999-2222-4333-8444-555555555555".into(),
        ..settings()
    };
    let new = World::on(w.store.clone(), Some(d), w.clock.now_ms(), &changed);
    let root = new.root("other").await;
    assert_eq!(new.accept(&root, &[&MAIN]).len(), 1);
    // The instance with the old settings was still answering.
    let late = w.session(&MAIN, ANN).await;
    assert_eq!(new.s.close_unbacked_sessions().unwrap(), 1);
    let r = new.s.sessions().check(late.token.expose(), true);
    assert_eq!(why(r), Some(Refusal::SessionInvalid));
}

/// P27: the wait after wrong codes in a Microsoft session is not one of the person with the password.
#[tokio::test]
async fn p27_the_wait_is_counted_apart() {
    let (w, d) = linked().await;
    let new = w.session(&MAIN, ANN).await;
    let code = w.code_of(ANN_AD);
    let step = |code: &str| w.s.step_up_totp(new.token.expose(), code, ip(66));
    for _ in 0..4 {
        let _ = step("000000");
    }
    assert!(matches!(step(&code), Err(AuthError::Throttled { .. })));
    // At the same moment.
    let first = w.s.password(Realm::Directory, "ann", &d.password, ip(1));
    let first = first.await.unwrap();
    let done = w.s.second_factor(first.ticket.expose(), &code, ip(1));
    assert!(done.is_ok());
}

/// P27: whoever has only the Microsoft account of a person can guess codes. That costs the session, and
/// never the way in of the person.
#[tokio::test]
async fn p27_wrong_codes_end_a_microsoft_session() {
    let (w, d) = linked().await;
    let new = w.session(&MAIN, ANN).await;
    // Waits as long as it has to between two guesses, and keeps the session awake.
    let patient = |t: &Secret, call: &dyn Fn(&str) -> Result<(), AuthError>| loop {
        w.clock.advance(60_000);
        let _ = w.s.sessions().check(t.expose(), true);
        match call(t.expose()) {
            Err(AuthError::Throttled { .. }) => {}
            other => break why(other),
        }
    };
    let step = |t: &str| w.s.step_up_totp(t, "000000", ip(66)).map(|_| ());
    let guess = |t: &Secret| patient(t, &step);
    let (bad, over) = (Some(Refusal::BadTotp), Some(Refusal::SessionInvalid));
    for _ in 0..4 {
        assert_eq!(guess(&new.token), bad);
    }
    w.second_code(&new);
    for _ in 0..5 {
        assert_eq!(guess(&new.token), bad);
    }
    assert_eq!(guess(&new.token), over);
    // The same with every call that wants a code.
    let new = w.session(&MAIN, ANN).await;
    w.make_admin(&new);
    let remove = |t: &str| w.s.oidc_remove_key(t, "000000", "x", ip(66)).map(|_| ());
    for _ in 0..5 {
        assert_eq!(patient(&new.token, &remove), bad);
    }
    assert_eq!(guess(&new.token), over);
    // Many sessions.
    let mut wrong = 0;
    let mut session = w.session(&MAIN, ANN).await;
    while w.alerts.count("microsoft_codes_blocked") == 0 {
        match guess(&session.token) {
            r if r == bad => wrong += 1,
            r if r == over => session = w.session(&MAIN, ANN).await,
            r => panic!("{r:?} after {wrong}"),
        }
        assert!(wrong < 60, "never closed");
    }
    // Even with the right code; and the person with the password does not feel anything.
    let new = w.session(&MAIN, ANN).await;
    let step_up = |code: &str| w.s.step_up_totp(new.token.expose(), code, ip(1));
    assert_eq!(
        why(step_up(&w.code_of(ANN_AD))),
        Some(Refusal::FactorBlocked)
    );
    let first = w.s.password(Realm::Directory, "ann", &d.password, ip(1));
    let first = first.await.unwrap();
    assert!(w.second(&first).is_ok());
    assert!(w.s.unblock_factor(ANN_AD).unwrap());
    assert!(step_up(&w.code_of(ANN_AD)).is_ok());
    assert_eq!(w.alerts.count("factor_blocked"), 0);
}

#[tokio::test]
async fn p28_the_audit_knows_who_was_refused() {
    let (w, d) = linked().await;
    let id = format!("oidc:{TENANT}|{ANN}");
    let finish = async |signer: &Signer| {
        let round = w.start();
        let token = signer.token(&w.claims(ANN, &round));
        let r = w.s.oidc_finish(&round.state, &token, &round.browser).await;
        r.unwrap_err()
    };
    // Nothing is proved about who that was.
    let refused = finish(&NEXT).await;
    assert_eq!(refused.error.refusal(), Some(Refusal::OidcKeyUnknown));
    assert_eq!(refused.identity, None);
    d.change("ann", |a| a.closed = Some(Refusal::AccountDisabled));
    let refused = finish(&MAIN).await;
    assert_eq!(refused.error.refusal(), Some(Refusal::AccountDisabled));
    assert_eq!(refused.identity.as_ref(), Some(&id));
    d.change("ann", |a| a.closed = None);
    d.down.store(true, Ordering::SeqCst);
    assert_eq!(finish(&MAIN).await.identity.as_ref(), Some(&id));
    d.down.store(false, Ordering::SeqCst);
    // The same for the link.
    let ticket = w.ticket(BOB).await;
    let of_bob = Some(format!("oidc:{TENANT}|{BOB}"));
    let wrong = random_token().unwrap();
    let link = async |ticket: &str, browser: &str| {
        let r = w.s.oidc_link(ticket, browser, "bob", &wrong, ip(1)).await;
        r.unwrap_err()
    };
    let (t, browser) = (ticket.secret.expose(), &ticket.browser);
    let refused = link(t, browser).await;
    assert_eq!(refused.error.refusal(), Some(Refusal::BadCredentials));
    assert_eq!(refused.identity, of_bob);
    assert_eq!(link(t, "x").await.identity, of_bob);
    assert_eq!(link("x", browser).await.identity, None);
}

/// P28: a link that could not stay is told as undone, and by nobody.
#[tokio::test]
async fn p28_undone_is_told() {
    let d = Directory::new();
    let (w, _) = World::ready(Some(d.clone()), T0).await;
    w.with_password(Realm::Directory, "ann", &d.password).await;
    let ticket = w.ticket(ANN).await;
    let first = w.begin(&ticket, "ann", &d.password, 1).await.unwrap();
    let other = w.twin(Some(d.clone()));
    let run = move || assert!(other.s.reset_factor(ANN_AD).unwrap());
    *w.alerts.1.lock().unwrap() = Some(("persons_linked", Box::new(run)));
    assert!(w.second(&first).is_err());
    let told = w.alerts.0.lock().unwrap().clone();
    let undone = sv_auth::Alert::PersonsUnlinked {
        identity: format!("oidc:{TENANT}|{ANN}"),
        by: None,
    };
    assert_eq!(told.last(), Some(&undone));
}
