//! The round trip to Microsoft and back: O1 to O3, O10 to O14, P11.
use super::*;
use std::collections::HashMap;
use sv_auth::oidc::{AccountChoice, MICROSOFT, OidcService, OidcSettings, OidcStart, explain};
use sv_auth::signin::OidcOutcome;

fn refused(change: impl FnOnce(&mut OidcSettings)) -> bool {
    let w = World::new(None, T0);
    let mut s = settings();
    change(&mut s);
    let (store, clock) = (w.store.clone(), w.clock.clone());
    let r = OidcService::new(&s, store, clock, w.admins.clone(), w.alerts.clone());
    matches!(r, Err(AuthError::Config(_)))
}

fn begin(w: &World, account: AccountChoice) -> Result<OidcStart, AuthError> {
    w.s.oidc_start(ip(1), None, None, account)
}

#[test]
fn o1_settings_are_checked() {
    assert!(!refused(|_| {}));
    for bad in [
        "",
        "common",
        "organizations",
        "consumers",
        "example.test",
        "00000000-0000-0000-0000-000000000000",
    ] {
        assert!(refused(|s| s.tenant_id = bad.into()), "{bad}");
        assert!(refused(|s| s.client_id = bad.into()), "{bad}");
    }
    for bad in [
        "",
        "http://vault.example.test/signin/microsoft",
        "https://vault.example.test/signin/microsoft/",
        "https://vault.example.test/signin/microsoft?x=1",
        "https://vault.example.test/signin/microsoft#x",
        "https://vault.example.test/",
        "https://user@vault.example.test/signin/microsoft",
        "https://VAULT.example.test/signin/microsoft",
        "/signin/microsoft",
    ] {
        assert!(refused(|s| s.redirect_uri = bad.into()), "{bad}");
    }
    let pair = |a: &str, b: &str| vec![[a.into(), b.into()]];
    assert!(!refused(
        |s| s.equal_suffixes = pair("corp.test", "example.test")
    ));
    assert!(refused(|s| s.equal_suffixes = pair("corp.test", "")));
}

/// P24. Whoever is signed in at Microsoft gets in without a question, unless the person wants to choose.
#[test]
fn p24_another_account_only_when_asked_for() {
    let w = World::new(None, T0);
    let query = |account| {
        let start = begin(&w, account).unwrap();
        let url = url::Url::parse(start.redirect_url.expose()).unwrap();
        let all: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(all.len(), url.query_pairs().count());
        all
    };
    assert!(!query(AccountChoice::SignedIn).contains_key("prompt"));
    assert!(!query(AccountChoice::default()).contains_key("prompt"));
    let asked = query(AccountChoice::Ask);
    assert_eq!(
        (asked["prompt"].as_str(), asked.len()),
        ("select_account", 10)
    );
}

#[test]
fn o2_the_browser_is_sent_to_the_own_tenant() {
    let w = World::new(None, T0);
    let start = begin(&w, AccountChoice::SignedIn).unwrap();
    let url = url::Url::parse(start.redirect_url.expose()).unwrap();
    let place = format!("{MICROSOFT}/{TENANT}/oauth2/v2.0/authorize?");
    assert!(url.as_str().starts_with(&place));
    let all: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(url.query_pairs().count(), 9);
    for (name, value) in [
        ("client_id", CLIENT),
        ("response_type", "code"),
        ("response_mode", "fragment"),
        ("redirect_uri", PAGE),
        ("scope", "openid profile"),
        ("code_challenge_method", "S256"),
    ] {
        assert_eq!(all[name], value, "{name}");
    }
    let given =
        w.s.oidc_exchange(&all["state"], start.browser.expose())
            .unwrap();
    let verifier = given.code_verifier.expose();
    assert_eq!(
        b64(sv_auth::crypto::sha256(verifier.as_bytes())),
        all["code_challenge"]
    );
    assert!(!url.as_str().contains(verifier));
    assert_eq!(
        given.token_url,
        format!("{MICROSOFT}/{TENANT}/oauth2/v2.0/token")
    );
    assert_eq!(
        (given.client_id.as_str(), given.redirect_uri.as_str()),
        (CLIENT, PAGE)
    );
    let secrets = [
        verifier,
        &all["state"],
        &all["nonce"],
        start.browser.expose(),
    ];
    let shown = format!("{start:?} {given:?}");
    assert!(secrets.iter().all(|s| s.len() == 43 && !shown.contains(s)));
    let cookie = start.set_cookie();
    let text = cookie.expose();
    assert!(text.starts_with("__Host-sv-oidc="), "{cookie:?}");
    for part in [
        "; Path=/;",
        "; Secure;",
        "; HttpOnly;",
        "SameSite=Lax",
        "Max-Age=600",
    ] {
        assert!(text.contains(part), "{part}");
    }
    assert!(!text.contains("Domain"));
    let keys = format!("{MICROSOFT}/{TENANT}/discovery/v2.0/keys?appid={CLIENT}");
    assert_eq!(w.service().keys_url(), keys);
}

/// O3 and O10.
#[tokio::test]
async fn o10_an_answer_belongs_to_the_browser_that_asked() {
    let (w, _) = World::ready(None, T0).await;
    let (mine, theirs) = (w.start(), w.start());
    assert_ne!(mine.browser, theirs.browser);
    let other = Some(Refusal::OidcBrowserMismatch);
    let token = MAIN.token(&w.claims(ANN, &mine));
    for browser in ["", "x", theirs.browser.as_str()] {
        assert_eq!(why(w.s.oidc_exchange(&mine.state, browser)), other);
        assert_eq!(
            why(w
                .s
                .oidc_finish(&mine.state, &token, browser)
                .await
                .map_err(|r| r.error)),
            other
        );
        let e = w.s.oidc_failed(&mine.state, browser, "access_denied", "");
        assert_eq!(e.refusal(), other);
    }
    let unknown = Some(Refusal::OidcRequestUnknown);
    for state in ["", "x", mine.nonce.as_str(), mine.browser.as_str()] {
        assert_eq!(why(w.s.oidc_exchange(state, &mine.browser)), unknown);
        assert_eq!(
            why(w
                .s
                .oidc_finish(state, &token, &mine.browser)
                .await
                .map_err(|r| r.error)),
            unknown
        );
    }
    // The owner still gets in; the page may ask twice, for example after a reload.
    for _ in 0..2 {
        assert!(w.s.oidc_exchange(&mine.state, &mine.browser).is_ok());
    }
    assert!(w.finish(&mine, &token).await.is_ok());
    assert_eq!(why(w.s.oidc_exchange(&mine.state, &mine.browser)), unknown);
    // Two tabs of one browser with their states swapped.
    let (one, two) = (w.start(), w.start());
    let two = Round {
        browser: one.browser.clone(),
        ..w.start_to(Some(&one.browser), Some(&two.state))
    };
    let (a, b) = (w.claims(ANN, &one), w.claims(ANN, &two));
    let nonce = Some(Refusal::OidcNonce);
    assert_eq!(why(w.finish(&two, &MAIN.token(&a)).await), nonce);
    assert_eq!(why(w.finish(&one, &MAIN.token(&b)).await), nonce);
    // Too late.
    let late = w.start();
    w.clock.advance(10 * 60_000);
    let token = MAIN.token(&w.claims(ANN, &late));
    assert_eq!(why(w.finish(&late, &token).await), unknown);
    assert_eq!(why(w.s.oidc_exchange(&late.state, &late.browser)), unknown);
}

#[tokio::test]
async fn o11_a_name_is_not_a_person() {
    let d = Directory::new();
    let (w, _) = World::ready(Some(d.clone()), T0).await;
    let ann = w.link(ANN, "ann", &d.password).await;
    let same_name = w.come(BOB).await.unwrap();
    let OidcOutcome::LinkNeeded { principal, .. } = same_name else {
        panic!("signed in through a name")
    };
    assert_ne!(principal.person, ann.session.principal.person);
    // And ann with another name is still ann.
    let r = w.come_as(&MAIN, ANN, |c| {
        c["preferred_username"] = "eve@example.test".into()
    });
    let Ok(OidcOutcome::SignedIn { session, .. }) = r.await else {
        panic!("not signed in")
    };
    assert_eq!(session.session.principal.login, "ann@corp.test");
}

#[tokio::test]
async fn o12_the_return_path_stays_here() {
    let (w, _) = World::ready(None, T0).await;
    let long = format!("/{}", "a".repeat(512));
    for (asked, expected) in [
        ("/", "/"),
        ("/secrets/a%2Fb?x=1#y", "/secrets/a%2Fb?x=1#y"),
        ("//evil.test", "/"),
        ("///evil.test", "/"),
        ("/\\evil.test", "/"),
        ("/\t/evil.test", "/"),
        ("/.//evil.test", "/"),
        ("/../audit", "/"),
        ("/a/..//evil.test", "/"),
        ("https://evil.test", "/"),
        ("javascript:alert(1)", "/"),
        ("evil.test", "/"),
        ("/a\r\nSet-Cookie: x=y", "/"),
        ("", "/"),
        (&long, "/"),
    ] {
        let round = w.start_to(None, Some(asked));
        let token = MAIN.token(&w.claims(ANN, &round));
        let done = w.finish(&round, &token).await.unwrap();
        let OidcOutcome::SignedIn { return_path, .. } = done else {
            panic!("no session")
        };
        assert_eq!(return_path, expected, "{asked:?}");
    }
}

#[tokio::test]
async fn o13_errors_of_microsoft_in_our_own_words() {
    let w = World::new(None, T0);
    let evil = "AADSTS1 <script>call 0900 now</script>";
    for (error, description, expected) in [
        (
            "access_denied",
            "AADSTS65004: User declined",
            Refusal::OidcDeclined,
        ),
        ("access_denied", "", Refusal::OidcDeclined),
        (
            "invalid_grant",
            "AADSTS65001: not consented",
            Refusal::OidcConsentMissing,
        ),
        (
            "access_denied",
            "AADSTS90094: admin",
            Refusal::OidcConsentMissing,
        ),
        ("consent_required", "", Refusal::OidcConsentMissing),
        (
            "interaction_required",
            "AADSTS50105: not assigned",
            Refusal::OidcNotAssigned,
        ),
        (
            "invalid_client",
            "AADSTS7000218: secret",
            Refusal::OidcRedirectAddress,
        ),
        (
            "invalid_request",
            "AADSTS9002326: cross-origin",
            Refusal::OidcRedirectAddress,
        ),
        (
            "unauthorized_client",
            "AADSTS700016: no app",
            Refusal::OidcApplicationUnknown,
        ),
        ("server_error", "", Refusal::OidcOther),
        ("", "", Refusal::OidcOther),
        (evil, evil, Refusal::OidcOther),
        ("x", "AADSTS99999999999999999999", Refusal::OidcOther),
    ] {
        let round = w.start();
        let e =
            w.s.oidc_failed(&round.state, &round.browser, error, description);
        assert_eq!(e.refusal(), Some(expected), "{error} {description}");
        assert_eq!(e.public_code(), expected.code());
        let text = explain(expected).unwrap();
        assert!(text.ends_with('.') && !text.contains("AADSTS") && !text.contains("  "));
        assert!(!format!("{e} {e:?}").contains("script"));
        // The request is over.
        let r = w.s.oidc_exchange(&round.state, &round.browser);
        assert_eq!(why(r), Some(Refusal::OidcRequestUnknown));
    }
    assert!(explain(Refusal::OidcSignature).is_none(), "says too much");
    assert!(
        explain(Refusal::OidcKeyUnknown)
            .unwrap()
            .contains("directory account")
    );
}

#[test]
fn o14_starts_are_limited() {
    let w = World::new(None, T0);
    for _ in 0..1000 {
        begin(&w, AccountChoice::SignedIn).unwrap();
    }
    let r = begin(&w, AccountChoice::SignedIn);
    assert!(matches!(r, Err(AuthError::Throttled { .. })));
    let ask = AccountChoice::Ask;
    assert!(w.s.oidc_start(ip(2), None, None, ask).is_ok());
}

/// P11, the part with OIDC alone; tests/saml/flow.rs has both together.
#[tokio::test]
async fn p11_keys_can_be_prepared_while_it_is_off() {
    let store = Arc::new(sv_auth::MemoryStore::default());
    let off = OidcSettings {
        enabled: false,
        ..settings()
    };
    let w = World::on(store.clone(), None, T0, &off);
    let root = w.root("root").await;
    assert_eq!(w.accept(&root, &[&MAIN]).len(), 1);
    let config = |r: Result<(), AuthError>| matches!(r, Err(AuthError::Config(_)));
    assert!(config(begin(&w, AccountChoice::Ask).map(|_| ())));
    assert!(config(w.s.oidc_exchange("x", "x").map(|_| ())));
    assert!(config(
        w.s.oidc_finish("x", "x", "x")
            .await
            .map(|_| ())
            .map_err(|r| r.error)
    ));
    assert!(config(Err(w.s.oidc_failed("x", "x", "x", "x"))));
    let on = World::on(store, None, T0 + 60_000, &settings());
    assert!(on.come(ANN).await.is_ok());
}
