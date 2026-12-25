//! A SAML answer belongs to the browser that asked, and a fresh sign-in is one from after the request.
use super::flow::*;
use super::*;
use sv_auth::saml::{BROWSER_COOKIE, SamlClock};
use sv_auth::session::StepUpPurpose;
use sv_auth::signin::SamlOutcome;

fn refusal<T>(r: Result<T, AuthError>) -> Option<Refusal> {
    r.err().and_then(|e| e.refusal())
}

/// R1, sign-in: a stranger sends the own answer through the browser of somebody else.
#[test]
fn r1_sign_in_only_in_the_browser_that_asked() {
    let f = flow();
    let start = f.signin.saml_start(ip(), None).unwrap();
    let other = f.signin.saml_start(ip(), None).unwrap();
    let (xml, relay) = f.answer(&start, |_| {});
    for cookie in ["", "x", other.browser.expose()] {
        let r = f.signin.saml_finish(&xml, &relay, cookie);
        assert_eq!(refusal(r), Some(Refusal::SamlBrowserMismatch));
    }
    // Refused before the answer is looked at.
    let r = f.signin.saml_finish("nonsense", &relay, "");
    assert_eq!(refusal(r), Some(Refusal::SamlBrowserMismatch));
    assert_eq!(f.world.store.count(Table::Session).unwrap(), 0);
    // Nothing was used up: the owner gets in, once.
    let own = start.browser.expose();
    assert!(f.signin.saml_finish(&xml, &relay, own).is_ok());
    let r = f.signin.saml_finish(&xml, &relay, own);
    assert_eq!(refusal(r), Some(Refusal::SamlRequestUnknown));
}

/// R1, step-up: somebody with a stolen session cookie sends the address to the victim, whose browser
/// signs in without a question and posts the answer.
#[test]
fn r1_step_up_only_in_the_browser_that_asked() {
    let f = flow();
    let token = f.sign_in().token;
    f.clock.advance(6 * 60_000);
    let start = f
        .signin
        .saml_step_up(token.expose(), StepUpPurpose::Critical, ip(), None)
        .unwrap();
    let (xml, relay) = f.answer(&start, |_| {});
    let r = f.signin.saml_finish(&xml, &relay, "");
    assert_eq!(refusal(r), Some(Refusal::SamlBrowserMismatch));
    assert!(!f.is_fresh(token.expose()));
}

/// R2.
#[test]
fn r2_two_tabs_and_foreign_values() {
    let f = flow();
    let first = f.signin.saml_start(ip(), None).unwrap();
    let cookie = first.browser.expose();
    let second = f.signin.saml_start(ip(), Some(cookie)).unwrap();
    assert_eq!(second.browser.expose(), cookie);
    for start in [&second, &first] {
        let (xml, relay) = f.answer(start, |_| {});
        assert!(f.signin.saml_finish(&xml, &relay, cookie).is_ok());
    }
    let long = "a".repeat(44);
    for odd in [
        "",
        "a",
        "a; Domain=example.test",
        &long,
        &"\u{e9}".repeat(43),
    ] {
        let start = f.signin.saml_start(ip(), Some(odd)).unwrap();
        assert_ne!(start.browser.expose(), odd);
        assert_eq!(start.browser.expose().len(), 43);
    }
}

#[test]
fn the_cookie_is_bound_to_this_host() {
    let f = flow();
    let start = f.signin.saml_start(ip(), None).unwrap();
    let header = start.set_cookie();
    let want = format!(
        "{BROWSER_COOKIE}={}; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=None",
        start.browser.expose()
    );
    assert_eq!(BROWSER_COOKIE, "__Host-sv-saml");
    assert_eq!(header.expose(), want);
    // R26.
    let text = format!("{start:?} {header:?}");
    let url = url::Url::parse(start.redirect_url.expose()).unwrap();
    let relay = url
        .query_pairs()
        .find(|(n, _)| n == "RelayState")
        .unwrap()
        .1;
    assert!(!text.contains(start.browser.expose()) && !text.contains(&*relay));
}

/// R3.
#[test]
fn r3_only_a_sign_in_after_the_request_is_fresh() {
    let f = flow();
    let token = f.sign_in().token;
    f.clock.advance(6 * 60_000);
    let r = f.step_up(token.expose(), |a| a.authn_instant -= 61_000);
    let e = r.unwrap_err();
    assert_eq!(e.refusal(), Some(Refusal::StepUpTooOld));
    assert_eq!(e.public_code(), "step_up_too_old");
    assert_eq!(e.audit_reason(), "step_up_too_old");
    assert!(!f.is_fresh(token.expose()));
    let r = f.step_up(token.expose(), |a| a.authn_instant -= 59_000);
    assert!(matches!(r, Ok(SamlOutcome::SteppedUp { .. })));
    assert!(f.is_fresh(token.expose()));
    // Signed in this morning: good for a session, not for a critical secret.
    let new = f.sign_in_as(|a| a.authn_instant -= 3 * 3_600_000).unwrap();
    assert!(new.session.step_up_until.is_none());
}

/// R37.
#[test]
fn r37_the_tolerance_has_a_limit() {
    let with = |ms| {
        let w = World::new();
        w.saml.with_step_up_tolerance(ms).map(|saml| World {
            clock: w.clock,
            store: w.store,
            saml,
        })
    };
    for bad in [-1, 120_001, i64::MIN, i64::MAX] {
        assert!(matches!(with(bad), Err(AuthError::Config(_))), "{bad}");
        assert!(SamlService::check_step_up_tolerance(bad).is_err());
    }
    let handle = flow().signin.sessions().handle("any");
    for (tolerance, before, good) in [
        (0, 0, true),
        (0, 1_000, false),
        (5_000, 5_000, true),
        (5_000, 6_000, false),
        (120_000, 120_000, true),
        (120_000, 121_000, false),
    ] {
        let w = with(tolerance).unwrap();
        let open = w.open_for(SamlPurpose::StepUp {
            session: handle.clone(),
            purpose: StepUpPurpose::Critical,
        });
        let mut a = Answer::new(&open.id, T0);
        a.authn_instant = T0 - before;
        let r = w.finish(&a.xml(&MAIN), &open);
        assert_eq!(r.is_ok(), good, "{tolerance} {before}");
    }
}

/// R38: also for a refused step-up, where the administrator needs it most.
#[test]
fn r38_the_measured_clock_reaches_the_caller() {
    for ahead in [-90_000, 0, 30_000] {
        let f = flow();
        let token = f.sign_in().token;
        let move_clock = |a: &mut Answer| {
            a.issued += ahead;
            a.authn_instant += ahead;
        };
        let want = SamlClock {
            idp_ahead_ms: ahead,
            signed_in_after_ms: ahead,
        };
        match f.step_up(token.expose(), move_clock) {
            Ok(SamlOutcome::SteppedUp { clock, .. }) if ahead >= -60_000 => {
                assert_eq!(clock, want);
            }
            Err(AuthError::StepUpTooOld { clock }) if ahead < -60_000 => assert_eq!(clock, want),
            other => panic!("{ahead}: {other:?}"),
        }
    }
}

/// R25: a whole office comes from one address, and nobody outside can stop the step-ups inside.
#[test]
fn r25_starts_are_limited_apart() {
    let f = flow();
    let token = f.sign_in().token;
    let start = |ip: &str| f.signin.saml_start(ip.parse().unwrap(), None);
    let busy = |r: Result<_, AuthError>| matches!(r, Err(AuthError::Throttled { .. }));
    for n in 0..1_000 {
        assert!(start("10.0.0.9").is_ok(), "{n}");
    }
    assert!(busy(start("10.0.0.9")));
    assert!(busy(start("::ffff:10.0.0.9")), "the same address");
    assert!(start("10.0.0.10").is_ok());
    for host in 1..=5 {
        for _ in 0..1_000 {
            assert!(start(&format!("2001:db8:1:2::{host}")).is_ok());
        }
    }
    assert!(busy(start("2001:db8:1:2::6")), "the /64 is full");
    assert!(start("2001:db8:1:3::6").is_ok());
    // Step-ups count for the session, from whatever address.
    let up = |ip: &str| {
        f.signin.saml_step_up(
            token.expose(),
            StepUpPurpose::Critical,
            ip.parse().unwrap(),
            None,
        )
    };
    for _ in 0..30 {
        assert!(up("10.0.0.9").is_ok());
    }
    assert!(busy(up("10.0.0.77")));
    f.clock.advance(10 * 60_000);
    assert!(start("10.0.0.9").is_ok());
}
