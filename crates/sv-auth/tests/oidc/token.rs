//! What the server thinks of an ID token: O5 to O9.
use super::*;
use serde_json::{Value, json};
use sv_auth::signin::OidcOutcome;

/// Refusal of one changed token of a new round.
async fn changed(w: &World, change: impl FnOnce(&mut Value)) -> Option<Refusal> {
    why(w.come_as(&MAIN, ANN, change).await)
}

#[tokio::test]
async fn o5_only_rs256_counts() {
    let (w, _) = World::ready(None, T0).await;
    for alg in ["none", "None", "HS256", "RS384", "PS256", "", "rs256"] {
        let round = w.start();
        let header = json!({"typ": "JWT", "alg": alg, "kid": MAIN.kid});
        let token = MAIN.token_with(&header, &w.claims(ANN, &round));
        let r = w.finish(&round, &token).await;
        assert_eq!(why(r), Some(Refusal::OidcAlgorithm), "{alg}");
    }
    let round = w.start();
    let header = json!({"alg": "RS256", "kid": MAIN.kid, "crit": ["exp"], "exp": 1});
    let token = MAIN.token_with(&header, &w.claims(ANN, &round));
    let r = w.finish(&round, &token).await;
    assert_eq!(why(r), Some(Refusal::OidcAlgorithm));
    // A key that the token brings along is not looked at, whatever name it has.
    for (kid, expected) in [
        ("main-key", Refusal::OidcSignature),
        ("next-key", Refusal::OidcKeyUnknown),
    ] {
        let round = w.start();
        let header = json!({"alg": "RS256", "kid": kid, "jwk": NEXT.jwk(),
            "jku": "https://keys.example.test/", "x5u": "https://keys.example.test/"});
        let token = NEXT.token_with(&header, &w.claims(ANN, &round));
        assert_eq!(why(w.finish(&round, &token).await), Some(expected));
    }
}

#[tokio::test]
async fn o6_a_changed_token_is_worth_nothing() {
    let (w, _) = World::ready(None, T0).await;
    let bad = Some(Refusal::OidcMalformed);
    // The claims of bob with the signature of ann, one bit of the signature, no signature.
    let round = w.start();
    let token = MAIN.token(&w.claims(ANN, &round));
    let parts: Vec<_> = token.split('.').collect();
    let bob = b64(w.claims(BOB, &round).to_string());
    let swapped = format!("{}.{bob}.{}", parts[0], parts[2]);
    let r = w.finish(&round, &swapped).await;
    assert_eq!(why(r), Some(Refusal::OidcSignature));
    let round = w.start();
    let header = b64(json!({"alg": "RS256", "kid": MAIN.kid}).to_string());
    let claims = b64(w.claims(ANN, &round).to_string());
    let r = w.finish(&round, &format!("{header}.{claims}.")).await;
    assert_eq!(why(r), Some(Refusal::OidcSignature));
    // Forms that are no token.
    type Change = fn(String) -> String;
    let forms: [Change; 7] = [
        |t| format!("{t}.x"),
        |t| format!("{t}="),
        |t| format!(" {t}"),
        |t| t.replacen('.', "", 1),
        |t| format!(".{t}"),
        |_| String::new(),
        |_| "a.b.c".into(),
    ];
    for (n, form) in forms.iter().enumerate() {
        let round = w.start();
        let token = MAIN.token(&w.claims(ANN, &round));
        assert_eq!(why(w.finish(&round, &form(token)).await), bad, "{n}");
    }
    let round = w.start();
    let mut claims = w.claims(ANN, &round);
    claims["more"] = "x".repeat(40_000).into();
    assert_eq!(why(w.finish(&round, &MAIN.token(&claims)).await), bad);
    // Signed, but no claims, or one of them twice.
    let round = w.start();
    let header = json!({"alg": "RS256", "kid": MAIN.kid}).to_string();
    let twice = w.claims(ANN, &round).to_string();
    let twice = twice.replacen('{', &format!("{{\"oid\":\"{BOB}\","), 1);
    let r = w.finish(&round, &MAIN.token_of(&header, &twice)).await;
    assert_eq!(why(r), bad);
    let round = w.start();
    let r = w.finish(&round, &MAIN.token_of(&header, "[]")).await;
    assert_eq!(why(r), bad);
    // A key id is a name, not a text for the alert.
    let round = w.start();
    let header = json!({"alg": "RS256", "kid": "main key\n<b>"});
    let token = MAIN.token_with(&header, &w.claims(ANN, &round));
    assert_eq!(why(w.finish(&round, &token).await), bad);
}

#[tokio::test]
async fn o7_a_token_for_somebody_else_is_refused() {
    let (w, _) = World::ready(None, T0).await;
    const OTHER: &str = "99999999-2222-4333-8444-555555555555";
    let issuer = |t: &str| format!("https://login.microsoftonline.com/{t}/v2.0");
    let cases: Vec<(&str, Value, Refusal)> = vec![
        ("aud", OTHER.into(), Refusal::OidcAudience),
        ("aud", "".into(), Refusal::OidcAudience),
        ("aud", json!([CLIENT, OTHER]), Refusal::OidcMalformed),
        ("aud", json!([CLIENT]), Refusal::OidcMalformed),
        ("tid", OTHER.into(), Refusal::OidcIssuer),
        ("iss", issuer(OTHER).into(), Refusal::OidcIssuer),
        ("iss", issuer("common").into(), Refusal::OidcIssuer),
        ("iss", issuer("{tenantid}").into(), Refusal::OidcIssuer),
        (
            "iss",
            format!("https://sts.windows.net/{TENANT}/").into(),
            Refusal::OidcIssuer,
        ),
        ("ver", "1.0".into(), Refusal::OidcVersion),
        ("ver", json!(2.0), Refusal::OidcMalformed),
        ("oid", "ann@example.test".into(), Refusal::OidcMalformed),
        (
            "oid",
            uuid::Uuid::nil().to_string().into(),
            Refusal::OidcMalformed,
        ),
        ("roles", json!(["a\nb"]), Refusal::OidcMalformed),
    ];
    for (name, value, expected) in cases {
        let text = format!("{name}={value}");
        assert_eq!(
            changed(&w, |c| c[name] = value).await,
            Some(expected),
            "{text}"
        );
    }
    let r = changed(&w, |c| {
        c["tid"] = OTHER.into();
        c["iss"] = issuer(OTHER).into();
    });
    assert_eq!(r.await, Some(Refusal::OidcIssuer));
    for name in ["aud", "iss", "tid", "oid", "ver", "exp", "nbf", "iat"] {
        let r = changed(&w, |c| {
            c.as_object_mut().unwrap().remove(name);
        });
        assert_eq!(r.await, Some(Refusal::OidcMalformed), "{name}");
    }
}

#[tokio::test]
async fn o8_the_times_must_fit() {
    let (w, _) = World::ready(None, T0).await;
    let now = || sv_auth::Clock::now_ms(&*w.clock) / 1000;
    let cases = [
        ("exp", -120, Some(Refusal::OidcExpired)),
        ("exp", -119, None),
        ("nbf", 121, Some(Refusal::OidcNotYetValid)),
        ("nbf", 120, None),
        ("iat", 121, Some(Refusal::OidcNotYetValid)),
        ("iat", 120, None),
        // Dated back by five minutes, and two minutes for the clock.
        ("iat", -420, None),
        ("iat", -421, Some(Refusal::OidcExpired)),
    ];
    for (name, seconds, expected) in cases {
        let r = changed(&w, |c| c[name] = (now() + seconds).into()).await;
        assert_eq!(r, expected, "{name} {seconds}");
    }
    for name in ["exp", "iat"] {
        let r = changed(&w, |c| c[name] = i64::MIN.into()).await;
        assert_eq!(r, Some(Refusal::OidcExpired), "{name}");
    }
    let r = changed(&w, |c| c["nbf"] = i64::MAX.into()).await;
    assert_eq!(r, Some(Refusal::OidcNotYetValid));
}

#[tokio::test]
async fn o9_a_token_works_once_and_for_its_request() {
    let (w, _) = World::ready(None, T0).await;
    let nonce = Some(Refusal::OidcNonce);
    let without = |c: &mut Value| {
        c.as_object_mut().unwrap().remove("nonce");
    };
    assert_eq!(changed(&w, without).await, nonce);
    assert_eq!(changed(&w, |c| c["nonce"] = "".into()).await, nonce);
    // The token of one request in another one of the same browser.
    let first = w.start();
    let second = w.start_to(Some(&first.browser), None);
    assert_eq!(first.browser, second.browser);
    let token = MAIN.token(&w.claims(ANN, &first));
    assert_eq!(why(w.finish(&second, &token).await), nonce);
    assert!(w.finish(&first, &token).await.is_ok());
    let again = w.finish(&first, &token).await;
    assert_eq!(why(again), Some(Refusal::OidcRequestUnknown));
    // Two posts at the same moment.
    let service = w.service();
    let round = w.start();
    let token = MAIN.token(&w.claims(ANN, &round));
    let good = std::thread::scope(|s| {
        let all: Vec<_> = (0..16)
            .map(|_| s.spawn(|| service.finish(&round.state, &token, &round.browser).is_ok()))
            .collect();
        all.into_iter()
            .filter(|_| true)
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count()
    });
    assert_eq!(good, 1);
}

/// O4.
#[tokio::test]
async fn o4_a_good_token_signs_in() {
    let (w, _) = World::ready(None, T0).await;
    let round = w.start_to(None, Some("/secrets?folder=a#b"));
    let token = MAIN.token(&w.claims(ANN, &round));
    let done = w.finish(&round, &token).await.unwrap();
    let OidcOutcome::SignedIn {
        session,
        return_path,
    } = done
    else {
        panic!("no session")
    };
    assert_eq!(return_path, "/secrets?folder=a#b");
    let who = &session.session.principal;
    assert_eq!(who.id, format!("oidc:{TENANT}|{ANN}"));
    assert_eq!(
        (who.login.as_str(), who.display.as_str()),
        ("ann@example.test", "Ann Example")
    );
    assert_eq!(who.microsoft.as_ref().unwrap().key, w.fingerprint(&MAIN));
    assert!(session.session.step_up_until.is_none() && session.session.enrol_until.is_none());
}
