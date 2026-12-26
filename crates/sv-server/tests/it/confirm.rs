//! Confirmations and second factors: what a step-up is good for, the clock of the identity provider, two codes in a row.
use crate::auth::{saml_server, to_idp};
use crate::idp::Idp;
use crate::people::{Person, cookie};
use crate::support::{Client, OWNER, PASSWORD, Server};
use hyper::Method;
use serde_json::{Value, json};
use sv_core::{AuditEvent, Context};
use sv_types::{Outcome, SamlSettings, SsoSettings};

const ACS: &str = "/api/v1/auth/saml/acs";
const STEP_UP: &str = "/api/v1/auth/saml/step-up";
const ENROL: &str = "/api/v1/auth/totp/enrol";
const TOTP: &str = "/api/v1/auth/totp";
const ME: &str = "/api/v1/auth/me";

/// Posts the answer of the identity provider and gives the address of the page and the new cookie.
async fn post_answer(s: &Server, browser: &str, form: String) -> (String, String) {
    let r = s
        .client()
        .with("content-type", "application/x-www-form-urlencoded")
        .with("cookie", browser)
        .send(Method::POST, ACS, form)
        .await
        .is(303);
    let new = if r.header("set-cookie").is_empty() {
        String::new()
    } else {
        cookie(&r)
    };
    (r.header("location").to_owned(), new)
}

/// A person who signed in through the identity provider six minutes ago.
async fn signed_in(s: &Server, idp: &Idp) -> Client {
    let (to, browser) = to_idp(&s.client(), "/api/v1/auth/saml/start").await;
    let form = idp.form(&to, "11111111-aaaa", &[], s.now());
    let (page, session) = post_answer(s, &browser, form).await;
    assert_eq!(page, "/");
    let c = s.client().with("cookie", &session);
    let me = c.get(ME).await.is(200).json();
    s.clock.advance(6 * 60_000);
    c.with("x-csrf-token", me["csrf"].as_str().unwrap())
}

/// Confirms for a purpose; the identity provider says that it asked the person `late` ms ago. Gives the page.
async fn confirm(s: &Server, idp: &Idp, c: &Client, purpose: &str, late: i64) -> String {
    let r = c
        .post(STEP_UP, &json!({ "purpose": purpose }))
        .await
        .is(200);
    let url = r.json()["url"].as_str().unwrap().to_owned();
    let form = idp.form(&url, "11111111-aaaa", &[], s.now() - late);
    post_answer(s, &cookie(&r), form).await.0
}

fn save(s: &Server, settings: &SamlSettings) {
    let event = AuditEvent::new("settings.saml", Outcome::Success);
    let (vault, ctx) = (&s.app().vault, Context::system("test"));
    sv_server::settings::put(vault, &ctx, "saml", settings, event).unwrap();
    s.app().reload_auth().unwrap();
}

#[tokio::test]
async fn a_confirmation_is_good_for_its_purpose_only() {
    let (s, idp) = saml_server().await;
    let c = signed_in(&s, &idp).await;
    for bad in [json!({}), json!({ "purpose": "everything" }), Value::Null] {
        c.post(STEP_UP, &bad).await.fails(400, "invalid");
    }
    let enrol = json!({ "ticket": "", "enrol_code": null });
    c.post(ENROL, &enrol).await.fails(403, "step_up_required");

    assert_eq!(confirm(&s, &idp, &c, "critical", 0).await, "/");
    let me = c.get(ME).await.is(200).json();
    assert!(me["step_up_until"].is_i64() && me["enrol_until"].is_null());
    c.post(ENROL, &enrol).await.fails(403, "step_up_required");

    s.clock.advance(6 * 60_000);
    assert_eq!(confirm(&s, &idp, &c, "enrol", 0).await, "/");
    let me = c.get(ME).await.is(200).json();
    assert!(me["step_up_until"].is_null() && me["enrol_until"].is_i64());
    c.post(ENROL, &enrol).await.is(200);
    let purposes: Vec<_> = s
        .audit("auth.step_up")
        .iter()
        .map(|r| r.details["purpose"].clone())
        .collect();
    assert_eq!(purposes, ["enrol", "critical"]);
}

#[tokio::test]
async fn an_old_sign_in_at_the_identity_provider_confirms_nothing() {
    let (s, idp) = saml_server().await;
    let c = signed_in(&s, &idp).await;
    let page = confirm(&s, &idp, &c, "critical", 90_000).await;
    assert_eq!(page, "/?refused=step_up_too_old");
    assert!(c.get(ME).await.is(200).json()["step_up_until"].is_null());
    let records = s.audit("auth.step_up");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].outcome, Outcome::Denied);
    assert_eq!(records[0].details["why"], "step_up_too_old");

    // The setting: up to 120 s, and a wrong one is refused before it is saved.
    let mut settings = idp.settings();
    settings.step_up_tolerance_seconds = 120;
    sv_server::settings::check_saml(&settings).unwrap();
    save(&s, &settings);
    assert_eq!(confirm(&s, &idp, &c, "critical", 90_000).await, "/");
    assert!(c.get(ME).await.is(200).json()["step_up_until"].is_i64());
    settings.step_up_tolerance_seconds = 121;
    assert!(sv_server::settings::check_saml(&settings).is_err());
}

/// Signs in with a start address of the test and gives the page where the person lands, and the session.
async fn land(s: &Server, idp: &Idp, start: &str) -> (String, String) {
    let (to, browser) = to_idp(&s.client(), start).await;
    assert!(to.starts_with("https://idp.example.test/sso?"), "{to}");
    let form = idp.form(&to, "11111111-aaaa", &[], s.now());
    post_answer(s, &browser, form).await
}

#[tokio::test]
async fn a_person_comes_back_to_the_page_asked_for_and_never_to_a_strange_one() {
    let (s, idp) = saml_server().await;
    let start = |page: &str| {
        let page: String = form_urlencoded::byte_serialize(page.as_bytes()).collect();
        format!("/api/v1/auth/saml/start?return={page}")
    };
    let wanted = "/secrets/0193?tab=use";
    let (page, session) = land(&s, &idp, &start(wanted)).await;
    assert_eq!(page, wanted);
    for hostile in [
        "https://evil.example/",
        "//evil.example",
        "/\\evil.example",
        "/\t/evil.example",
        "/%2fevil.example",
        "/..//evil.example",
        "javascript:alert(1)",
        "/x\r\nset-cookie: a=b",
        "/api/v1/auth/saml/start",
    ] {
        assert_eq!(land(&s, &idp, &start(hostile)).await.0, "/", "{hostile}");
    }

    // The page belongs to one state: with two sign-ins under way each one finds its own.
    let (to_a, browser) = to_idp(&s.client(), &start("/audit")).await;
    let same = s.client().with("cookie", &browser);
    let (to_b, _) = to_idp(&same, &start("/people")).await;
    let form = |to: &str| idp.form(to, "11111111-aaaa", &[], s.now());
    assert_eq!(post_answer(&s, &browser, form(&to_b)).await.0, "/people");
    assert_eq!(post_answer(&s, &browser, form(&to_a)).await.0, "/audit");
    // A refused answer goes to the sign-in page, which must not start again by itself.
    let (to, _) = to_idp(&s.client(), &start("/audit")).await;
    let page = post_answer(&s, "a=b", form(&to)).await.0;
    assert_eq!(page, "/?refused=sign_in_refused");

    // A confirmation comes back in the same way.
    let c = s.client().with("cookie", &session);
    let csrf = c.get(ME).await.is(200).json()["csrf"].clone();
    let c = c.with("x-csrf-token", csrf.as_str().unwrap());
    for (asked, lands) in [("/audit", "/audit"), ("//evil.example", "/")] {
        let body = json!({ "purpose": "critical", "return_to": asked });
        let r = c.post(STEP_UP, &body).await.is(200);
        let form = form(r.json()["url"].as_str().unwrap());
        assert_eq!(post_answer(&s, &cookie(&r), form).await.0, lands);
    }
}

#[tokio::test]
async fn automatic_sign_in_is_a_setting_and_is_no_confirmation() {
    let (s, idp) = saml_server().await;
    let methods = async || {
        let r = s.client().get("/api/v1/auth/methods").await.is(200);
        r.json()["auto_sign_in"].clone()
    };
    assert_eq!(methods().await, true);
    let save = |value: &SsoSettings| {
        let event = AuditEvent::new("settings.sso", Outcome::Success);
        let (vault, ctx) = (&s.app().vault, Context::system("test"));
        sv_server::settings::put(vault, &ctx, "sso", value, event).unwrap();
        s.app().reload_auth().unwrap();
    };
    save(&SsoSettings {
        auto_sign_in: false,
    });
    assert_eq!(methods().await, false);
    save(&SsoSettings::default());
    assert_eq!(methods().await, true);

    // The person was signed in at the identity provider since four minutes and typed nothing now.
    let (to, browser) = to_idp(&s.client(), "/api/v1/auth/saml/start").await;
    let form = idp.form(&to, "11111111-aaaa", &[], s.now() - 240_000);
    let (_, session) = post_answer(&s, &browser, form).await;
    let me = s.client().with("cookie", &session).get(ME).await.is(200);
    assert_eq!(me.json()["step_up_until"], Value::Null);

    // Without an identity provider there is nowhere to go to.
    let plain = Server::start().await;
    plain.set_up().await;
    let r = plain.client().get("/api/v1/auth/methods").await.is(200);
    assert_eq!(r.json()["auto_sign_in"], false);
}

#[test]
fn settings_from_before_have_the_usual_tolerance() {
    let mut old = serde_json::to_value(Idp::new().settings()).unwrap();
    old.as_object_mut()
        .unwrap()
        .remove("step_up_tolerance_seconds");
    let read: SamlSettings = serde_json::from_value(old).unwrap();
    assert_eq!(read.step_up_tolerance_seconds, 60);
}

async fn ticket(s: &Server) -> Value {
    s.password("local", OWNER, PASSWORD).await.is(200).json()["ticket"].clone()
}

/// Two codes that the app shows one after the other.
fn pair(p: &Person, s: &Server, ticket: &Value) -> Value {
    let first = p.code(s);
    json!({ "ticket": ticket, "code": first, "next_code": p.code(s) })
}

#[tokio::test]
async fn after_many_wrong_codes_two_in_a_row_let_the_owner_in() {
    let s = Server::start().await;
    let owner = s.owner().await;
    // Somebody has the password and guesses codes.
    let mut mine = ticket(&s).await;
    let mut asked = false;
    for _ in 0..60 {
        let guess = json!({ "ticket": mine, "code": "000000" });
        match s.client().post(TOTP, &guess).await.code().as_str() {
            "two_codes_needed" => {
                asked = true;
                break;
            }
            "bad_code" => {}
            _ => mine = ticket(&s).await,
        }
    }
    assert!(asked);
    for n in 0..52 {
        if n % 4 == 0 {
            mine = ticket(&s).await;
        }
        let guess = json!({ "ticket": mine, "code": "000000", "next_code": "000000" });
        s.client().post(TOTP, &guess).await.fails(401, "bad_code");
    }
    assert!(!s.audit("auth.wrong_codes").is_empty());

    // The right code alone is not looked at, and the ticket stays good for both.
    mine = ticket(&s).await;
    let one = json!({ "ticket": mine, "code": owner.code(&s) });
    let r = s.client().post(TOTP, &one).await;
    r.fails(403, "two_codes_needed");
    let r = s
        .client()
        .post(TOTP, &pair(&owner, &s, &mine))
        .await
        .is(200);
    let me = r.json();
    assert!(me["wrong_codes"].as_u64().unwrap() >= 50, "{me}");
    let last = s.audit("auth.sign_in").remove(0);
    assert_eq!(last.outcome, Outcome::Success);
    assert_eq!(last.details["wrong_codes"], me["wrong_codes"].to_string());

    // Told once. A confirmation takes two codes as well, and an empty second one is none.
    let again = Person::from(&s.client(), &r, owner.totp.clone());
    assert_eq!(again.get(ME).await.is(200).json()["wrong_codes"], 0);
    let two = pair(&owner, &s, &Value::Null);
    let two = json!({ "code": two["code"], "next_code": two["next_code"] });
    again.post("/api/v1/auth/step-up", &two).await.is(200);
    let one = json!({ "code": owner.code(&s), "next_code": " " });
    again.post("/api/v1/auth/step-up", &one).await.is(200);
}
