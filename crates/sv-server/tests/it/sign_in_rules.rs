//! The setting "sign_in": the cases SR1 to SR9 of docs/tests/sv-server.md.
use crate::idp::{Idp, request_id};
use crate::people::{DIRECTORY_PASSWORD, Person, cookie};
use crate::support::{Client, OWNER, PASSWORD, Reply, Server};
use serde_json::{Value, json};
use sv_auth::totp::code_for_tests;
use sv_core::{AuditEvent, Context};
use sv_types::{Grant, Outcome, SecondFactorRule, SubjectKind, SystemRole};

const RULES: &str = "/api/v1/settings/sign-in";
const SAML: &str = "/api/v1/settings/saml";
const ME: &str = "/api/v1/auth/me";
const MFA: &str = "https://refeds.org/profile/mfa";
const ONE: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:Password";

fn rules(only_provider: bool, second_factor: &str) -> Value {
    json!({ "only_provider": only_provider, "second_factor": second_factor, "acr_values": [] })
}

/// Start at the vault, sign in at the made-up provider with `class`, post its answer.
async fn provider_sign_in(s: &Server, idp: &Idp, class: &str) -> Reply {
    let start = s.client().get("/api/v1/auth/saml/start").await.is(303);
    let to = url::Url::parse(start.header("location")).unwrap();
    let field = |name: &str| to.query_pairs().find(|(k, _)| k == name).unwrap().1;
    let answer = idp.answer(&request_id(&field("SAMLRequest")), s.now(), class);
    let body = form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLResponse", &answer)
        .append_pair("RelayState", &field("RelayState"))
        .finish();
    s.client()
        .with("cookie", &cookie(&start))
        .with("content-type", "application/x-www-form-urlencoded")
        .send(hyper::Method::POST, "/api/v1/auth/saml/acs", body)
        .await
        .is(303)
}

fn set_cookies(r: &Reply) -> Vec<String> {
    let all = r.headers.get_all("set-cookie").iter();
    all.map(|v| v.to_str().unwrap().to_owned()).collect()
}

/// The cookie that a redirect left for the page, without its attributes.
fn left_behind(r: &Reply, name: &str) -> Option<String> {
    let mut all = set_cookies(r).into_iter();
    let found = all.find(|c| c.starts_with(&format!("{name}=")))?;
    Some(found.split(';').next().unwrap().to_owned())
}

#[tokio::test]
async fn only_an_owner_sets_how_people_sign_in() {
    let s = Server::with_directory().await;
    let owner = s.owner().await;

    // SR1: a vault without the record. Nothing is switched on; what stands in the way is said.
    let got = owner.get(RULES).await.is(200).json();
    assert_eq!(got["rules"], rules(false, "provider"));
    assert_eq!(got["missing"], json!(["no_provider", "no_administrator"]));

    // SR2: an administrator and an auditor read, only an owner with a fresh second factor writes.
    let admin = s.person("eve").await;
    s.give_role(&admin, SystemRole::Admin);
    let auditor = s.person("amy").await;
    s.give_role(&auditor, SystemRole::Auditor);
    let plain = s.person("bob").await;
    admin.step_up(&s).await;
    for reader in [&admin, &auditor] {
        reader.get(RULES).await.is(200);
        let put = reader.put(RULES, &rules(false, "proved")).await;
        put.fails(403, "forbidden");
    }
    plain.get(RULES).await.fails(403, "forbidden");
    s.clock.advance(6 * 60_000);
    let stale = owner.put(RULES, &rules(false, "proved")).await;
    stale.fails(403, "step_up_required");
    owner.step_up(&s).await;

    // SR3: nothing leads in but passwords.
    owner
        .put(RULES, &rules(true, "provider"))
        .await
        .fails(409, "conflict");
    // SR9: values of the owner that are no values.
    for values in [
        json!([""]),
        json!(["a\nb"]),
        json!(vec!["x"; 11]),
        json!(["y".repeat(257)]),
    ] {
        let mut bad = rules(false, "proved");
        bad["acr_values"] = values;
        owner.put(RULES, &bad).await.fails(400, "invalid");
    }
    assert!(
        s.audit("settings.sign_in")
            .iter()
            .all(|r| r.outcome != Outcome::Success)
    );

    // SR6: on record with before and after.
    owner.put(RULES, &rules(false, "proved")).await.is(200);
    let events = s.audit("settings.sign_in");
    let done = events
        .iter()
        .find(|r| r.outcome == Outcome::Success)
        .unwrap();
    let text = serde_json::to_string(done).unwrap();
    assert!(
        text.contains("before") && text.contains("after") && text.contains("proved"),
        "{text}"
    );
}

#[tokio::test]
async fn a_saml_sign_in_without_proof_asks_for_the_app_code() {
    let s = Server::with_directory().await;
    let owner = s.owner().await;
    let idp = Idp::new();
    owner
        .put(SAML, &serde_json::to_value(idp.settings()).unwrap())
        .await
        .is(200);
    owner.put(RULES, &rules(false, "proved")).await.is(200);

    // One factor at the provider: no session, the ticket waits in a cookie of the own site.
    let back = provider_sign_in(&s, &idp, ONE).await;
    assert_eq!(back.header("location"), "/?factor=saml");
    assert_eq!(left_behind(&back, "__Host-sv"), None);
    let waiting = left_behind(&back, "__Host-sv-factor").unwrap();
    let attributes = set_cookies(&back).join("\n");
    assert!(
        attributes.contains("HttpOnly; SameSite=Strict; Max-Age=300"),
        "{attributes}"
    );

    let factor = "/api/v1/auth/saml/factor";
    s.client()
        .post(factor, &json!({}))
        .await
        .fails(400, "invalid");
    let page = s.client().with("cookie", &waiting);
    let handed = page.post(factor, &json!({})).await.is(200);
    assert!(set_cookies(&handed)[0].starts_with("__Host-sv-factor=;"));
    let next = handed.json();
    assert_eq!(next["enrolled"], false);

    // An administrator gives the code for the app, to somebody who is listed and has not signed in yet.
    let ann = s.audit("auth.saml")[0].target_id.clone().unwrap();
    let auth = s.app().auth().unwrap();
    let enrol_code = auth.sign_in.issue_enrol_code(&ann).unwrap();
    let c: Client = s.client();
    let body = json!({ "ticket": next["ticket"], "enrol_code": enrol_code.expose() });
    let begun = c
        .post("/api/v1/auth/totp/enrol", &body)
        .await
        .is(200)
        .json();
    let secret = begun["secret_base32"].as_str().unwrap().to_owned();
    let code = code_for_tests(&secret, s.now()).unwrap();
    let body = json!({ "ticket": begun["ticket"], "code": code });
    let r = c.post("/api/v1/auth/totp", &body).await.is(200);
    let ann = Person::from(&c, &r, secret);
    // SR replay: the ticket works once, also with the next code.
    let again = json!({ "ticket": begun["ticket"], "code": ann.code(&s) });
    c.post("/api/v1/auth/totp", &again)
        .await
        .fails(401, "expired");

    // The provider shows two factors: a session at once.
    let back = provider_sign_in(&s, &idp, MFA).await;
    assert_eq!(back.header("location"), "/");
    assert!(left_behind(&back, "__Host-sv").is_some());

    // SR3 and SR4: an owner has signed in through the provider, so passwords can go.
    let bob = s.person("bob").await;
    s.give_role(&ann, SystemRole::Owner);
    owner.step_up(&s).await;
    let got = owner.get(RULES).await.is(200).json();
    assert_eq!(got["missing"], json!([]));
    ann.get(ME).await.is(200);
    owner.put(RULES, &rules(true, "proved")).await.is(200);
    owner.get(ME).await.is(200);
    ann.get(ME).await.is(200);
    bob.get(ME).await.fails(401, "unauthenticated");
    // SR8: the same again ends nothing more.
    owner.put(RULES, &rules(true, "proved")).await.is(200);
    ann.get(ME).await.is(200);

    // A directory person gets the same answer as for a wrong password; the emergency account gets in.
    let refused = s.password("ldap", "bob", DIRECTORY_PASSWORD).await;
    let wrong = s.password("ldap", "bob", "a wrong password").await;
    let said = |r: &Reply| {
        (
            r.status,
            r.json()["code"].clone(),
            r.json()["message"].clone(),
        )
    };
    assert_eq!(said(&refused), said(&wrong));
    let why = serde_json::to_string(&s.audit("auth.password")).unwrap();
    assert!(why.contains("password_sign_in_off"), "{why}");
    s.password("local", OWNER, PASSWORD).await.is(200);
    assert_eq!(
        s.client().get("/api/v1/auth/methods").await.is(200).json()["only_provider"],
        true
    );

    // SR5: the last provider stays.
    let mut off = idp.settings();
    off.enabled = false;
    let off = serde_json::to_value(off).unwrap();
    owner.step_up(&s).await;
    owner.put(SAML, &off).await.fails(409, "conflict");

    // Switched off again: passwords work, and the provider can go.
    owner.put(RULES, &rules(false, "provider")).await.is(200);
    s.password("ldap", "bob", DIRECTORY_PASSWORD).await.is(200);
    owner.put(SAML, &off).await.is(200);
}

#[tokio::test]
async fn a_lost_record_holds_both_rules() {
    let s = Server::with_directory().await;
    let owner = s.owner().await;
    // SR7: a recovery left the mark that records are gone, and nobody has looked yet.
    let event = AuditEvent::new("recovery.may_be_lost", Outcome::Success);
    let vault = &s.app().vault;
    let ctx = Context::system("tests");
    sv_server::settings::put(vault, &ctx, "may-be-lost", &s.now(), event).unwrap();
    s.app().reload_auth().unwrap();
    let got = owner.get(RULES).await.is(200).json();
    assert_eq!(got["rules"], rules(true, "proved"));
    let methods = s.client().get("/api/v1/auth/methods").await.is(200).json();
    assert_eq!(methods["only_provider"], true);
    s.password("local", OWNER, PASSWORD).await.is(200);
}

#[tokio::test]
async fn an_unconfirmed_record_holds_both_rules() {
    let s = Server::with_directory().await;
    let code = s.setup_code();
    let shares = s.set_up().await;
    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    owner.step_up(&s).await;
    owner.put(RULES, &rules(false, "provider")).await.is(200);

    // SR7: a recovery switches the record off until an owner has looked at it. It is there and it is not lost.
    let grant = Grant {
        id: String::new(),
        subject_kind: SubjectKind::User,
        subject: "local:recovered".into(),
        subject_display: "recovered".into(),
        folder: String::new(),
        capabilities: Vec::new(),
        system_role: Some(SystemRole::Owner),
        expires_at: None,
    };
    let given: Vec<&str> = shares.iter().take(3).map(String::as_str).collect();
    let vault = &s.app().vault;
    let console = Context::system("console");
    vault.accept_state(&console, &given, Some(&grant)).unwrap();
    s.app().reload_auth().unwrap();
    let methods = s.client().get("/api/v1/auth/methods").await.is(200).json();
    assert_eq!(methods["only_provider"], true);
    let stored = sv_server::sign_in_rules::load(vault).unwrap();
    assert!(stored.rules.only_provider);
    assert_eq!(stored.rules.second_factor, SecondFactorRule::Proved);
}
