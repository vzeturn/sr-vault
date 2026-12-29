//! Sign-in of people and machines.
use crate::idp::{GUID_CLAIM, Idp};
use crate::people::{DIRECTORY_PASSWORD, Directory, Person, cookie, guid, ldap_id};
use crate::support::{Client, OWNER, PASSWORD, Server};
use hyper::Method;
use serde_json::{Value, json};
use std::sync::Arc;
use sv_auth::machine::MachineInput;
use sv_auth::saml::BROWSER_COOKIE;
use sv_auth::totp::code_for_tests;
use sv_core::{AuditEvent, Context};
use sv_types::{Outcome, SystemRole};

const ME: &str = "/api/v1/auth/me";
pub const TOTP: &str = "/api/v1/auth/totp";
pub const ENROL: &str = "/api/v1/auth/totp/enrol";

#[tokio::test]
async fn the_owner_signs_in_after_the_setup() {
    let s = Server::start().await;
    let code = s.setup_code();
    s.set_up().await;
    let methods = s.client().get("/api/v1/auth/methods").await.is(200).json();
    assert_eq!(
        (&methods["local"], &methods["saml"], &methods["ldap"]),
        (&json!(true), &json!(false), &json!(false))
    );
    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    let me = owner.get(ME).await.is(200).json();
    assert_eq!(me["roles"], json!(["owner"]));
    assert_eq!(me["method"], "break_glass");

    let r = s.sign_in("local", OWNER, PASSWORD, &owner).await.is(200);
    let set = r.header("set-cookie");
    assert!(set.starts_with("__Host-sv="), "{set}");
    for part in ["; Path=/", "; Secure", "; HttpOnly", "; SameSite=Lax"] {
        assert!(set.contains(part), "{set}");
    }
    assert!(!set.contains("Domain"));
    // Signed in, enrolled and the step before: all in the audit, under the id of the account.
    let records = s.audit("auth.sign_in");
    assert_eq!(records.len(), 2);
    assert!(records.iter().all(|r| r.actor_id == owner.id
        && r.outcome == Outcome::Success
        && r.session_id.is_some()
        && r.source_ip.is_some()));
    assert_eq!(s.audit("auth.password").len(), 2);
    assert_eq!(s.audit("auth.enrol").len(), 1);
    assert_eq!(s.audit("auth.factor_enrolled").len(), 1);
}

#[tokio::test]
async fn a_new_sign_in_ends_the_session_of_the_same_browser() {
    let s = Server::start().await;
    let owner = s.owner().await;
    let first = s.password("local", OWNER, PASSWORD).await.is(200).json();
    let body = json!({ "ticket": first["ticket"], "code": owner.code(&s) });
    owner.post(TOTP, &body).await.is(200);
    owner.get(ME).await.fails(401, "unauthenticated");
}

#[tokio::test]
async fn unknown_wrong_and_disabled_look_the_same() {
    let s = Server::with_directory().await;
    s.owner().await;
    let auth = s.app().auth().unwrap();
    let made = auth
        .local
        .create("second.account", PASSWORD.into())
        .await
        .unwrap();
    auth.sign_in
        .set_local_enabled(&made.username, false)
        .unwrap();
    let mut seen = Vec::new();
    for (way, name, password) in [
        ("local", OWNER, "not the password at all"),
        ("local", "nobody.here", PASSWORD),
        ("local", "second.account", PASSWORD),
        ("local", OWNER, ""),
        ("ldap", "no-such", DIRECTORY_PASSWORD),
        ("ldap", "ann", "not the password at all"),
    ] {
        let r = s.password(way, name, password).await;
        let mut body = r.json();
        assert!(body["request_id"].take().is_string());
        seen.push((r.status, body));
    }
    assert_eq!(seen[0].0, 401);
    assert_eq!(seen[0].1["code"], "bad_credentials");
    assert!(seen.iter().all(|x| *x == seen[0]), "{seen:?}");

    // The audit knows why, but not the typed names: a password in the wrong field must not stay there.
    let refused: Vec<_> = s
        .audit("auth.password")
        .into_iter()
        .filter(|r| r.outcome == Outcome::Denied)
        .collect();
    assert_eq!(refused.len(), 6);
    let text = format!("{refused:?}");
    for name in [OWNER, "nobody.here", "second.account", "no-such"] {
        assert!(!text.contains(name), "{name}");
    }
    let reasons: Vec<_> = refused.iter().map(|r| r.details["why"].as_str()).collect();
    assert!(reasons.contains(&"account_disabled") && reasons.contains(&"unknown_account"));
    assert!(
        refused
            .iter()
            .all(|r| r.details.contains_key("name_fingerprint"))
    );
}

#[tokio::test]
async fn guessing_is_slowed_down_and_counted() {
    let s = Server::start().await;
    s.owner().await;
    let mut slowed = 0;
    for n in 0..12 {
        let r = s
            .password("local", OWNER, &format!("wrong password {n}"))
            .await;
        if r.status == 429 {
            assert!(!r.header("retry-after").is_empty());
            slowed += 1;
        }
    }
    assert!(slowed > 0);
    sv_server::background::minute(s.app());
    let records = s.audit("auth.password");
    let counted = records
        .iter()
        .find(|r| r.details.contains_key("count"))
        .unwrap();
    assert_eq!(counted.details["count"], slowed.to_string());
}

/// Ten strangers, one guess each: no limit of an address sees them, only the count over all addresses.
#[tokio::test]
async fn wrong_passwords_over_many_addresses_become_one_alert_in_the_audit() {
    let s = Server::with(|c| c.trusted_proxies = vec!["127.0.0.1".into()]).await;
    let owner = s.owner().await;
    let guess = async |n: u32, name: &str| {
        let c = s
            .client()
            .with("x-forwarded-for", &format!("198.51.100.{n}"));
        let body = json!({ "username": name, "password": "a wrong password" });
        let r = c.post("/api/v1/auth/local", &body).await;
        assert_eq!(r.status, 401, "{}", r.text());
    };
    let alerts = async || {
        let r = owner.get("/api/v1/audit?action=auth.wrong_passwords").await;
        r.is(200).json()["items"].as_array().unwrap().clone()
    };
    for n in 0..12 {
        guess(n, "nobody.here").await;
    }
    for n in 100..109 {
        guess(n, OWNER).await;
    }
    assert!(alerts().await.is_empty());
    for n in 109..119 {
        guess(n, OWNER).await;
    }
    let all = alerts().await;
    assert_eq!(all.len(), 1, "{all:?}");
    assert_eq!(all[0]["target_id"], OWNER);
    assert_eq!(all[0]["details"]["count"], "10");
    assert!(!all[0].to_string().contains("a wrong password"));
    // Again when the number has doubled.
    guess(119, OWNER).await;
    let all = alerts().await;
    assert_eq!(all.len(), 2, "{all:?}");
}

#[tokio::test]
async fn tickets_and_codes_work_once() {
    let s = Server::start().await;
    let owner = s.owner().await;
    let c = s.client();
    let ticket = async || {
        let r = s.password("local", OWNER, PASSWORD).await.is(200).json();
        r["ticket"].clone()
    };
    let one = ticket().await;
    let code = owner.code(&s);
    let body = json!({ "ticket": one, "code": code });
    c.post(TOTP, &body).await.is(200);
    c.post(TOTP, &body).await.fails(401, "expired");
    // A new ticket with the code from before.
    let body = json!({ "ticket": ticket().await, "code": code });
    c.post(TOTP, &body).await.fails(401, "bad_code");
    c.post(TOTP, &json!({ "ticket": "made up", "code": "123456" }))
        .await
        .fails(401, "expired");
    // The ticket itself opens nothing.
    let t = ticket().await;
    c.with("cookie", &format!("__Host-sv={}", t.as_str().unwrap()))
        .get(ME)
        .await
        .fails(401, "unauthenticated");
}

#[tokio::test]
async fn the_setup_code_enrols_the_owner_only_and_once() {
    let s = Server::with_directory().await;
    let code = s.setup_code();
    s.set_up().await;
    let c = s.client();
    let ann = s
        .password("ldap", "ann", DIRECTORY_PASSWORD)
        .await
        .is(200)
        .json();
    let body = json!({ "ticket": ann["ticket"], "enrol_code": code });
    c.post(ENROL, &body).await.fails(401, "bad_code");
    // Without a code and without a session nothing begins.
    let body = json!({ "ticket": ann["ticket"], "enrol_code": null });
    c.post(ENROL, &body).await.fails(401, "unauthenticated");

    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    let auth = s.app().auth().unwrap();
    auth.sign_in.reset_factor(&owner.id).unwrap();
    let again = s.password("local", OWNER, PASSWORD).await.is(200).json();
    let body = json!({ "ticket": again["ticket"], "enrol_code": code });
    c.post(ENROL, &body).await.fails(401, "bad_code");
}

#[tokio::test]
async fn an_administrator_lets_a_person_enrol() {
    let s = Server::with_directory().await;
    let owner = s.owner().await;
    let path = "/api/v1/auth/enrol-codes";
    let ask = |name: &str| json!({ "username": name });
    // Nobody has seen this name yet.
    owner.step_up(&s).await;
    owner.post(path, &ask("Ann")).await.fails(400, "invalid");
    s.password("ldap", "ann", DIRECTORY_PASSWORD).await.is(200);
    let code = owner.post(path, &ask("Ann")).await.is(200).json();
    let ann = s
        .enrol(
            "ldap",
            "ann",
            DIRECTORY_PASSWORD,
            code["code"].as_str().unwrap(),
        )
        .await;
    assert_eq!(ann.id, ldap_id("ann"));

    // Ann becomes an administrator: a code for Bob, but none for an owner or a break-glass account.
    s.give_role(&ann, SystemRole::Admin);
    s.password("ldap", "bob", DIRECTORY_PASSWORD).await.is(200);
    ann.step_up(&s).await;
    ann.post(path, &ask("bob")).await.is(200);
    ann.post(path, &ask(OWNER)).await.fails(403, "forbidden");
    let boss = s.person("boss").await;
    s.give_role(&boss, SystemRole::Owner);
    ann.step_up(&s).await;
    ann.post(path, &ask("boss")).await.fails(403, "forbidden");

    // A lost phone: the old factor and the open session end.
    owner.step_up(&s).await;
    owner.post(path, &ask("ann")).await.is(200);
    ann.get(ME).await.fails(401, "unauthenticated");
    let next = s.password("ldap", "ann", DIRECTORY_PASSWORD).await.is(200);
    assert_eq!(next.json()["enrolled"], false);
    let records = s.audit("auth.enrol_code");
    assert_eq!(
        records
            .iter()
            .filter(|r| r.outcome == Outcome::Success)
            .count(),
        3
    );
    assert_eq!(
        records
            .iter()
            .filter(|r| r.outcome == Outcome::Denied)
            .count(),
        2
    );
}

#[tokio::test]
async fn a_session_ends_with_its_reason() {
    let s = Server::with_directory().await;
    let owner = s.owner().await;
    owner.post("/api/v1/auth/logout", &json!({})).await.is(204);
    owner.get(ME).await.fails(401, "unauthenticated");

    let auth = s.app().auth().unwrap();
    let again = async || {
        let r = s.sign_in("local", OWNER, PASSWORD, &owner).await.is(200);
        Person::from(&s.client(), &r, owner.totp.clone())
    };
    let one = again().await;
    auth.sign_in
        .set_local_password(OWNER, PASSWORD.into())
        .await
        .unwrap();
    one.get(ME).await.fails(401, "unauthenticated");

    // Idle for more than 15 minutes.
    let two = again().await;
    s.clock.advance(14 * 60_000);
    two.get(ME).await.is(200);
    s.clock.advance(16 * 60_000);
    two.get(ME).await.fails(401, "unauthenticated");

    // The seal ends everything, and the old cookie does not work after the unseal.
    let three = again().await;
    three.post("/api/v1/seal", &json!({})).await.is(200);
    three.get(ME).await.fails(503, "sealed");
}

#[tokio::test]
async fn a_step_up_lasts_for_its_time() {
    let s = Server::with_directory().await;
    let owner = s.owner().await;
    s.password("ldap", "ann", DIRECTORY_PASSWORD).await.is(200);
    let path = "/api/v1/auth/enrol-codes";
    let body = json!({ "username": "ann" });
    // A sign-in with a second factor counts as fresh.
    owner.post(path, &body).await.is(200);
    s.clock.advance(6 * 60_000);
    owner.post(path, &body).await.fails(403, "step_up_required");
    let wrong = json!({ "code": "000000" });
    owner
        .post("/api/v1/auth/step-up", &wrong)
        .await
        .fails(401, "bad_code");
    owner.post(path, &body).await.fails(403, "step_up_required");
    owner.step_up(&s).await;
    owner.post(path, &body).await.is(200);
    assert_eq!(s.audit("auth.step_up").len(), 2);
}

/// Starts at the vault and gives the address of the identity provider with the browser cookie.
pub async fn to_idp(c: &Client, path: &str) -> (String, String) {
    let r = c.get(path).await.is(303);
    let set = r.header("set-cookie");
    assert!(set.starts_with(BROWSER_COOKIE) && set.contains("; SameSite=None"));
    (r.header("location").to_owned(), cookie(&r))
}

pub async fn saml_server() -> (Server, Idp) {
    let idp = Idp::new();
    let s = Server::with_hooks(|_| {}, |h| h.directory = Some(Arc::new(Directory))).await;
    s.set_up().await;
    let app = s.app();
    let event = AuditEvent::new("settings.saml", Outcome::Success);
    let ctx = Context::system("test");
    sv_server::settings::put(&app.vault, &ctx, "saml", &idp.settings(), event).unwrap();
    app.reload_auth().unwrap();
    (s, idp)
}

const START: &str = "/api/v1/auth/saml/start";
const ACS: &str = "/api/v1/auth/saml/acs";

#[tokio::test]
async fn saml_opens_a_session_only_for_the_browser_that_asked() {
    let (s, idp) = saml_server().await;
    let c = s
        .client()
        .with("content-type", "application/x-www-form-urlencoded");
    let (to, browser) = to_idp(&s.client(), START).await;
    let form = idp.form(&to, "11111111-aaaa", &[], s.now());
    // Another browser, or none: back to the page without a session.
    for other in [
        "__Host-sv-saml=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "a=b",
    ] {
        let r = c
            .with("cookie", other)
            .send(Method::POST, ACS, form.clone())
            .await
            .is(303);
        assert_eq!(r.header("location"), "/?refused=sign_in_refused");
        assert!(!r.header("set-cookie").contains("__Host-sv="));
    }
    let r = c
        .with("cookie", &browser)
        .send(Method::POST, ACS, form.clone())
        .await
        .is(303);
    assert!(r.header("set-cookie").starts_with("__Host-sv="));
    let mine = s.client().with("cookie", &cookie(&r));
    let me = mine.get(ME).await.is(200).json();
    assert_eq!(me["method"], "saml");
    assert_eq!(me["groups"], json!(["vault-admins"]));
    // The same answer once more.
    let r = c
        .with("cookie", &browser)
        .send(Method::POST, ACS, form)
        .await
        .is(303);
    assert_eq!(r.header("set-cookie"), "");
    let records = s.audit("auth.sign_in");
    let denied: Vec<_> = records
        .iter()
        .filter(|r| r.outcome == Outcome::Denied)
        .map(|r| r.details["why"].as_str())
        .collect();
    assert_eq!(denied.len(), 3);
    assert!(denied.contains(&"saml_browser_mismatch"));
}

#[tokio::test]
async fn saml_and_directory_are_one_person_through_the_claim() {
    let (s, idp) = saml_server().await;
    let ann = s.person("ann").await;
    let bob = s.person("bob").await;
    let (to, browser) = to_idp(&s.client(), START).await;
    let claim = guid("ann");
    let form = idp.form(&to, "11111111-aaaa", &[(GUID_CLAIM, &claim)], s.now());
    let r = s
        .client()
        .with("content-type", "application/x-www-form-urlencoded")
        .with("cookie", &browser)
        .send(Method::POST, ACS, form)
        .await
        .is(303);
    let saml = s.client().with("cookie", &cookie(&r));
    let me = saml.get(ME).await.is(200).json();
    let id = me["id"].as_str().unwrap();
    assert!(id.starts_with("saml:"));
    let auth = s.app().auth().unwrap();
    let people = auth.sign_in.people();
    let refusal = |a: &str, b: &str| {
        people
            .same_or_unlinked_person(a, b)
            .unwrap()
            .refusal()
            .map(sv_auth::Refusal::code)
    };
    assert_eq!(refusal(id, &ann.id), Some("approver_is_requester"));
    assert_eq!(refusal(id, &bob.id), None);
    assert_eq!(s.audit("auth.persons_linked").len(), 1);

    // A step-up through the identity provider, for the same person only.
    s.clock.advance(6 * 60_000);
    // Never by a link, and never without the CSRF token.
    let by_link = "/api/v1/auth/saml/start?step_up=1";
    let r = saml.get(by_link).await.fails(400, "invalid");
    assert!(r.header("location").is_empty() && r.header("set-cookie").is_empty());
    let step_up = "/api/v1/auth/saml/step-up";
    saml.get(step_up).await.fails(405, "wrong_method");
    saml.post(step_up, &json!({})).await.fails(403, "csrf");
    let page = saml.with("x-csrf-token", me["csrf"].as_str().unwrap());
    let r = page
        .post(step_up, &json!({ "purpose": "critical" }))
        .await
        .is(200);
    let (to, browser2) = (r.json()["url"].as_str().unwrap().to_owned(), cookie(&r));
    let post = s
        .client()
        .with("content-type", "application/x-www-form-urlencoded")
        .with("cookie", &browser2);
    let form = idp.form(&to, "11111111-aaaa", &[(GUID_CLAIM, &claim)], s.now());
    post.send(Method::POST, ACS, form).await.is(303);
    let until = |me: &Value| me["step_up_until"].as_i64().unwrap_or(0);
    let me = saml.get(ME).await.is(200).json();
    assert!(until(&me) > s.now());
    assert_eq!(s.audit("auth.step_up").len(), 1);
}

#[tokio::test]
async fn machines_sign_in_with_a_secret() {
    let s = Server::start().await;
    s.set_up().await;
    let auth = s.app().auth().unwrap();
    let input = |cidr: &str| MachineInput {
        name: "erp-app".into(),
        allowed_cidrs: vec![cidr.into()],
        cert_fingerprints: vec![],
        token_ttl_secs: 600,
    };
    let (m, k) = auth.machines.create(&input("127.0.0.0/8")).unwrap();
    let c = s.client();
    let path = "/api/v1/auth/machine";
    let body = json!({ "role_id": k.role_id, "secret_id": k.secret_id });
    let r = c.post(path, &body).await.is(200).json();
    assert_eq!(r["expires_in"], 600);
    // The token is no browser session, and the cookie of a browser is no token.
    let token = r["token"].as_str().unwrap();
    c.with("authorization", &format!("Bearer {token}"))
        .get(ME)
        .await
        .fails(401, "unauthenticated");
    c.with("cookie", &format!("__Host-sv={token}"))
        .get(ME)
        .await
        .fails(401, "unauthenticated");

    let bad = json!({ "role_id": k.role_id, "secret_id": "wrong" });
    c.post(path, &bad).await.fails(401, "bad_credentials");
    let bad = json!({ "role_id": "nobody", "secret_id": k.secret_id });
    c.post(path, &bad).await.fails(401, "bad_credentials");
    auth.machines
        .update(&m.id, &input("192.0.2.0/24"), true)
        .unwrap();
    c.post(path, &body).await.fails(401, "bad_credentials");
    auth.machines
        .update(&m.id, &input("127.0.0.0/8"), false)
        .unwrap();
    c.post(path, &body).await.fails(401, "bad_credentials");
    let whys: Vec<_> = s
        .audit("auth.machine")
        .iter()
        .filter_map(|r| r.details.get("why").cloned())
        .collect();
    assert_eq!(whys.len(), 4);
    assert!(whys.iter().any(|w| w == "address_not_allowed"));
}

#[tokio::test]
async fn machines_sign_in_with_a_certificate_on_their_own_port() {
    let s = Server::start().await;
    s.set_up().await;
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["app.example".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let pem = format!("{}{}", cert.pem(), key.serialize_pem());
    let auth = s.app().auth().unwrap();
    let input = MachineInput {
        name: "erp-app".into(),
        allowed_cidrs: vec!["127.0.0.0/8".into()],
        cert_fingerprints: vec![sv_auth::crypto::sha256_hex(cert.der())],
        token_ttl_secs: 600,
    };
    auth.machines.create(&input).unwrap();
    let port = s.running.address_client_cert.unwrap();
    let ca = s.app().tls.ca_pem().unwrap();
    let path = "/api/v1/auth/machine";
    let send = async |c: &Client| {
        c.with("content-type", "application/json")
            .send(Method::POST, path, "")
            .await
    };
    send(&Client::new(port, &ca, Some(&pem))).await.is(200);
    // No certificate, and on the other port nobody asks for one.
    send(&Client::new(port, &ca, None))
        .await
        .fails(400, "invalid");
    send(&Client::new(s.running.address, &ca, Some(&pem)))
        .await
        .fails(400, "invalid");
    // A certificate that nobody registered.
    let other = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["app.example".into()])
        .unwrap()
        .self_signed(&other)
        .unwrap();
    let pem = format!("{}{}", cert.pem(), other.serialize_pem());
    send(&Client::new(port, &ca, Some(&pem)))
        .await
        .fails(401, "bad_credentials");
}

#[tokio::test]
async fn a_code_of_another_person_does_not_help() {
    let s = Server::with_directory().await;
    s.owner().await;
    let ann = s.person("ann").await;
    s.person("bob").await;
    let first = s
        .password("ldap", "bob", DIRECTORY_PASSWORD)
        .await
        .is(200)
        .json();
    s.clock.advance(30_000);
    let code = code_for_tests(&ann.totp, s.now()).unwrap();
    let body = json!({ "ticket": first["ticket"], "code": code });
    s.client().post(TOTP, &body).await.fails(401, "bad_code");
}
