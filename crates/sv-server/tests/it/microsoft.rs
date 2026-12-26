//! Sign-in at Microsoft: settings, test and the way of a person (docs/tests/sv-server.md, Microsoft). Links, keys and
//! roles are in microsoft_people.rs.
use crate::entra::*;
use crate::people::{DIRECTORY_PASSWORD, Person, cookie};
use crate::support::{Client, OWNER, PASSWORD, Reply, Server};
use hyper::Method;
use serde_json::{Value, json};
use sv_core::{AuditEvent, Context};
use sv_types::{Outcome, SystemRole};

const ME: &str = "/api/v1/auth/me";
const METHODS: &str = "/api/v1/auth/methods";
const HOUR: i64 = 3_600_000;
/// The name of ann in the directory and at Microsoft.
pub const ANN: &str = "ann@corp.example";

/// A server with an owner (the emergency account) and an administrator of the directory.
pub struct Office {
    pub s: Server,
    pub owner: Person,
    pub admin: Person,
    pub entra: Entra,
}

impl Office {
    /// The ids are saved and the key of Microsoft is accepted. Nobody can sign in there yet.
    pub async fn ready() -> Self {
        let s = Server::with_directory().await;
        Self::on(s).await
    }
    pub async fn on(s: Server) -> Self {
        let owner = s.owner().await;
        Self::of(s, owner).await
    }
    pub async fn of(s: Server, owner: Person) -> Self {
        let admin = s.person("admin").await;
        s.give_role(&admin, SystemRole::Admin);
        let entra = Entra::new("key-1");
        owner.step_up(&s).await;
        owner.put(SETTINGS, &settings(false)).await.is(200);
        entra.accept(&s, &owner).await;
        Self {
            s,
            owner,
            admin,
            entra,
        }
    }
    /// Tested and switched on over the page, as an administrator does it.
    pub async fn open() -> Self {
        let o = Self::ready().await;
        o.switch_on().await;
        o
    }
    pub async fn switch_on(&self) {
        assert_eq!(self.test(&self.admin).await.is(200).json()["ok"], true);
        self.admin.step_up(&self.s).await;
        self.admin.put(SETTINGS, &settings(true)).await.is(200);
    }
    pub async fn test(&self, p: &Person) -> Reply {
        let round = leave_for_test(&self.s, p).await;
        let token = self.token(&round, ANN);
        self.test_ends(p, &round, &token).await
    }
    pub async fn test_ends(&self, p: &Person, round: &Round, token: &str) -> Reply {
        let body = json!({ "state": round.state, "id_token": token });
        round.on(&p.client).post(TEST_FINISH, &body).await
    }
    pub fn token(&self, round: &Round, name: &str) -> String {
        self.entra.token(&round.claims(name, self.s.now()))
    }
    pub async fn leave(&self) -> Round {
        leave(&self.s.client(), "").await
    }
    pub async fn finish(&self, round: &Round, token: &str) -> Reply {
        let body = json!({ "state": round.state, "id_token": token });
        round.on(&self.s.client()).post(FINISH, &body).await
    }
    /// The whole way of a browser to Microsoft and back.
    pub async fn come(&self, name: &str) -> Reply {
        let round = self.leave().await;
        self.finish(&round, &self.token(&round, name)).await
    }
    /// Up to the answer that asks for the code: Microsoft account, then name and password of the directory.
    pub async fn ask_link(&self, microsoft: &str, login: &str) -> (Client, Value) {
        let first = self.come(microsoft).await.is(200);
        let c = self.s.client().with("cookie", &cookie(&first));
        let body = json!({ "ticket": first.json()["link_ticket"], "username": login,
            "password": DIRECTORY_PASSWORD });
        let second = c.post(LINK, &body).await.is(200).json();
        (c, second)
    }
    pub async fn link(&self, microsoft: &str, login: &str, p: &Person) -> Reply {
        let (c, second) = self.ask_link(microsoft, login).await;
        let body = json!({ "ticket": second["ticket"], "code": p.code(&self.s) });
        c.post(TOTP, &body).await
    }
    /// Ann, linked, signed in at Microsoft.
    pub async fn ann(&self) -> Person {
        let ann = self.s.person(ANN).await;
        self.link(ANN, ANN, &ann).await.is(200);
        self.signed_in(ANN).await
    }
    pub async fn signed_in(&self, name: &str) -> Person {
        let r = self.come(name).await.is(200);
        let (session, me) = (cookie(&r), r.json()["me"].clone());
        assert!(session.starts_with("__Host-sv="), "{}", r.text());
        let c = self.s.client().with("cookie", &session);
        Person {
            client: c.with("x-csrf-token", me["csrf"].as_str().unwrap()),
            id: me["id"].as_str().unwrap().into(),
            totp: String::new(),
        }
    }
}

fn stored(s: &Server, name: &str, value: &Value) {
    let event = AuditEvent::new("settings.test_setup", Outcome::Success);
    let ctx = Context::system("test");
    sv_server::settings::put(&s.app().vault, &ctx, name, value, event).unwrap();
}

// ----- MS1

#[tokio::test(flavor = "multi_thread")]
async fn from_empty_settings_to_a_signed_in_person() {
    let s = Server::with_directory().await;
    let owner = s.owner().await;
    // Before anything is saved.
    let empty = owner.get(SETTINGS).await.is(200).json();
    assert_eq!(empty["enabled"], false);
    assert_eq!(empty["redirect_uri"], "https://localhost/signin/microsoft");
    assert!(empty["test_valid_until"].is_null() && empty["way_back"] == true);
    for list in [LINKS, KEYS] {
        assert_eq!(owner.get(list).await.is(200).json()["items"], json!([]));
    }
    s.client().get(START).await.fails(404, "not_configured");
    owner.step_up(&s).await;
    owner
        .post(TEST_START, &json!({}))
        .await
        .fails(409, "conflict");

    // The owner types the two ids, brings the key in, tests, and switches it on.
    owner.put(SETTINGS, &settings(false)).await.is(200);
    let entra = Entra::new("key-1");
    entra.accept(&s, &owner).await;
    let round = leave_for_test(&s, &owner).await;
    let token = entra.token(&round.claims(ANN, s.now()));
    let body = json!({ "state": round.state, "id_token": token });
    let tested = round.on(&owner.client).post(TEST_FINISH, &body).await;
    let tested = tested.is(200).json();
    assert_eq!(
        (&tested["ok"], &tested["account"]),
        (&json!(true), &json!(ANN))
    );
    let now = owner.get(SETTINGS).await.is(200).json();
    assert_eq!(now["test_valid_until"], s.now() + 24 * HOUR);
    let methods = s.client().get(METHODS).await.is(200).json();
    assert_eq!(methods["microsoft"], false);
    owner.step_up(&s).await;
    let on = owner.put(SETTINGS, &settings(true)).await.is(200).json();
    assert_eq!(on["enabled"], true);
    let methods = s.client().get(METHODS).await.is(200).json();
    assert_eq!(
        (
            &methods["microsoft"],
            &methods["saml"],
            &methods["sso_label"]
        ),
        (&json!(true), &json!(false), &json!("Work account"))
    );

    // Ann comes for the first time and proves her directory account with password and code.
    let o = Office {
        admin: owner.clone(),
        owner,
        entra,
        s,
    };
    let ann = o.s.person(ANN).await;
    let first = o.come(ANN).await.is(200);
    let me = first.json();
    assert!(me["me"].is_null() && me["microsoft_name"] == ANN && me["return_to"] == "/");
    assert!(!first.header("set-cookie").contains("__Host-sv="));
    let (c, second) = o.ask_link(ANN, ANN).await;
    assert_eq!(
        (&second["enrolled"], &second["needs_administrator"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(
        (&second["microsoft"], &second["directory"]),
        (&json!(ANN), &json!(ANN))
    );
    let body = json!({ "ticket": second["ticket"], "code": ann.code(&o.s) });
    let linked = c.post(TOTP, &body).await.is(200).json();
    assert_eq!(linked["link"], json!({ "made": true, "waits_until": null }));

    // From now on Microsoft is enough.
    let there = o.signed_in(ANN).await;
    assert_eq!(there.id, oidc_id(ANN));
    let me = there.get(ME).await.is(200).json();
    assert_eq!(
        (&me["display"], &me["id"]),
        (&json!(format!("Person {ANN}")), &json!(oidc_id(ANN)))
    );
    let records = o.s.audit("auth.sign_in");
    assert!(records.iter().any(|r| r.actor_id == oidc_id(ANN)
        && r.outcome == Outcome::Success
        && r.session_id.is_some()
        && r.source_ip.is_some()));
    assert_eq!(o.s.audit("settings.test").len(), 1);
}

// ----- Settings

/// MS8: who may do what, and what asks for a fresh code. The walks of table.rs check that the table is obeyed.
#[test]
fn the_routes_of_microsoft_are_for_administrators() {
    use sv_server::routes::{Access, all};
    let mut open = Vec::new();
    let mut fresh = Vec::new();
    for r in all().filter(|r| r.path.contains("microsoft")) {
        let name = format!("{} {}", r.method, r.path.replace("/api/v1/", ""));
        match r.access {
            Access::Open(_) => open.push(name.clone()),
            // The settings are read like all other settings: by the auditor too.
            Access::Roles(roles) if name == "GET settings/microsoft" => {
                assert!(!roles.contains(&SystemRole::Operator), "{name}");
            }
            Access::Roles(roles) => {
                assert_eq!(roles, [SystemRole::Owner, SystemRole::Admin], "{name}");
            }
            _ => panic!("{name}"),
        }
        if r.step_up {
            fresh.push(name);
        }
    }
    assert_eq!(
        open,
        [
            "GET auth/microsoft/start",
            "POST auth/microsoft/redeem",
            "POST auth/microsoft/finish",
            "POST auth/microsoft/link"
        ]
    );
    assert_eq!(
        fresh,
        [
            "PUT settings/microsoft",
            "POST settings/microsoft/test/start",
            "POST auth/microsoft/links",
            "POST auth/microsoft/keys/{kid}"
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_ids_of_one_tenant_are_taken() {
    let o = Office::ready().await;
    o.owner.step_up(&o.s).await;
    let other = "bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    for (tenant, client) in [
        ("common", CLIENT),
        ("organizations", CLIENT),
        ("consumers", CLIENT),
        ("corp.example", CLIENT),
        ("", CLIENT),
        (TENANT, ""),
        (TENANT, "not a guid"),
        ("00000000-0000-0000-0000-000000000000", CLIENT),
        ("ffffffff-ffff-ffff-ffff-ffffffffffff", CLIENT),
        // The home of all personal accounts, as "consumers".
        ("9188040d-6c67-4c5b-b112-36a304b66dad", CLIENT),
        ("11111111-2222-4333-8444-555555555555/../common", CLIENT),
        (TENANT, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee&prompt=none"),
    ] {
        for on in [false, true] {
            let mut bad = settings(on);
            (bad["tenant_id"], bad["client_id"]) = (json!(tenant), json!(client));
            o.owner.put(SETTINGS, &bad).await.fails(400, "invalid");
        }
    }
    let mut long = settings(false);
    long["label"] = json!("x".repeat(61));
    o.owner.put(SETTINGS, &long).await.fails(400, "invalid");
    // MS7: the vault has no way to fetch keys, so nobody may believe it does.
    let mut fetch = settings(false);
    fetch["fetch_keys"] = json!(true);
    let r = o.owner.put(SETTINGS, &fetch).await.fails(400, "invalid");
    assert!(r.text().contains("does not fetch"));
    // The old ones are still there. Other ways to write a GUID end in one.
    let now = o.owner.get(SETTINGS).await.is(200).json();
    assert_eq!(
        (&now["tenant_id"], &now["client_id"]),
        (&json!(TENANT), &json!(CLIENT))
    );
    let mut upper = settings(false);
    upper["tenant_id"] = json!(format!(" {{{}}} ", other.to_uppercase()));
    let saved = o.owner.put(SETTINGS, &upper).await.is(200).json();
    assert_eq!(saved["tenant_id"], other);
    let record = o.s.audit("settings.change");
    assert_eq!(record[0].target_id.as_deref(), Some("microsoft"));
    assert_eq!(record[0].details["changed"], "tenant_id");
}

/// MS3: whoever writes the Host header must not choose where the answers of Microsoft go.
#[tokio::test(flavor = "multi_thread")]
async fn the_redirect_address_is_the_configured_name() {
    let s = Server::with_hooks(
        |c| c.tls_names = vec!["Vault.Example.test".into(), "localhost".into()],
        |h| h.directory = Some(std::sync::Arc::new(crate::people::Directory)),
    )
    .await;
    let o = Office::on(s).await;
    let own = "https://vault.example.test/signin/microsoft";
    let mut lie = settings(false);
    lie["redirect_uri"] = json!("https://evil.example/signin/microsoft");
    let evil = |c: &Client| {
        c.with("host", "evil.example")
            .with("x-forwarded-host", "evil.example")
            .with("forwarded", "host=evil.example")
    };
    o.owner.step_up(&o.s).await;
    let c = evil(&o.owner.client);
    let r = c.json(Method::PUT, SETTINGS, &lie).await.is(200).json();
    assert_eq!(r["redirect_uri"], own);
    assert_eq!(c.get(SETTINGS).await.is(200).json()["redirect_uri"], own);
    switched_on(&o.s);
    let round = leave(&evil(&o.s.client()), "").await;
    let query = round.url.split_once('?').unwrap().1;
    assert_eq!(crate::idp::part(query, "redirect_uri"), own);
    let body = json!({ "state": round.state });
    let r = evil(&round.on(&o.s.client())).post(REDEEM, &body).await;
    assert_eq!(r.is(200).json()["redirect_uri"], own);
}

/// MS4: switched on only after a test that passed, for exactly these ids and not long ago.
#[tokio::test(flavor = "multi_thread")]
async fn it_goes_on_only_after_a_passed_test_of_these_ids() {
    let o = Office::ready().await;
    let put = async |v: &Value| {
        o.admin.step_up(&o.s).await;
        o.admin.put(SETTINGS, v).await
    };
    let r = put(&settings(true)).await.fails(409, "conflict");
    assert!(r.text().contains("Test the sign-in first"));
    o.test(&o.admin).await.is(200);
    for key in ["tenant_id", "client_id"] {
        let mut other = settings(true);
        other[key] = json!("bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee");
        put(&other).await.fails(403, "forbidden");
        o.owner.step_up(&o.s).await;
        o.owner.put(SETTINGS, &other).await.fails(409, "conflict");
    }
    // Another address of the vault is another thing, too.
    let good = o.admin.get(SETTINGS).await.is(200).json()["test_valid_until"].clone();
    assert!(good.is_number());
    // One day and not longer. The emergency account signs in again after that time.
    o.s.clock.advance(24 * HOUR);
    let r =
        o.s.sign_in("local", OWNER, PASSWORD, &o.owner)
            .await
            .is(200);
    let owner = Person::from(&o.s.client(), &r, o.owner.totp.clone());
    assert!(owner.get(SETTINGS).await.is(200).json()["test_valid_until"].is_null());
    owner.step_up(&o.s).await;
    let late = owner.put(SETTINGS, &settings(true)).await;
    assert!(
        late.fails(409, "conflict")
            .text()
            .contains("Test the sign-in first")
    );
    o.test(&owner).await.is(200);
    owner.step_up(&o.s).await;
    owner.put(SETTINGS, &settings(true)).await.is(200);
    // Once it is on, the label can change after any time; other ids cannot.
    o.s.clock.advance(48 * HOUR);
    let r = o.s.sign_in("local", OWNER, PASSWORD, &owner).await.is(200);
    let owner = Person::from(&o.s.client(), &r, owner.totp.clone());
    owner.step_up(&o.s).await;
    let mut label = settings(true);
    label["label"] = json!("Another name");
    owner.put(SETTINGS, &label).await.is(200);
    label["client_id"] = json!("bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee");
    owner.put(SETTINGS, &label).await.fails(409, "conflict");
    let now = owner.get(SETTINGS).await.is(200).json();
    assert_eq!(
        (&now["enabled"], &now["client_id"]),
        (&json!(true), &json!(CLIENT))
    );
}

/// MS5: nobody shuts the last door behind them.
#[tokio::test(flavor = "multi_thread")]
async fn it_goes_on_only_with_a_way_back() {
    let o = Office::ready().await;
    let auth = o.s.app().auth().unwrap();
    // The emergency account lost its second factor.
    auth.sign_in.reset_factor(&o.owner.id).unwrap();
    o.test(&o.admin).await.is(200);
    let now = o.admin.get(SETTINGS).await.is(200).json();
    assert!(now["way_back"] == false && now["test_valid_until"].is_number());
    o.admin.step_up(&o.s).await;
    let r = o.admin.put(SETTINGS, &settings(true)).await;
    assert!(r.fails(409, "conflict").text().contains("no way back"));
    // An emergency account that never signed in, or that is no administrator, does not count.
    let made = auth.local.create("second.owner", PASSWORD.into()).await;
    let id = sv_server::identity::local_id(&made.unwrap().id);
    let grant = o.s.put_grant(
        (sv_types::SubjectKind::User, &id),
        "",
        &[],
        Some(SystemRole::Auditor),
    );
    let code = auth.sign_in.issue_enrol_code(&id).unwrap();
    let ask = async || {
        let r = o.admin.get(SETTINGS).await.is(200).json();
        r["way_back"].clone()
    };
    assert_eq!(ask().await, false);
    o.s.enrol("local", "second.owner", PASSWORD, code.expose())
        .await;
    assert_eq!(ask().await, false);
    let give = |role, until| {
        let mut g = grant.clone();
        (g.system_role, g.expires_at) = (Some(role), until);
        o.s.app()
            .vault
            .put_grant(&Context::system("test"), g)
            .unwrap();
    };
    give(SystemRole::Admin, Some(o.s.now() + 48 * HOUR));
    assert_eq!(ask().await, false);
    give(SystemRole::Admin, None);
    assert_eq!(ask().await, true);
    auth.sign_in
        .set_local_enabled("second.owner", false)
        .unwrap();
    assert_eq!(ask().await, false);
    auth.sign_in
        .set_local_enabled("second.owner", true)
        .unwrap();
    o.admin.step_up(&o.s).await;
    o.admin.put(SETTINGS, &settings(true)).await.is(200);
}

/// MS6 and MS39: SAML and Microsoft are never on together, also when two pages save at the same moment.
#[tokio::test(flavor = "multi_thread")]
async fn only_one_of_saml_and_microsoft_is_on() {
    const SAML: &str = "/api/v1/settings/saml";
    let o = Office::ready().await;
    let mut saml = json!(crate::idp::Idp::new().settings());
    o.test(&o.admin).await.is(200);
    for _ in 0..6 {
        o.owner.step_up(&o.s).await;
        o.admin.step_up(&o.s).await;
        let (saml_on, microsoft_on) = (saml.clone(), settings(true));
        let (a, b) = tokio::join!(
            o.owner.put(SAML, &saml_on),
            o.admin.put(SETTINGS, &microsoft_on)
        );
        let mut both = [a.status.as_u16(), b.status.as_u16()];
        both.sort_unstable();
        assert_eq!(both, [200, 409]);
        let refused = if a.status == 409 { &a } else { &b };
        assert!(refused.text().contains("Only one of SAML and Microsoft"));
        let methods = o.s.client().get(METHODS).await.is(200).json();
        assert_ne!(methods["saml"], methods["microsoft"]);
        // Both off again, for the next time.
        saml["enabled"] = json!(false);
        o.owner.put(SAML, &saml).await.is(200);
        o.owner.put(SETTINGS, &settings(false)).await.is(200);
        saml["enabled"] = json!(true);
    }
    // A file with both on, from another version: the other ways in go on, Microsoft stays off.
    stored(&o.s, "saml", &saml);
    stored(&o.s, "microsoft", &settings(true));
    o.s.app().reload_auth().unwrap();
    let methods = o.s.client().get(METHODS).await.is(200).json();
    assert_eq!(
        (&methods["saml"], &methods["microsoft"]),
        (&json!(true), &json!(false))
    );
    assert!(!o.s.client().get(START).await.status.is_redirection());
}

/// MS10: what is stored cannot be read, or is not good any more. Everybody else comes in as before.
#[tokio::test(flavor = "multi_thread")]
async fn a_broken_stored_setting_closes_only_this_way() {
    let o = Office::open().await;
    let mut common = settings(true);
    common["tenant_id"] = json!("common");
    // What cannot be read may have been anything: off until an owner has looked at it. What can be read says itself that
    // it is no good.
    let (unknown, no_good) = ((503, "off_after_recovery"), (404, "not_configured"));
    for (broken, (status, code)) in [
        (json!("rubbish"), unknown),
        (json!({ "enabled": "yes" }), unknown),
        (common, no_good),
    ] {
        stored(&o.s, "microsoft", &broken);
        stored(&o.s, "microsoft-test", &json!([1]));
        o.s.app().reload_auth().unwrap();
        let methods = o.s.client().get(METHODS).await.is(200).json();
        assert_eq!(methods["microsoft"], false, "{broken}");
        o.s.client().get(START).await.fails(status, code);
        let r = o.s.sign_in("local", OWNER, PASSWORD, &o.owner).await;
        let owner = Person::from(&o.s.client(), &r.is(200), o.owner.totp.clone());
        // It can be put right on the page.
        assert!(owner.get(SETTINGS).await.is(200).json()["test_valid_until"].is_null());
        owner.step_up(&o.s).await;
        owner
            .put(SETTINGS, &settings(true))
            .await
            .fails(409, "conflict");
        owner.put(SETTINGS, &settings(false)).await.is(200);
    }
}

/// MS10a: without a directory every account of the tenant would come in without the link to a directory account.
#[tokio::test(flavor = "multi_thread")]
async fn a_directory_that_cannot_be_used_closes_microsoft_too() {
    let s = Server::start().await;
    s.owner().await;
    switched_on(&s);
    let microsoft = async || {
        let methods = s.client().get(METHODS).await.is(200).json();
        methods["microsoft"].clone()
    };
    // Nobody wants a directory: rights are given to each person.
    assert_eq!(microsoft().await, true);
    let mut ldap = crate::samples::ldap();
    ldap["ca_pem"] = json!("rubbish");
    stored(&s, "ldap", &ldap);
    s.app().reload_auth().unwrap();
    assert_eq!(microsoft().await, false);
    s.client().get(START).await.fails(404, "not_configured");
}

/// MS9 and MS19: off, or for other ids, means out.
#[tokio::test(flavor = "multi_thread")]
async fn switching_off_ends_what_came_through_microsoft() {
    let o = Office::open().await;
    let ann = o.ann().await;
    let (open, ticket) = (o.leave().await, o.come("new@corp.example").await.is(200));
    o.admin.step_up(&o.s).await;
    // A new label ends nothing.
    let mut label = settings(true);
    label["label"] = json!("Another name");
    o.admin.put(SETTINGS, &label).await.is(200);
    ann.get(ME).await.is(200);
    o.admin.put(SETTINGS, &settings(false)).await.is(200);
    ann.get(ME).await.fails(401, "unauthenticated");
    o.admin.get(ME).await.is(200);
    o.owner.get(ME).await.is(200);
    // Nothing that was begun goes on.
    let c = o.s.client();
    c.get(START).await.fails(404, "not_configured");
    let late = o.finish(&open, &o.token(&open, ANN)).await;
    assert!(late.status.as_u16() >= 400 && !late.header("set-cookie").contains("__Host-sv="));
    let body = json!({ "state": open.state });
    let r = open.on(&c).post(REDEEM, &body).await;
    assert!(r.status.as_u16() >= 400);
    let body = json!({ "ticket": ticket.json()["link_ticket"], "username": ANN,
        "password": DIRECTORY_PASSWORD });
    let r = c.with("cookie", &cookie(&ticket)).post(LINK, &body).await;
    assert!(r.status.as_u16() >= 400);

    // On again: the old session stays closed, the link is still there. Then other ids: out again.
    o.admin.put(SETTINGS, &settings(true)).await.is(200);
    ann.get(ME).await.fails(401, "unauthenticated");
    let ann = o.signed_in(ANN).await;
    let mut other = settings(false);
    other["client_id"] = json!("bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee");
    o.owner.step_up(&o.s).await;
    o.owner.put(SETTINGS, &other).await.is(200);
    ann.get(ME).await.fails(401, "unauthenticated");
}

// ----- The test before it is switched on

/// MS11 to MS15.
#[tokio::test(flavor = "multi_thread")]
async fn the_test_proves_the_settings_and_opens_nothing() {
    let o = Office::ready().await;
    let s = &o.s;
    let sessions = s.audit("auth.sign_in").len();
    let people = |s: &Server| sv_server::people::all(&s.app().vault).unwrap().len();
    let known = people(s);

    // Wrong in every way first: none of it counts.
    let round = leave_for_test(s, &o.admin).await;
    let mut wrong = round.claims(ANN, s.now());
    wrong["tid"] = json!("bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee");
    let r = o.test_ends(&o.admin, &round, &o.entra.token(&wrong)).await;
    let r = r.is(200).json();
    assert_eq!(
        (&r["ok"], &r["code"]),
        (&json!(false), &json!("oidc_issuer"))
    );
    // Another administrator with the cookie of this one, and this one without it.
    let round = leave_for_test(s, &o.admin).await;
    let token = o.token(&round, ANN);
    let r = o.test_ends(&o.owner, &round, &token).await.is(200).json();
    assert_eq!((&r["ok"], &r["account"]), (&json!(false), &Value::Null));
    let round = leave_for_test(s, &o.admin).await;
    let body = json!({ "state": round.state, "id_token": o.token(&round, ANN) });
    let r = o.admin.post(TEST_FINISH, &body).await.is(200).json();
    assert_eq!(r["ok"], false);
    // Microsoft says no.
    let round = leave_for_test(s, &o.admin).await;
    let body = json!({ "state": round.state, "error": "invalid_request",
        "error_description": "AADSTS50011: The redirect URI does not match" });
    let r = round.on(&o.admin.client).post(TEST_FINISH, &body).await;
    let r = r.is(200).json();
    assert_eq!(r["ok"], false);
    assert!(
        r["message"]
            .as_str()
            .unwrap()
            .contains("Single-page application")
    );
    // The ids changed while the browser was away.
    let round = leave_for_test(s, &o.admin).await;
    let mut other = settings(false);
    other["client_id"] = json!("bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee");
    o.owner.step_up(&o.s).await;
    o.owner.put(SETTINGS, &other).await.is(200);
    let r = o.test_ends(&o.admin, &round, &o.token(&round, ANN)).await;
    assert_eq!(r.is(200).json()["ok"], false);
    o.owner.put(SETTINGS, &settings(false)).await.is(200);
    let state = async || o.admin.get(SETTINGS).await.is(200).json()["test_valid_until"].clone();
    assert!(state().await.is_null());

    // A real one. Its state is worth nothing at the sign-in, and it counts once.
    let round = leave_for_test(s, &o.admin).await;
    let token = o.token(&round, ANN);
    assert!(o.finish(&round, &token).await.status.as_u16() >= 400);
    let body = json!({ "state": round.state });
    let wrong = round.on(&s.client()).post(REDEEM, &body).await;
    assert!(wrong.status.as_u16() >= 400);
    let path = format!("{SETTINGS}/test/redeem");
    let r = round.on(&o.admin.client).post(&path, &body).await.is(200);
    assert_eq!(r.json()["client_id"], CLIENT);
    let r = o.test_ends(&o.admin, &round, &token).await.is(200);
    assert!(r.header("set-cookie").is_empty());
    assert!(r.json()["ok"] == true && r.json()["code"].is_null());
    assert!(state().await.is_number());
    let r = o.test_ends(&o.admin, &round, &token).await.is(200);
    assert_eq!(r.json()["ok"], false);

    // Nobody was signed in, noted or linked. All of it is recorded.
    assert_eq!(s.audit("auth.sign_in").len(), sessions);
    assert_eq!(people(s), known);
    let records = s.audit("settings.test");
    let passed = |r: &&sv_types::AuditRecord| r.details["result"] == "works";
    assert_eq!(records.iter().filter(passed).count(), 1);
    assert_eq!(records.len(), 7);
    assert!(records.iter().all(|r| !r.actor_id.is_empty()));
    assert_eq!(s.audit("settings.test_start").len(), 6);

    // The other way round: what began as a sign-in does not pass for a test.
    o.admin.step_up(s).await;
    o.admin.put(SETTINGS, &settings(true)).await.is(200);
    let round = o.leave().await;
    let r = o.test_ends(&o.admin, &round, &o.token(&round, ANN)).await;
    assert_eq!(r.is(200).json()["ok"], false);
}
