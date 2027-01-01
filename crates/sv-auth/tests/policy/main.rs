//! The cases of "Only the identity provider, and a second factor that is seen" in `docs/tests/sv-auth.md`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod microsoft;
mod saml;

use microsoft::*;
use saml::{Answer, Idp};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use sv_auth::ldap::{AccountGate, PasswordDirectory};
use sv_auth::oidc::Administrators;
use sv_auth::saml::{SamlService, SamlStart};
use sv_auth::session::{LinkResult, StepUpPurpose};
use sv_auth::signin::{
    FirstFactor, OidcOutcome, OnlyProvider, Proved, Realm, SamlOutcome, SignInPolicy,
};
use sv_auth::{AuthError, Clock, Principal, Refusal, Secret, Store, Table};
use sv_types::{AuthMethod, SamlSettings};

const METHODS: &str = "http://schemas.microsoft.com/claims/authnmethodsreferences";
const MULTIPLE: &str = "http://schemas.microsoft.com/claims/multipleauthn";
const REFEDS: &str = "https://refeds.org/profile/mfa";
const PASSWORD_ONLY: &str =
    "http://schemas.microsoft.com/ws/2008/06/identity/authenticationmethod/password";

/// Accounts by name, all with one password.
struct Directory {
    accounts: Mutex<HashMap<String, Principal>>,
    down: AtomicBool,
    password: Secret,
}

impl Directory {
    fn new() -> Arc<Self> {
        let account = |n: &str| {
            let id = format!("ldap:corp.test|{n}");
            let login = format!("{n}@corp.test");
            Principal::new(id, AuthMethod::Ldap, login, n.into(), Vec::new())
        };
        let names = ["ann", "bob"];
        Arc::new(Self {
            accounts: Mutex::new(names.map(|n| (n.to_owned(), account(n))).into()),
            down: AtomicBool::new(false),
            password: sv_auth::crypto::random_token().unwrap(),
        })
    }

    fn answer(&self, found: Option<Principal>) -> Result<Principal, AuthError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(AuthError::Unavailable("ldap_connection"));
        }
        Ok(found.ok_or(Refusal::UnknownAccount)?)
    }
}

type Found<'a> = Pin<Box<dyn Future<Output = Result<Principal, AuthError>> + Send + 'a>>;

impl PasswordDirectory for Directory {
    fn directory_id(&self) -> &str {
        "corp.test"
    }

    fn check<'a>(
        &'a self,
        username: &'a str,
        password: &'a Secret,
        gate: &'a dyn AccountGate,
    ) -> Found<'a> {
        let found = self.accounts.lock().unwrap().get(username).cloned();
        let closed = found.as_ref().is_some_and(|a| !gate.admit(&a.id));
        let answer = match self.password.matches(password.expose()) {
            _ if closed => Err(Refusal::BadCredentials.into()),
            true => self.answer(found),
            false => Err(Refusal::BadCredentials.into()),
        };
        Box::pin(async move { answer })
    }

    fn look_up<'a>(&'a self, id: &'a str) -> Found<'a> {
        let all = self.accounts.lock().unwrap();
        let answer = self.answer(all.values().find(|a| a.id == id).cloned());
        Box::pin(async move { answer })
    }
}

fn only(world: &World, since: i64) -> SignInPolicy {
    let owners: Arc<dyn Administrators> = world.admins.clone();
    SignInPolicy {
        only_provider: Some(OnlyProvider { since, owners }),
        proved: None,
    }
}

fn proved(classes: &[&str]) -> SignInPolicy {
    SignInPolicy {
        only_provider: None,
        proved: Some(Proved {
            classes: classes.iter().map(|c| (*c).to_owned()).collect(),
        }),
    }
}

/// A SAML provider that signs what the tests give it, on the records and the clock of `world`.
struct Provider {
    idp: Idp,
    service: Arc<SamlService>,
}

impl Provider {
    fn new(world: &World) -> Self {
        let idp = Idp::rsa(saml::T0 - 1_000_000_000, saml::T0 + 100_000_000_000);
        let settings = SamlSettings {
            enabled: true,
            label: "Provider".into(),
            entity_id: saml::ENTITY.into(),
            acs_url: saml::ACS.into(),
            idp_metadata_xml: saml::metadata(&[&idp], saml::SSO),
            group_attribute: String::new(),
            object_guid_claim: saml::GUID.into(),
            idp_cert_expiry: Vec::new(),
            step_up_tolerance_seconds: 60,
        };
        let service = SamlService::new(&settings, world.store.clone(), world.clock.clone());
        Self {
            idp,
            service: Arc::new(service.unwrap()),
        }
    }

    /// The whole way: the request, and the answer after `change`, and after `spoil` on the signed text.
    fn come_as(
        &self,
        world: &World,
        change: impl FnOnce(&mut Answer),
        spoil: impl FnOnce(String) -> String,
    ) -> Result<SamlOutcome, AuthError> {
        let start = world.s.saml_start(ip(1), None)?;
        self.answer(world, start, change, spoil)
    }

    fn answer(
        &self,
        world: &World,
        start: SamlStart,
        change: impl FnOnce(&mut Answer),
        spoil: impl FnOnce(String) -> String,
    ) -> Result<SamlOutcome, AuthError> {
        let url = url::Url::parse(start.redirect_url.expose()).unwrap();
        let relay = url.query_pairs().find(|(k, _)| k == "RelayState");
        let relay = relay.unwrap().1.into_owned();
        let key = sv_auth::crypto::sha256_hex(relay.as_bytes());
        let row = world
            .store
            .get(Table::SamlRequest, &key, world.clock.now_ms());
        let row: Value = serde_json::from_slice(&row.unwrap().unwrap()).unwrap();
        let mut answer = Answer::new(row["request_id"].as_str().unwrap(), world.clock.now_ms());
        change(&mut answer);
        let xml = spoil(answer.xml(&self.idp));
        world
            .s
            .saml_finish(&saml::post(&xml), &relay, start.browser.expose())
    }

    fn come(
        &self,
        world: &World,
        change: impl FnOnce(&mut Answer),
    ) -> Result<SamlOutcome, AuthError> {
        self.come_as(world, change, |xml| xml)
    }

    fn ask(&self, world: &World, change: impl FnOnce(&mut Answer)) -> FirstFactor {
        match self.come(world, change).unwrap() {
            SamlOutcome::FactorNeeded { first, .. } => *first,
            other => panic!("no code was asked for: {other:?}"),
        }
    }
}

impl Provider {
    /// A step-up of the session behind `token`, answered after `change`.
    fn step_up(
        &self,
        world: &World,
        token: &Secret,
        purpose: StepUpPurpose,
        change: impl FnOnce(&mut Answer),
    ) -> Result<SamlOutcome, AuthError> {
        let start = world.s.saml_step_up(token.expose(), purpose, ip(1), None)?;
        self.answer(world, start, change, |xml| xml)
    }
}

fn signed_in(outcome: Result<SamlOutcome, AuthError>) -> bool {
    matches!(outcome.unwrap(), SamlOutcome::SignedIn { .. })
}

fn multiple(a: &mut Answer) {
    a.attribute(METHODS, &[PASSWORD_ONLY, MULTIPLE]);
}

#[test]
fn sp1_sp6_proof_in_the_signed_saml_answer_opens_the_session_at_once() {
    let world = World::new(None, saml::T0);
    let provider = Provider::new(&world);
    let service = || Some(provider.service.clone());
    let off = world.ruled(None, SignInPolicy::default(), service());
    assert!(signed_in(provider.come(&off, |_| {})));

    let on = world.ruled(None, proved(&[]), service());
    assert!(signed_in(provider.come(&on, multiple)));
    assert!(signed_in(provider.come(&on, |a| a.class = REFEDS.into())));
}

#[test]
fn sp8_anything_else_asks_for_the_code_of_the_app() {
    let world = World::new(None, saml::T0);
    let provider = Provider::new(&world);
    // A class that the owner named counts for Microsoft tokens only.
    let on = world.ruled(
        None,
        proved(&[PASSWORD_ONLY]),
        Some(provider.service.clone()),
    );
    let long = "x".repeat(300);
    let many = vec![MULTIPLE; 33];
    let changes: [&dyn Fn(&mut Answer); 7] = [
        &|_| {},
        &|a| a.attribute(METHODS, &[PASSWORD_ONLY]),
        &|a| a.attribute("http://example.test/other", &[MULTIPLE, REFEDS]),
        &|a| a.attribute(METHODS, &[MULTIPLE, &long]),
        &|a| a.attribute(METHODS, &many),
        &|a| {
            multiple(a);
            a.attributes.push((METHODS.into(), vec![MULTIPLE.into()]));
        },
        &|a| {
            a.class = REFEDS.into();
            a.statements = 2;
        },
    ];
    for (n, change) in changes.iter().enumerate() {
        let outcome = provider.come(&on, change);
        // A doubled attribute or statement may be refused as a whole, which opens nothing either.
        let asked = matches!(outcome, Ok(SamlOutcome::FactorNeeded { .. }));
        assert!(
            asked || (n >= 5 && outcome.is_err()),
            "case {n}: {outcome:?}"
        );
    }
}

#[test]
fn sp10_proof_outside_the_signature_does_not_count() {
    let world = World::new(None, saml::T0);
    let provider = Provider::new(&world);
    let on = world.ruled(None, proved(&[]), Some(provider.service.clone()));
    let statement = format!(
        "<saml2:AttributeStatement xmlns:saml2=\"urn:oasis:names:tc:SAML:2.0:assertion\">\
         <saml2:Attribute Name=\"{METHODS}\"><saml2:AttributeValue>{MULTIPLE}\
         </saml2:AttributeValue></saml2:Attribute></saml2:AttributeStatement>"
    );
    // Beside the signed assertion, and inside it after it was signed.
    for before in ["</saml2p:Response>", "</saml2:Assertion>"] {
        let outcome = provider.come_as(
            &on,
            |_| {},
            |xml| {
                let end = if xml.contains(before) {
                    before.to_owned()
                } else {
                    before
                        .replace("saml2p:", "samlp:")
                        .replace("saml2:", "saml:")
                };
                assert!(xml.contains(&end), "{end} is not in the answer");
                xml.replacen(&end, &format!("{statement}{end}"), 1)
            },
        );
        assert!(
            !matches!(outcome, Ok(SamlOutcome::SignedIn { .. })),
            "{before}"
        );
    }
}

#[test]
fn sp11_sp12_the_code_of_the_app_opens_the_session_once() {
    let world = World::new(None, saml::T0);
    let provider = Provider::new(&world);
    let on = world.ruled(None, proved(&[]), Some(provider.service.clone()));

    let first = provider.ask(&on, |_| {});
    assert!(!first.enrolled);
    let ticket = first.ticket.expose();
    // Without the one-time code of an administrator nothing is enrolled.
    assert!(on.s.enrol_begin(ticket, "00000000", ip(1)).is_err());
    let session = on.second(&first).unwrap();
    assert_eq!(session.session.principal.method, AuthMethod::Saml);
    on.s.sessions()
        .check(session.token.expose(), false)
        .unwrap();

    let again = provider.ask(&on, |_| {});
    assert!(again.enrolled);
    on.second(&again).unwrap();
    let code = on.code_of(again.principal.factor_key());
    let used = on.s.second_factor(again.ticket.expose(), &code, ip(1));
    assert_eq!(why(used), Some(Refusal::TicketInvalid));
}

#[test]
fn sp13_wrong_codes_end_the_ticket() {
    let world = World::new(None, saml::T0);
    let provider = Provider::new(&world);
    let on = world.ruled(None, proved(&[]), Some(provider.service.clone()));
    on.second(&provider.ask(&on, |_| {})).unwrap();

    let first = provider.ask(&on, |_| {});
    let (ticket, key) = (first.ticket.expose(), first.principal.factor_key());
    for _ in 0..5 {
        assert!(on.s.second_factor(ticket, "000000", ip(1)).is_err());
        on.clock.advance(60_000);
    }
    let right = on.s.second_factor(ticket, &on.code_of(key), ip(1));
    assert!(right.is_err());
}

#[test]
fn sp14_a_ticket_opens_nothing_after_saml_is_switched_off() {
    let world = World::new(None, saml::T0);
    let provider = Provider::new(&world);
    let on = world.ruled(None, proved(&[]), Some(provider.service.clone()));
    on.second(&provider.ask(&on, |_| {})).unwrap();
    let first = provider.ask(&on, |_| {});

    let off = world.ruled(None, proved(&[]), None);
    let code = off.code_of(first.principal.factor_key());
    let done = off.s.second_factor(first.ticket.expose(), &code, ip(1));
    assert_eq!(why(done), Some(Refusal::TicketInvalid));
}

#[tokio::test]
async fn sp2_sp3_only_the_emergency_account_of_an_owner_keeps_the_password() {
    let directory = Directory::new();
    let shared: Arc<dyn PasswordDirectory> = directory.clone();
    let world = World::new(Some(shared.clone()), saml::T0);
    let password = sv_auth::crypto::random_token().unwrap();
    let mut accounts = Vec::new();
    for name in ["root", "helper"] {
        world.local.create(name, password.clone()).await.unwrap();
        let (session, _) = world
            .with_password(Realm::BreakGlass, name, &password)
            .await;
        world.make_admin(&session);
        accounts.push(session);
    }
    let (owner, helper) = (&accounts[0], &accounts[1]);
    world.no_owner(&helper.session.principal.person);

    let on = world.ruled(Some(shared), only(&world, 1), None);
    for (realm, name, secret) in [
        (Realm::Directory, "ann", &directory.password),
        (Realm::BreakGlass, "helper", &password),
    ] {
        let refused = on.s.password(realm, name, secret, ip(2)).await;
        let error = refused.unwrap_err();
        assert_eq!(error.refusal(), Some(Refusal::PasswordSignInOff), "{name}");
        assert_eq!(Refusal::PasswordSignInOff.code(), "password_sign_in_off");
    }
    // A wrong password does not tell that the way is off.
    let wrong =
        on.s.password(Realm::Directory, "ann", &password, ip(2))
            .await;
    assert_eq!(why(wrong), Some(Refusal::BadCredentials));

    let first =
        on.s.password(Realm::BreakGlass, "root", &password, ip(3))
            .await;
    let session = on.second(&first.unwrap()).unwrap();
    assert_eq!(session.session.principal.id, owner.session.principal.id);
}

#[tokio::test]
async fn sp4_sp5_the_switch_ends_what_the_refused_ways_left_open() {
    let directory = Directory::new();
    let shared: Arc<dyn PasswordDirectory> = directory.clone();
    let world = World::new(Some(shared.clone()), saml::T0);
    let owner = world.root("root").await;
    let nodir = world.ruled(None, SignInPolicy::default(), None);
    nodir.accept(&owner, &[&MAIN]);
    let sso = nodir.session(&MAIN, CARL).await;
    let secret = &directory.password;
    let (person, _) = world.with_password(Realm::Directory, "ann", secret).await;
    let (switcher, _) = world.with_password(Realm::Directory, "bob", secret).await;
    let waiting = world.s.password(Realm::Directory, "ann", secret, ip(1));
    let waiting = waiting.await.unwrap();
    let sessions = world.s.sessions();
    sessions.keep(switcher.token.expose(), 7).unwrap();
    let open = |w: &World, t: &Secret| w.s.sessions().check(t.expose(), false).is_ok();
    let without = world.ruled(None, only(&world, 7), None);
    assert!(
        open(&without, &sso.token),
        "the single sign-on session ended"
    );
    let on = world.ruled(Some(shared.clone()), only(&world, 7), None);
    assert!(!open(&on, &person.token), "a directory session stayed");
    assert!(open(&on, &owner.token));
    assert!(open(&on, &switcher.token));

    // The ticket of the refused way opens nothing, and the code stays unused.
    let code = on.code_of(waiting.principal.factor_key());
    let done = on.s.second_factor(waiting.ticket.expose(), &code, ip(1));
    assert_eq!(why(done), Some(Refusal::PasswordSignInOff));
    let off = world.ruled(Some(shared.clone()), SignInPolicy::default(), None);
    off.s
        .second_factor(waiting.ticket.expose(), &code, ip(1))
        .unwrap();

    // Kept for one switch only.
    let later = world.ruled(Some(shared), only(&world, 8), None);
    assert!(!open(&later, &switcher.token));
}

#[tokio::test]
async fn sp7_sp9_the_claims_of_a_microsoft_token() {
    let world = World::new(None, saml::T0);
    let admin = world.root("root").await;
    world.accept(&admin, &[&MAIN]);
    let off = world.come_as(&MAIN, CARL, |_| {}).await.unwrap();
    assert!(matches!(off, OidcOutcome::SignedIn { .. }), "SP1");

    let on = world.ruled(None, proved(&["c1"]), None);
    let yes = [
        json!({"amr": ["pwd", "mfa"]}),
        json!({"acr": "c1"}),
        json!({"acrs": ["c9", "c1"]}),
    ];
    for extra in &yes {
        let outcome = on.come_as(&MAIN, CARL, |c| merge(c, extra)).await.unwrap();
        assert!(matches!(outcome, OidcOutcome::SignedIn { .. }), "{extra}");
    }
    let no = [
        json!({}),
        json!({"amr": "mfa"}),
        json!({"amr": ["pwd"]}),
        json!({"amr": ["mfa", 1]}),
        json!({"amr": ["mfa", "x".repeat(300)]}),
        json!({"amr": vec!["mfa"; 33]}),
        json!({"amr": {"mfa": true}}),
        json!({"acr": "C1"}),
        json!({"acr": ["c1"]}),
        json!({"acrs": "c1"}),
        json!({"mfa": true}),
    ];
    for extra in &no {
        let outcome = on.come_as(&MAIN, CARL, |c| merge(c, extra)).await.unwrap();
        assert!(
            matches!(outcome, OidcOutcome::FactorNeeded { .. }),
            "{extra}"
        );
    }

    // SP9: twice in one token, and SP10: changed after signing.
    let round = on.start();
    let claims = on.claims(CARL, &round).to_string();
    let header = json!({"typ": "JWT", "alg": "RS256", "kid": MAIN.kid}).to_string();
    let twice = claims.replacen('{', "{\"amr\":[\"pwd\"],\"amr\":[\"mfa\"],", 1);
    assert!(
        on.finish(&round, &MAIN.token_of(&header, &twice))
            .await
            .is_err()
    );

    let round = on.start();
    let mut claims = on.claims(CARL, &round);
    let signed = MAIN.token(&claims);
    merge(&mut claims, &json!({"amr": ["mfa"]}));
    let other = MAIN.token(&claims);
    let parts: Vec<&str> = signed.split('.').collect();
    let changed = format!(
        "{}.{}.{}",
        parts[0],
        other.split('.').nth(1).unwrap(),
        parts[2]
    );
    assert!(on.finish(&round, &changed).await.is_err());
}

fn merge(claims: &mut Value, extra: &Value) {
    for (k, v) in extra.as_object().unwrap() {
        claims[k.as_str()] = v.clone();
    }
}

/// How many sessions the records hold.
fn sessions_in(world: &World) -> usize {
    let all = world.store.list(Table::Session, world.clock.now_ms());
    all.unwrap().len()
}

#[tokio::test]
async fn sp15_a_link_that_waits_opens_no_session() {
    let directory = Directory::new();
    let shared: Arc<dyn PasswordDirectory> = directory.clone();
    let world = World::new(Some(shared.clone()), saml::T0);
    let owner = world.root("root").await;
    let nodir = world.ruled(None, SignInPolicy::default(), None);
    nodir.accept(&owner, &[&MAIN]);
    let on = world.ruled(Some(shared), only(&world, 7), None);
    let secret = &directory.password;

    // Somebody at Microsoft with the name and the password of another person: first with an enrolment, then with
    // the code of the app that stays.
    for enrolled in [false, true] {
        let before = sessions_in(&world);
        let ticket = on.ticket(CARL).await;
        let first = on.begin(&ticket, "bob", secret, 1).await.unwrap();
        assert_eq!(first.enrolled, enrolled);
        let done = on.second(&first);
        assert_eq!(sessions_in(&world), before, "a session was opened");
        assert_eq!(why(done), Some(Refusal::LinkWaits));
        let waiting = on.s.oidc_link_requests(owner.token.expose()).unwrap();
        assert_eq!(waiting.len(), 1);
    }

    // Names that agree make the link at once, and that opens the session.
    let made = on.ask_link(BOB, "bob", secret).await;
    assert_eq!(made.link, Some(LinkResult::Made));
    let open = on.s.sessions().check(made.token.expose(), false);
    open.unwrap();
}

#[tokio::test]
async fn sp16_a_right_password_that_the_rules_refuse_counts_as_a_try() {
    let directory = Directory::new();
    let shared: Arc<dyn PasswordDirectory> = directory.clone();
    let world = World::new(Some(shared.clone()), saml::T0);
    let on = world.ruled(Some(shared), only(&world, 7), None);
    let mut throttled = false;
    for _ in 0..30 {
        let secret = &directory.password;
        let done = on.s.password(Realm::Directory, "bob", secret, ip(2));
        if matches!(done.await, Err(AuthError::Throttled { .. })) {
            throttled = true;
            break;
        }
    }
    assert!(throttled, "the right password was booked as a success");
}

#[test]
fn sp17_a_step_up_by_the_provider_carries_proof() {
    use StepUpPurpose::{Critical, Enrol};
    let world = World::new(None, saml::T0);
    let provider = Provider::new(&world);
    let service = || Some(provider.service.clone());
    let off = world.ruled(None, SignInPolicy::default(), service());
    let Ok(SamlOutcome::SignedIn { session, .. }) = provider.come(&off, |_| {}) else {
        panic!("no session before the switch")
    };
    let token = session.token;
    // Before the switch a password at the provider is enough for both purposes.
    for purpose in [Critical, Enrol] {
        provider.step_up(&off, &token, purpose, |_| {}).unwrap();
    }
    let seen = |w: &World| w.s.sessions().check(token.expose(), false).unwrap();
    assert!(seen(&off).enrol_until.is_some());

    // The switch: the session stays, what was confirmed without proof does not.
    let on = world.ruled(None, proved(&[]), service());
    let old = seen(&on);
    assert_eq!((old.step_up_until, old.enrol_until), (None, None));
    let enrol = on.s.enrol_from_session(&old);
    assert_eq!(why(enrol), Some(Refusal::StepUpRequired));
    for purpose in [Critical, Enrol] {
        let done = provider.step_up(&on, &token, purpose, |_| {});
        assert_eq!(why(done), Some(Refusal::ProofMissing), "{purpose:?}");
    }
    let old = seen(&on);
    assert_eq!((old.step_up_until, old.enrol_until), (None, None));

    // With proof, made now, both work.
    for purpose in [Critical, Enrol] {
        provider.step_up(&on, &token, purpose, multiple).unwrap();
    }
    on.s.enrol_from_session(&seen(&on)).unwrap();

    // A sign-in with the code of the app keeps its step-up over a reload of the rules.
    let first = provider.ask(&on, |a| a.name_id = "other@example.test".into());
    let coded = on.second(&first).unwrap();
    let again = world.ruled(None, proved(&[]), service());
    let coded = again.s.sessions().check(coded.token.expose(), false);
    assert!(coded.unwrap().step_up_until.is_some());
}
