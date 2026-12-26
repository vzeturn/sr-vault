//! SAML through the whole sign-in: session, step-up (S24) and enrolment from a SAML session.
use super::*;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use sv_auth::alert::{Alert, AlertSink};
use sv_auth::crypto::sha256_hex;
use sv_auth::ldap::{AccountGate, PasswordDirectory};
use sv_auth::local::{HashCost, LocalAccounts};
use sv_auth::oidc::{AccountChoice, Administrators, OidcService, OidcSettings};
use sv_auth::person::People;
use sv_auth::saml::SamlStart;
use sv_auth::session::{NewSession, SessionPolicy, Sessions, StepUpPurpose};
use sv_auth::signin::{SamlOutcome, SignIn, SignInParts};
use sv_auth::throttle::{Throttle, ThrottleConfig};
use sv_auth::ticket::Tickets;
use sv_auth::totp::{TotpPolicy, TotpService, code_for_tests};
use sv_auth::{Principal, Secret};

#[derive(Default)]
pub struct Alerts(pub Mutex<Vec<Alert>>);

impl AlertSink for Alerts {
    fn raise(&self, alert: Alert) {
        self.0.lock().unwrap().push(alert);
    }
}

/// Only its name matters here.
struct Directory;

impl PasswordDirectory for Directory {
    fn directory_id(&self) -> &str {
        "corp.test"
    }

    fn check<'a>(
        &'a self,
        _: &'a str,
        _: &'a Secret,
        _: &'a dyn AccountGate,
    ) -> Pin<Box<dyn Future<Output = Result<Principal, AuthError>> + Send + 'a>> {
        Box::pin(async { Err(Refusal::UnknownAccount.into()) })
    }

    fn look_up<'a>(
        &'a self,
        _: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Principal, AuthError>> + Send + 'a>> {
        Box::pin(async { Err(Refusal::UnknownAccount.into()) })
    }
}

pub struct Flow {
    pub signin: SignIn,
    pub clock: Arc<ManualClock>,
    pub alerts: Arc<Alerts>,
    /// Same store and clock, to read the request ids.
    pub world: World,
}

pub fn flow() -> Flow {
    flow_with(|_| None)
}

/// With Microsoft sign-in beside SAML.
fn flow_with(oidc: impl FnOnce(&World) -> Option<Arc<OidcService>>) -> Flow {
    let world = World::new();
    let oidc = oidc(&world);
    let (store, clock) = (world.store.clone(), world.clock.clone());
    let service = SamlService::new(
        &settings(metadata(&[&MAIN], SSO)),
        store.clone(),
        clock.clone(),
    );
    let cost = HashCost {
        memory_kib: 64,
        passes: 1,
        lanes: 1,
    };
    let alerts = Arc::new(Alerts::default());
    let signin = SignIn::new(SignInParts {
        throttle: Throttle::new(ThrottleConfig::default(), clock.clone()).unwrap(),
        directory: Some(Arc::new(Directory)),
        local: Arc::new(LocalAccounts::new(store.clone(), clock.clone(), cost).unwrap()),
        saml: Some(Arc::new(service.unwrap())),
        oidc,
        people: People::new(store.clone(), clock.clone()),
        tickets: Tickets::new(store.clone(), clock.clone()),
        totp: TotpService::new(
            store.clone(),
            clock.clone(),
            "Vault",
            TotpPolicy::default(),
            alerts.clone(),
        ),
        sessions: Sessions::new(store, clock.clone(), SessionPolicy::default()),
        alerts: alerts.clone(),
    });
    Flow {
        signin: signin.unwrap(),
        clock,
        alerts,
        world,
    }
}

impl Flow {
    /// Form post of the identity provider for a request: the answer and the RelayState.
    pub fn answer(&self, start: &SamlStart, change: impl FnOnce(&mut Answer)) -> (String, String) {
        let url = url::Url::parse(start.redirect_url.expose()).unwrap();
        let relay = url
            .query_pairs()
            .find(|(n, _)| n == "RelayState")
            .unwrap()
            .1;
        let now = sv_auth::Clock::now_ms(&*self.clock);
        let key = sha256_hex(relay.as_bytes());
        let row = self.world.store.get(Table::SamlRequest, &key, now);
        let state: serde_json::Value = serde_json::from_slice(&row.unwrap().unwrap()).unwrap();
        let mut a = Answer::new(state["request_id"].as_str().unwrap(), now);
        change(&mut a);
        (post(&a.xml(&MAIN)), relay.into_owned())
    }

    pub fn sign_in_as(&self, change: impl FnOnce(&mut Answer)) -> Result<NewSession, AuthError> {
        let start = self.signin.saml_start(ip(), None).unwrap();
        let (xml, relay) = self.answer(&start, change);
        let done = self
            .signin
            .saml_finish(&xml, &relay, start.browser.expose())?;
        match done {
            SamlOutcome::SignedIn { session, .. } => Ok(*session),
            SamlOutcome::SteppedUp { .. } => panic!("not a step-up"),
        }
    }

    pub fn sign_in(&self) -> NewSession {
        self.sign_in_as(|_| {}).unwrap()
    }

    pub fn step_up(
        &self,
        token: &str,
        change: impl FnOnce(&mut Answer),
    ) -> Result<SamlOutcome, AuthError> {
        self.step_up_for(StepUpPurpose::Critical, token, change)
    }

    pub fn step_up_for(
        &self,
        purpose: StepUpPurpose,
        token: &str,
        change: impl FnOnce(&mut Answer),
    ) -> Result<SamlOutcome, AuthError> {
        let start = self
            .signin
            .saml_step_up(token, purpose, ip(), None)
            .unwrap();
        let (xml, relay) = self.answer(&start, change);
        self.signin
            .saml_finish(&xml, &relay, start.browser.expose())
    }

    pub fn is_fresh(&self, token: &str) -> bool {
        let session = self.signin.sessions().check(token, false).unwrap();
        session.step_up_until.is_some()
    }

    /// Enrols from the session and returns the new one.
    pub fn enrol(&self, token: &str) -> Result<NewSession, AuthError> {
        let session = self.signin.sessions().check(token, false).unwrap();
        let start = self.signin.enrol_from_session(&session)?;
        let secret = start.enrolment.secret_base32.expose();
        let code = code_for_tests(secret, sv_auth::Clock::now_ms(&*self.clock)).unwrap();
        self.signin
            .enrol_confirm(start.ticket.expose(), &code, ip())
    }
}

#[test]
fn s24_step_up() {
    let f = flow();
    let new = f.sign_in();
    let token = new.token.expose();
    f.clock.advance(6 * 60_000);
    let fresh = || {
        f.signin
            .sessions()
            .check(token, true)
            .unwrap()
            .step_up_until
            .is_some()
    };
    assert!(!fresh());
    // The identity provider used its old sign-in instead of asking again.
    let r = f.step_up(token, |a| a.authn_instant -= 3 * 60_000);
    assert_eq!(r.unwrap_err().refusal(), Some(Refusal::StepUpTooOld));
    assert!(!fresh());
    // Another person signed in.
    let r = f.step_up(token, |a| a.attribute(OID, &["eve"]));
    assert_eq!(r.unwrap_err().refusal(), Some(Refusal::StepUpMismatch));
    assert!(!fresh());
    let r = f.step_up(token, |_| {}).unwrap();
    assert!(matches!(r, SamlOutcome::SteppedUp { .. }));
    assert!(fresh());
    // The session ended while the person was away.
    let start = f
        .signin
        .saml_step_up(token, StepUpPurpose::Critical, ip(), None)
        .unwrap();
    let (xml, relay) = f.answer(&start, |_| {});
    f.signin.sessions().close(token).unwrap();
    let r = f.signin.saml_finish(&xml, &relay, start.browser.expose());
    assert_eq!(r.unwrap_err().refusal(), Some(Refusal::SessionInvalid));
}

#[test]
fn a_step_up_asks_for_a_new_sign_in() {
    let f = flow();
    let new = f.sign_in();
    let session = f.signin.sessions().handle(new.token.expose());
    // World::open_for unpacks the request.
    let open = f.world.open_for(SamlPurpose::StepUp {
        session,
        purpose: StepUpPurpose::Critical,
    });
    assert!(!open.id.is_empty());
    let url = f
        .signin
        .saml_step_up(new.token.expose(), StepUpPurpose::Critical, ip(), None)
        .unwrap()
        .redirect_url;
    assert!(request_text(url.expose()).contains("ForceAuthn=\"true\""));
    let url = f.signin.saml_start(ip(), None).unwrap().redirect_url;
    assert!(!request_text(url.expose()).contains("ForceAuthn=\"true\""));
}

/// R23 and R35: a new session, perhaps with a stolen cookie, is not enough, and neither is a step-up that
/// the owner made for something else. The person has to sign in once more for the enrolment and is told
/// about the new factor.
#[test]
fn r23_r35_enrolment_needs_a_step_up_made_for_it() {
    let f = flow();
    let new = f.sign_in();
    let token = new.token.expose();
    assert!(f.is_fresh(token));
    let refused = |r: Result<NewSession, AuthError>| {
        assert_eq!(r.unwrap_err().refusal(), Some(Refusal::StepUpRequired));
    };
    refused(f.enrol(token));
    f.step_up(token, |_| {}).unwrap();
    refused(f.enrol(token));
    f.clock.advance(5 * 60_000);
    let done = f.step_up_for(StepUpPurpose::Enrol, token, |_| {}).unwrap();
    assert!(matches!(
        done,
        SamlOutcome::SteppedUp {
            purpose: StepUpPurpose::Enrol,
            ..
        }
    ));
    assert!(!f.is_fresh(token), "it opens nothing else");
    f.enrol(token).unwrap();
    let id = format!("saml:{IDP}|11111111-aaaa");
    assert_eq!(
        *f.alerts.0.lock().unwrap(),
        [Alert::FactorEnrolled {
            person: id,
            login: "ann@example.test".into(),
        }]
    );
    // Enrolled now: a second enrolment needs an administrator to remove the first.
    let r = f.enrol(token);
    assert_eq!(r.unwrap_err().refusal(), Some(Refusal::TotpAlreadyEnrolled));
    // It ends like every step-up.
    let f = flow();
    let new = f.sign_in();
    let token = new.token.expose();
    f.step_up_for(StepUpPurpose::Enrol, token, |_| {}).unwrap();
    f.clock.advance(5 * 60_000);
    refused(f.enrol(token));
}

struct Everybody;

impl Administrators for Everybody {
    fn is_administrator(&self, _: &Principal) -> bool {
        true
    }

    fn is_owner(&self, _: &Principal) -> bool {
        true
    }
}

/// SAML is on, and the Microsoft sign-in is set up beside it.
fn flow_beside(enabled: bool) -> Flow {
    flow_with(|w| {
        let settings = OidcSettings {
            enabled,
            tenant_id: "11111111-2222-4333-8444-555555555555".into(),
            client_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
            redirect_uri: "https://vault.example.test/signin/microsoft".into(),
            equal_suffixes: Vec::new(),
        };
        let (store, clock) = (w.store.clone(), w.clock.clone());
        let alerts = Arc::new(Alerts::default());
        let new = OidcService::new(&settings, store, clock, Arc::new(Everybody), alerts);
        Some(Arc::new(new.unwrap()))
    })
}

/// K10 and K14: a step-up at the identity provider is not the TOTP of the vault, for the report of a
/// Microsoft key as little as for the confirmation.
#[tokio::test]
async fn k10_keys_need_the_code_of_the_vault() {
    let f = flow_beside(false);
    // Gets as far as reading the list, which holds nothing.
    let through = Some(Refusal::InvalidInput);
    let report = async |t: &str| {
        let r = f.signin.oidc_report_keys(t, "{}").await;
        r.unwrap_err().refusal()
    };
    let accept = async |t: &str, code: &str| {
        let r = f.signin.oidc_accept_keys(t, code, &[], Some("{}"), ip());
        r.await.unwrap_err().refusal()
    };
    let no = Some(Refusal::VaultTotpRequired);
    let new = f.sign_in();
    let token = new.token.expose();
    f.step_up(token, |_| {}).unwrap();
    assert!(f.is_fresh(token));
    assert_eq!(report(token).await, no);
    let none = Some(Refusal::TotpNotEnrolled);
    assert_eq!(accept(token, "123456").await, none);
    f.step_up_for(StepUpPurpose::Enrol, token, |_| {}).unwrap();
    assert_eq!(report(token).await, no);
    let session = f.signin.sessions().check(token, false).unwrap();
    let start = f.signin.enrol_from_session(&session).unwrap();
    let secret = start.enrolment.secret_base32.expose();
    let code = || {
        f.clock.advance(30_000);
        code_for_tests(secret, sv_auth::Clock::now_ms(&*f.clock)).unwrap()
    };
    let new = f.signin.enrol_confirm(start.ticket.expose(), &code(), ip());
    let new = new.unwrap();
    let token = new.token.expose();
    assert_eq!(report(token).await, through);
    assert_eq!(accept(token, &code()).await, through);
    // A fresh step-up, at the vault or elsewhere, is not the code of this call.
    f.step_up(token, |_| {}).unwrap();
    assert_eq!(accept(token, "").await, Some(Refusal::BadTotp));
    assert_eq!(report(token).await, through);
}

/// P11: SAML and Microsoft sign-in are never on together, and nothing decides silently for one of them.
#[test]
fn p11_only_one_single_sign_on() {
    let f = flow_beside(false);
    f.sign_in();
    let start = |f: &Flow| {
        let account = AccountChoice::SignedIn;
        f.signin.oidc_start(ip(), None, None, account).unwrap_err()
    };
    start(&f);
    let admin = f.sign_in();
    let keys = f.signin.oidc_keys(admin.token.expose());
    assert!(keys.unwrap().is_empty());
    let f = flow_beside(true);
    let both = |e: AuthError| matches!(e, AuthError::Config(t) if t.contains("both"));
    assert!(both(f.signin.saml_start(ip(), None).unwrap_err()));
    assert!(both(f.signin.saml_finish("x", "x", "x").unwrap_err()));
    assert!(both(start(&f)));
}
