//! SAML through the whole sign-in: session, step-up (S24) and enrolment from a SAML session.
use super::*;
use sv_auth::local::{HashCost, LocalAccounts};
use sv_auth::session::{SessionPolicy, Sessions};
use sv_auth::signin::{SamlOutcome, SignIn};
use sv_auth::throttle::{Throttle, ThrottleConfig};
use sv_auth::ticket::Tickets;
use sv_auth::totp::{TotpService, code_for_tests};

struct Flow {
    signin: SignIn,
    clock: Arc<ManualClock>,
    /// Same store and clock, to read the request ids.
    world: World,
}

fn flow() -> Flow {
    let world = World::new();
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
    let signin = SignIn::new(
        Throttle::new(ThrottleConfig::default(), clock.clone()).unwrap(),
        None,
        Arc::new(LocalAccounts::new(store.clone(), clock.clone(), cost).unwrap()),
        Some(Arc::new(service.unwrap())),
        Tickets::new(store.clone(), clock.clone()),
        TotpService::new(store.clone(), clock.clone(), "Vault"),
        Sessions::new(store, clock.clone(), SessionPolicy::default()),
    );
    Flow {
        signin,
        clock,
        world,
    }
}

impl Flow {
    /// RelayState and request id of the only open request.
    fn answer(&self, redirect: &str, change: impl FnOnce(&mut Answer)) -> (String, String) {
        let url = url::Url::parse(redirect).unwrap();
        let relay = url
            .query_pairs()
            .find(|(n, _)| n == "RelayState")
            .unwrap()
            .1;
        let now = sv_auth::Clock::now_ms(&*self.clock);
        let rows = self.world.store.list(Table::SamlRequest, now).unwrap();
        assert_eq!(rows.len(), 1);
        let state: serde_json::Value = serde_json::from_slice(&rows[0].1).unwrap();
        let mut a = Answer::new(state["request_id"].as_str().unwrap(), now);
        change(&mut a);
        (post(&a.xml(&MAIN)), relay.into_owned())
    }

    fn sign_in(&self) -> sv_auth::session::NewSession {
        let start = self.signin.saml_start(ip()).unwrap();
        let (xml, relay) = self.answer(&start.redirect_url, |_| {});
        match self.signin.saml_finish(&xml, &relay).unwrap() {
            SamlOutcome::SignedIn { session, .. } => *session,
            SamlOutcome::SteppedUp { .. } => panic!("not a step-up"),
        }
    }

    fn step_up(
        &self,
        token: &str,
        change: impl FnOnce(&mut Answer),
    ) -> Result<SamlOutcome, AuthError> {
        let start = self.signin.saml_step_up(token, ip()).unwrap();
        let (xml, relay) = self.answer(&start.redirect_url, change);
        self.signin.saml_finish(&xml, &relay)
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
    assert_eq!(r.unwrap_err().refusal(), Some(Refusal::StepUpMismatch));
    assert!(!fresh());
    // Another person signed in.
    let r = f.step_up(token, |a| a.attribute(NAME, &["eve@example.test"]));
    assert_eq!(r.unwrap_err().refusal(), Some(Refusal::StepUpMismatch));
    assert!(!fresh());
    let r = f.step_up(token, |_| {}).unwrap();
    assert!(matches!(r, SamlOutcome::SteppedUp { .. }));
    assert!(fresh());
    // The session ended while the person was away.
    let start = f.signin.saml_step_up(token, ip()).unwrap();
    let (xml, relay) = f.answer(&start.redirect_url, |_| {});
    f.signin.sessions().close(token).unwrap();
    let r = f.signin.saml_finish(&xml, &relay);
    assert_eq!(r.unwrap_err().refusal(), Some(Refusal::SessionInvalid));
}

#[test]
fn a_step_up_asks_for_a_new_sign_in() {
    let f = flow();
    let new = f.sign_in();
    let handle = f.signin.sessions().handle(new.token.expose());
    // World::open_for unpacks the request.
    let open = f.world.open_for(SamlPurpose::StepUp(handle));
    assert!(!open.id.is_empty());
    let url = f
        .signin
        .saml_step_up(new.token.expose(), ip())
        .unwrap()
        .redirect_url;
    assert!(request_text(&url).contains("ForceAuthn=\"true\""));
    let url = f.signin.saml_start(ip()).unwrap().redirect_url;
    assert!(!request_text(&url).contains("ForceAuthn=\"true\""));
}

#[test]
fn totp_enrolment_from_a_fresh_saml_session() {
    let f = flow();
    let new = f.sign_in();
    let start = f.signin.enrol_from_session(&new.session).unwrap();
    let secret = start.enrolment.secret_base32.expose();
    let code = code_for_tests(secret, sv_auth::Clock::now_ms(&*f.clock)).unwrap();
    f.signin
        .enrol_confirm(start.ticket.expose(), &code, ip())
        .unwrap();
    // Enrolled now: a second enrolment needs an administrator to remove the first.
    let r = f.signin.enrol_from_session(&new.session);
    assert_eq!(r.unwrap_err().refusal(), Some(Refusal::TotpAlreadyEnrolled));
    // An old session is not enough.
    let f = flow();
    let new = f.sign_in();
    f.clock.advance(5 * 60_000);
    let old = f.signin.sessions().check(new.token.expose(), true).unwrap();
    let r = f.signin.enrol_from_session(&old);
    assert_eq!(r.unwrap_err().refusal(), Some(Refusal::EnrolmentNotAllowed));
}
