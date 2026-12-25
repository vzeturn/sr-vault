//! The sign-in flow with a stand-in for the directory: order of the factors, throttling, enrolment.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use sv_auth::clock::ManualClock;
use sv_auth::crypto::random_token;
use sv_auth::ldap::PasswordDirectory;
use sv_auth::local::{HashCost, LocalAccounts};
use sv_auth::session::{NewSession, SessionPolicy, Sessions};
use sv_auth::signin::{FirstFactor, Realm, SignIn};
use sv_auth::store::{MemoryStore, Store, Table};
use sv_auth::throttle::{Throttle, ThrottleConfig};
use sv_auth::ticket::Tickets;
use sv_auth::totp::{TotpService, code_for_tests};
use sv_auth::{AuthError, Clock, Principal, Refusal, Secret};
use sv_types::AuthMethod;

const T0: i64 = 1_800_000_000_000;
const STEP: i64 = 30_000;

/// Accounts and passwords, a counter of the questions, and a switch for "down".
#[derive(Default)]
struct FakeDirectory {
    people: HashMap<String, Secret>,
    asked: AtomicUsize,
    down: AtomicBool,
}

impl PasswordDirectory for FakeDirectory {
    fn check<'a>(
        &'a self,
        username: &'a str,
        password: &'a Secret,
    ) -> Pin<Box<dyn Future<Output = Result<Principal, AuthError>> + Send + 'a>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let answer = match self.people.get(username) {
            _ if self.down.load(Ordering::SeqCst) => Err(AuthError::Unavailable("ldap_connection")),
            Some(p) if p.matches(password.expose()) => Ok(Principal {
                id: format!("ldap:{username}"),
                method: AuthMethod::Ldap,
                login: username.into(),
                display: username.into(),
                groups: vec![],
            }),
            Some(_) => Err(Refusal::BadCredentials.into()),
            None => Err(Refusal::UnknownAccount.into()),
        };
        Box::pin(async move { answer })
    }
}

struct World {
    s: SignIn,
    local: Arc<LocalAccounts>,
    directory: Arc<FakeDirectory>,
    clock: Arc<ManualClock>,
    store: Arc<MemoryStore>,
    password: Secret,
}

fn world() -> World {
    let clock = Arc::new(ManualClock::new(T0));
    let store = Arc::new(MemoryStore::default());
    let password = random_token().unwrap();
    let people = ["ann", "bob"].map(|n| (n.to_owned(), password.clone()));
    let directory = Arc::new(FakeDirectory {
        people: people.into(),
        ..FakeDirectory::default()
    });
    let cost = HashCost {
        memory_kib: 64,
        passes: 1,
        lanes: 1,
    };
    let local = Arc::new(LocalAccounts::new(store.clone(), clock.clone(), cost).unwrap());
    let s = SignIn::new(
        Throttle::new(ThrottleConfig::default(), clock.clone()).unwrap(),
        Some(directory.clone()),
        local.clone(),
        None,
        Tickets::new(store.clone(), clock.clone()),
        TotpService::new(store.clone(), clock.clone(), "Vault"),
        Sessions::new(store.clone(), clock.clone(), SessionPolicy::default()),
    );
    World {
        s,
        local,
        directory,
        clock,
        store,
        password,
    }
}

fn ip(n: u8) -> IpAddr {
    IpAddr::from([10, 0, 0, n])
}

fn why<T>(r: Result<T, AuthError>) -> Option<Refusal> {
    r.err().and_then(|e| e.refusal())
}

impl World {
    async fn first(&self, name: &str) -> FirstFactor {
        let r = self
            .s
            .password(Realm::Directory, name, &self.password, ip(1))
            .await;
        r.unwrap()
    }

    fn code(&self, secret: &str) -> String {
        code_for_tests(secret, self.clock.now_ms()).unwrap()
    }

    /// Full first sign-in with the code of an administrator. Returns the TOTP secret too.
    async fn enrol(&self, name: &str) -> (NewSession, String) {
        let first = self.first(name).await;
        assert!(!first.enrolled);
        let admin = self
            .s
            .totp()
            .issue_enrol_code(&first.principal.factor_key())
            .unwrap();
        let start = self
            .s
            .enrol_begin(first.ticket.expose(), admin.expose(), ip(1))
            .unwrap();
        let secret = start.enrolment.secret_base32.expose().to_owned();
        let code = self.code(&secret);
        let session = self
            .s
            .enrol_confirm(start.ticket.expose(), &code, ip(1))
            .unwrap();
        self.clock.advance(STEP);
        (session, secret)
    }
}

#[tokio::test]
async fn directory_sign_in_from_first_day_to_step_up() {
    let w = world();
    let (session, secret) = w.enrol("ann").await;
    assert_eq!(session.session.principal.login, "ann");
    // Every later sign-in: password, then code.
    let first = w.first("ann").await;
    assert!(first.enrolled);
    let code = w.code(&secret);
    let new =
        w.s.second_factor(first.ticket.expose(), &code, ip(1))
            .unwrap();
    let token = new.token.expose();
    assert!(
        w.s.sessions()
            .check(token, true)
            .unwrap()
            .step_up_until
            .is_some()
    );
    // Same ticket, and same code with a new ticket.
    let again = w.s.second_factor(first.ticket.expose(), &code, ip(1));
    assert_eq!(why(again), Some(Refusal::TicketInvalid));
    let first = w.first("ann").await;
    let again = w.s.second_factor(first.ticket.expose(), &code, ip(1));
    assert_eq!(why(again), Some(Refusal::TotpReplayed));
    // Step-up later.
    w.clock.advance(6 * 60_000);
    assert!(
        w.s.sessions()
            .check(token, true)
            .unwrap()
            .step_up_until
            .is_none()
    );
    assert!(w.s.step_up_totp(token, "000000", ip(1)).is_err());
    let s = w.s.step_up_totp(token, &w.code(&secret), ip(1)).unwrap();
    assert!(s.step_up_until.is_some());
}

#[tokio::test]
async fn a_stolen_password_alone_cannot_enrol() {
    let w = world();
    let first = w.first("ann").await;
    let ticket = first.ticket.expose();
    // The ticket for the proof opens no other door.
    assert_eq!(
        why(w.s.second_factor(ticket, "123456", ip(1))),
        Some(Refusal::TicketInvalid)
    );
    assert_eq!(
        why(w.s.enrol_confirm(ticket, "123456", ip(1))),
        Some(Refusal::TicketInvalid)
    );
    // Neither does an invented code or the code of another person.
    assert_eq!(
        why(w.s.enrol_begin(ticket, "guess", ip(1))),
        Some(Refusal::EnrolmentNotAllowed)
    );
    let bob = w.first("bob").await;
    let code =
        w.s.totp()
            .issue_enrol_code(&bob.principal.factor_key())
            .unwrap();
    let r = w.s.enrol_begin(ticket, code.expose(), ip(1));
    assert_eq!(why(r), Some(Refusal::EnrolmentNotAllowed));
    // No session exists, and an LDAP session does not allow enrolment without a code either.
    assert_eq!(w.store.count(Table::Session).unwrap(), 0);
    let (session, _) = w.enrol("bob").await;
    let r = w.s.enrol_from_session(&session.session);
    assert_eq!(why(r), Some(Refusal::EnrolmentNotAllowed));
}

#[tokio::test]
async fn no_session_before_the_second_factor_and_none_from_a_ticket() {
    let w = world();
    w.enrol("ann").await;
    let sessions = w.store.count(Table::Session).unwrap();
    let first = w.first("ann").await;
    assert_eq!(w.store.count(Table::Session).unwrap(), sessions);
    assert!(w.s.sessions().check(first.ticket.expose(), true).is_err());
}

#[tokio::test]
async fn codes_are_throttled_across_tickets() {
    let w = world();
    w.enrol("ann").await;
    let mut slowed = false;
    for _ in 0..10 {
        let first = w.first("ann").await;
        let r = w.s.second_factor(first.ticket.expose(), "000000", ip(1));
        slowed |= matches!(r, Err(AuthError::Throttled { .. }));
    }
    assert!(slowed);
}

#[tokio::test]
async fn wrong_and_unknown_look_the_same_and_are_slowed() {
    let w = world();
    let bad = random_token().unwrap();
    let mut answers = Vec::new();
    for name in ["ann", "nobody"] {
        for n in 0..5 {
            let r = w.s.password(Realm::Directory, name, &bad, ip(n)).await;
            let e = r.unwrap_err();
            answers.push((name, e.public_code()));
        }
    }
    let of = |name: &str| -> Vec<_> {
        answers
            .iter()
            .filter(|a| a.0 == name)
            .map(|a| a.1)
            .collect()
    };
    assert_eq!(of("ann"), of("nobody"));
    assert_eq!(of("ann")[0], "sign_in_refused");
    assert_eq!(of("ann")[4], "too_many_attempts");
    // The directory is not asked while an account waits, so its own lockout is not triggered.
    assert_eq!(w.directory.asked.load(Ordering::SeqCst), 8);
}

#[tokio::test]
async fn a_directory_that_is_down_costs_nobody_a_try() {
    let w = world();
    w.directory.down.store(true, Ordering::SeqCst);
    for _ in 0..50 {
        let r =
            w.s.password(Realm::Directory, "ann", &w.password, ip(1))
                .await;
        assert!(matches!(r, Err(AuthError::Unavailable(_))));
    }
    w.directory.down.store(false, Ordering::SeqCst);
    w.first("ann").await;
}

#[tokio::test]
async fn break_glass_has_its_own_accounts_and_second_factor() {
    let w = world();
    let password = random_token().unwrap();
    w.local.create("ann", password.clone()).await.unwrap();
    let (_, directory_secret) = w.enrol("ann").await;
    // The directory password does not open the local account of the same name, and the other way round.
    let r =
        w.s.password(Realm::BreakGlass, "ann", &w.password, ip(1))
            .await;
    assert_eq!(why(r), Some(Refusal::BadCredentials));
    let r =
        w.s.password(Realm::Directory, "ann", &password, ip(1))
            .await;
    assert_eq!(why(r), Some(Refusal::BadCredentials));
    let first =
        w.s.password(Realm::BreakGlass, "ann", &password, ip(1))
            .await
            .unwrap();
    // Always a second factor, and not the one from the directory account.
    assert!(!first.enrolled);
    let code = w.code(&directory_secret);
    let r = w.s.second_factor(first.ticket.expose(), &code, ip(1));
    assert_eq!(why(r), Some(Refusal::TicketInvalid));
    // Works while the directory is down.
    w.directory.down.store(true, Ordering::SeqCst);
    assert!(
        w.s.password(Realm::BreakGlass, "ann", &password, ip(1))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn ways_that_are_switched_off() {
    let w = world();
    let r = w.s.saml_start(ip(1));
    assert!(matches!(r, Err(AuthError::Config(_))));
    assert!(matches!(
        w.s.saml_finish("x", "y"),
        Err(AuthError::Config(_))
    ));
}

#[tokio::test]
async fn nothing_secret_in_debug_output() {
    let w = world();
    let (session, _) = w.enrol("ann").await;
    let first = w.first("ann").await;
    let text = format!("{session:?} {first:?}");
    for hidden in [
        session.token.expose(),
        session.session.csrf.expose(),
        first.ticket.expose(),
    ] {
        assert!(!text.contains(hidden));
    }
}
