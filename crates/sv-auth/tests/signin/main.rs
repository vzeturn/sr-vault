//! The sign-in flow with a stand-in for the directory: order of the factors, throttling, enrolment.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod codes_and_links;
mod setting_up;

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use sv_auth::alert::{Alert, AlertSink};
use sv_auth::clock::ManualClock;
use sv_auth::crypto::random_token;
use sv_auth::ldap::{AccountGate, PasswordDirectory};
use sv_auth::local::{HashCost, LocalAccounts};
use sv_auth::person::People;
use sv_auth::session::{NewSession, SessionPolicy, Sessions};
use sv_auth::signin::{FirstFactor, Realm, SignIn, SignInParts};
use sv_auth::store::{MemoryStore, Store, Table};
use sv_auth::throttle::{Throttle, ThrottleConfig};
use sv_auth::ticket::Tickets;
use sv_auth::totp::{TotpPolicy, TotpService, code_for_tests};
use sv_auth::{AuthError, Clock, Principal, Refusal, Secret};
use sv_types::AuthMethod;

const T0: i64 = 1_800_000_000_000;
const STEP: i64 = 30_000;

#[derive(Default)]
struct Alerts(Mutex<Vec<Alert>>);

impl AlertSink for Alerts {
    fn raise(&self, alert: Alert) {
        self.0.lock().unwrap().push(alert);
    }
}

const ANN: &str = "ldap:vault.test|ann-1";
const BOB: &str = "ldap:vault.test|bob-1";

/// Names with the identity behind them and the password, a counter of the questions, and a switch for
/// "down".
#[derive(Default)]
struct FakeDirectory {
    people: Mutex<HashMap<String, (String, Secret)>>,
    asked: AtomicUsize,
    down: AtomicBool,
}

impl PasswordDirectory for FakeDirectory {
    fn directory_id(&self) -> &str {
        "vault.test"
    }

    fn check<'a>(
        &'a self,
        username: &'a str,
        password: &'a Secret,
        gate: &'a dyn AccountGate,
    ) -> Pin<Box<dyn Future<Output = Result<Principal, AuthError>> + Send + 'a>> {
        let found = self.people.lock().unwrap().get(username).cloned();
        let answer = match found {
            _ if self.down.load(Ordering::SeqCst) => Err(AuthError::Unavailable("ldap_connection")),
            Some((id, _)) if !gate.admit(&id) => Err(Refusal::AccountThrottled.into()),
            Some((id, p)) if p.matches(password.expose()) => {
                let name = username.split('@').next().unwrap();
                let login = format!("{name}@vault.test");
                let who = Principal::new(id, AuthMethod::Ldap, login, name.into(), vec![]);
                Ok(who)
            }
            Some(_) => Err(Refusal::BadCredentials.into()),
            None => Err(Refusal::UnknownAccount.into()),
        };
        self.asked.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { answer })
    }

    fn look_up<'a>(
        &'a self,
        _: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Principal, AuthError>> + Send + 'a>> {
        Box::pin(async { Err(Refusal::UnknownAccount.into()) })
    }
}

struct World {
    s: SignIn,
    local: Arc<LocalAccounts>,
    directory: Arc<FakeDirectory>,
    clock: Arc<ManualClock>,
    store: Arc<MemoryStore>,
    alerts: Arc<Alerts>,
    password: Secret,
}

fn world() -> World {
    let clock = Arc::new(ManualClock::new(T0));
    let store = Arc::new(MemoryStore::default());
    let password = random_token().unwrap();
    let names = [
        ("ann", ANN),
        ("ann@vault.test", ANN),
        ("ann@mail.test", ANN),
        ("bob", BOB),
    ];
    let people = names.map(|(n, id)| (n.to_owned(), (id.to_owned(), password.clone())));
    let directory = Arc::new(FakeDirectory {
        people: Mutex::new(people.into()),
        ..FakeDirectory::default()
    });
    let cost = HashCost {
        memory_kib: 64,
        passes: 1,
        lanes: 1,
    };
    let local = Arc::new(LocalAccounts::new(store.clone(), clock.clone(), cost).unwrap());
    let alerts = Arc::new(Alerts::default());
    let s = SignIn::new(SignInParts {
        throttle: Throttle::new(ThrottleConfig::default(), clock.clone()).unwrap(),
        directory: Some(directory.clone()),
        local: local.clone(),
        saml: None,
        oidc: None,
        people: People::new(store.clone(), clock.clone()),
        tickets: Tickets::new(store.clone(), clock.clone()),
        totp: TotpService::new(
            store.clone(),
            clock.clone(),
            "Vault",
            TotpPolicy::default(),
            alerts.clone(),
        ),
        sessions: Sessions::new(store.clone(), clock.clone(), SessionPolicy::default()),
        alerts: alerts.clone(),
    });
    World {
        s: s.unwrap(),
        local,
        directory,
        clock,
        store,
        alerts,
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
        self.enrol_with(&first)
    }

    fn enrol_with(&self, first: &FirstFactor) -> (NewSession, String) {
        let admin = self.s.issue_enrol_code(&first.principal.id).unwrap();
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
    assert_eq!(session.session.principal.login, "ann@vault.test");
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
    let code = w.s.issue_enrol_code(&bob.principal.id).unwrap();
    let r = w.s.enrol_begin(ticket, code.expose(), ip(1));
    assert_eq!(why(r), Some(Refusal::EnrolmentNotAllowed));
    // No session exists, and an LDAP session does not allow enrolment without a code either.
    assert_eq!(w.store.count(Table::Session).unwrap(), 0);
    let (session, _) = w.enrol("bob").await;
    let r = w.s.enrol_from_session(&session.session);
    assert_eq!(why(r), Some(Refusal::EnrolmentNotAllowed));
}

/// The code is read from a console and typed by hand: small letters and spaces do no harm, a wrong letter does.
#[tokio::test]
async fn an_enrolment_code_is_read_leniently_and_works_once() {
    let w = world();
    let first = w.first("ann").await;
    let ticket = first.ticket.expose();
    let code = w.s.issue_enrol_code(&first.principal.id).unwrap();
    let typed = format!(" {} ", code.expose().to_lowercase().replace('-', " "));
    let wrong = match typed.contains('a') {
        true => typed.replacen('a', "b", 1),
        false => typed.replacen(typed.trim().get(..1).unwrap(), "a", 1),
    };
    for bad in [wrong.as_str(), "-"] {
        let r = w.s.enrol_begin(ticket, bad, ip(1));
        assert_eq!(why(r), Some(Refusal::EnrolmentNotAllowed), "{bad:?}");
    }
    w.s.enrol_begin(ticket, &typed, ip(1)).unwrap();
    let again = w.first("ann").await;
    let r = w.s.enrol_begin(again.ticket.expose(), code.expose(), ip(1));
    assert_eq!(why(r), Some(Refusal::EnrolmentNotAllowed));
}

/// Handed out by the version before, used after the update.
#[tokio::test]
async fn an_enrolment_code_of_the_version_before_is_still_good() {
    let w = world();
    let first = w.first("ann").await;
    let old = random_token().unwrap();
    let hash = sv_auth::crypto::sha256_hex(old.expose().as_bytes());
    let key = &first.principal.id;
    assert!(
        w.store
            .insert_new(Table::EnrolCode, key, hash.as_bytes(), None, 0)
            .unwrap()
    );
    let small = old.expose().to_lowercase();
    let r = w.s.enrol_begin(first.ticket.expose(), &small, ip(1));
    assert_eq!(why(r), Some(Refusal::EnrolmentNotAllowed));
    w.s.enrol_begin(first.ticket.expose(), old.expose(), ip(1))
        .unwrap();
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
    let r = w.s.saml_start(ip(1), None);
    assert!(matches!(r, Err(AuthError::Config(_))));
    assert!(matches!(
        w.s.saml_finish("x", "y", "z"),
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

/// Password and code of an account that is enrolled.
impl World {
    async fn break_glass(&self, password: &Secret) -> FirstFactor {
        let r = self
            .s
            .password(Realm::BreakGlass, "root", password, ip(1))
            .await;
        r.unwrap()
    }

    /// A break-glass account with a second factor: password, TOTP secret, open session.
    async fn root(&self) -> (Secret, String, NewSession) {
        let password = random_token().unwrap();
        self.local.create("root", password.clone()).await.unwrap();
        let (session, secret) = self.enrol_with(&self.break_glass(&password).await);
        (password, secret, session)
    }
}

/// R11: the attacker has the password, takes a new ticket and another address each time, and waits as
/// long as the delays ask.
#[tokio::test]
async fn r11_the_second_factor_cannot_be_guessed_over_time() {
    let w = world();
    let (_, secret) = w.enrol("ann").await;
    let mut wrong = 0;
    for n in 0..2_000u32 {
        let from = ip(u8::try_from(2 + n % 200).unwrap());
        w.clock.advance(60_000);
        let r =
            w.s.password(Realm::Directory, "ann", &w.password, from)
                .await;
        let Ok(first) = r else { continue };
        let r = w.s.second_factor(first.ticket.expose(), "x", from);
        wrong += u32::from(why(r) == Some(Refusal::BadTotp));
    }
    assert_eq!(wrong, 50);
    let blocked = Alert::FactorBlocked { factor: ANN.into() };
    let seen = w.alerts.0.lock().unwrap().clone();
    assert_eq!(seen.iter().filter(|a| **a == blocked).count(), 1);
    w.clock.advance(24 * 60 * 60_000);
    let first = w.first("ann").await;
    let r =
        w.s.second_factor(first.ticket.expose(), &w.code(&secret), ip(1));
    assert_eq!(why(r), Some(Refusal::FactorBlocked));
    // The administrator knows that ann still has her phone.
    assert!(w.s.unblock_factor(ANN).unwrap());
    let r =
        w.s.second_factor(first.ticket.expose(), &w.code(&secret), ip(1));
    assert!(r.is_ok());
    // Or the phone is gone: everything ends and a new proof is needed.
    assert!(w.s.reset_factor(ANN).unwrap());
    let token = r.unwrap().token;
    assert!(w.s.sessions().check(token.expose(), true).is_err());
    assert!(!w.first("ann").await.enrolled);
}

/// R14.
#[tokio::test]
async fn r14_a_changed_break_glass_account_cannot_finish_an_old_sign_in() {
    for change in 0..4 {
        let w = world();
        let (password, secret, session) = w.root().await;
        let first = w.break_glass(&password).await;
        let other = random_token().unwrap();
        match change {
            0 => w.s.set_local_enabled("root", false).unwrap(),
            1 => w.s.set_local_password("root", other).await.unwrap(),
            2 => assert!(w.s.delete_local("root").unwrap()),
            _ => {
                w.s.set_local_enabled("root", false).unwrap();
                w.s.set_local_enabled("root", true).unwrap();
            }
        }
        let r =
            w.s.second_factor(first.ticket.expose(), &w.code(&secret), ip(1));
        assert_eq!(why(r), Some(Refusal::TicketInvalid), "change {change}");
        assert!(w.s.sessions().check(session.token.expose(), true).is_err());
        assert_eq!(w.store.count(Table::Session).unwrap(), 0);
    }
}

/// R14 without the help of the revocation: the ticket was written after the administrator looked.
#[tokio::test]
async fn r14_a_ticket_that_the_revocation_missed_is_worthless() {
    let w = world();
    let (password, secret, _) = w.root().await;
    let first = w.break_glass(&password).await;
    let now = w.clock.now_ms();
    let kept = w.store.list(Table::Ticket, now).unwrap();
    w.s.set_local_password("root", random_token().unwrap())
        .await
        .unwrap();
    for (key, raw) in kept {
        let end = Some(now + 300_000);
        let back = w.store.insert_new(Table::Ticket, &key, &raw, end, now);
        assert!(back.unwrap());
    }
    let r =
        w.s.second_factor(first.ticket.expose(), &w.code(&secret), ip(1));
    assert_eq!(why(r), Some(Refusal::TicketInvalid));
    assert_eq!(w.store.count(Table::Session).unwrap(), 0);
}

/// R15.
#[tokio::test]
async fn r15_a_reset_factor_ends_the_sign_in_that_waits_for_it() {
    let w = world();
    let (session, secret) = w.enrol("ann").await;
    let first = w.first("ann").await;
    assert!(w.s.reset_factor(ANN).unwrap());
    let r =
        w.s.second_factor(first.ticket.expose(), &w.code(&secret), ip(1));
    assert_eq!(why(r), Some(Refusal::TicketInvalid));
    assert!(w.s.sessions().check(session.token.expose(), true).is_err());
}

/// R18: one account has several names. Three free tries in all, not three for each name.
#[tokio::test]
async fn r18_other_spellings_give_no_new_tries() {
    let w = world();
    let bad = random_token().unwrap();
    let mut decided = 0;
    let mut answers = Vec::new();
    for (n, name) in ["ann", "ann@vault.test", "ann@mail.test"]
        .iter()
        .enumerate()
    {
        for _ in 0..3 {
            let from = ip(u8::try_from(10 + n).unwrap());
            let e = w.s.password(Realm::Directory, name, &bad, from).await;
            let e = e.unwrap_err();
            decided += u32::from(e.refusal() == Some(Refusal::BadCredentials));
            answers.push(e.public_code());
        }
    }
    assert_eq!(
        decided, 4,
        "three free tries and the one that starts the delay"
    );
    // The answer does not tell that the names belong together.
    assert!(answers.iter().all(|a| *a == "sign_in_refused"));
    // Not even the right password helps now, and after the delay it does.
    let r =
        w.s.password(Realm::Directory, "ann@mail.test", &w.password, ip(77))
            .await;
    assert_eq!(why(r), Some(Refusal::AccountThrottled));
    w.clock.advance(31_000);
    let r =
        w.s.password(Realm::Directory, "ann@mail.test", &w.password, ip(77))
            .await;
    assert!(r.is_ok());
}

/// R19.
#[tokio::test]
async fn r19_waiting_costs_no_try_of_the_ticket() {
    let w = world();
    let (_, secret) = w.enrol("ann").await;
    let first = w.first("ann").await;
    let ticket = first.ticket.expose();
    let mut wrong = 0;
    while !matches!(
        w.s.second_factor(ticket, "x", ip(1)),
        Err(AuthError::Throttled { .. })
    ) {
        wrong += 1;
    }
    assert!(wrong < 5);
    for _ in 0..20 {
        let r = w.s.second_factor(ticket, "x", ip(1));
        assert!(matches!(r, Err(AuthError::Throttled { .. })));
    }
    w.clock.advance(31_000);
    assert!(w.s.second_factor(ticket, &w.code(&secret), ip(1)).is_ok());
}

/// R21 and the directory side of R4: the name goes to somebody else, the second factor does not.
#[tokio::test]
async fn r21_a_name_that_is_given_again_brings_no_factor() {
    let w = world();
    let (password, _, _) = w.root().await;
    assert!(w.s.delete_local("root").unwrap());
    w.local.create("root", password.clone()).await.unwrap();
    assert!(!w.break_glass(&password).await.enrolled);

    let (session, _) = w.enrol("ann").await;
    let new = ("ldap:vault.test|ann-2".to_owned(), w.password.clone());
    w.directory.people.lock().unwrap().insert("ann".into(), new);
    let first = w.first("ann").await;
    assert!(!first.enrolled);
    assert_eq!(first.principal.login, session.session.principal.login);
    assert_ne!(first.principal.person, session.session.principal.person);
}

/// R9: links are made by an administrator with a fresh step-up, and never for oneself.
#[tokio::test]
async fn r9_links_need_an_administrator_with_step_up() {
    let w = world();
    let saml = "saml:https://idp.test/|ann";
    let (admin, secret) = w.enrol("bob").await;
    let (ann, _) = w.enrol("ann").await;
    let token = admin.token.expose();
    w.clock.advance(6 * 60_000);
    let r = w.s.link_persons(token, saml, ANN);
    assert_eq!(why(r), Some(Refusal::StepUpRequired));
    let r = w.s.link_persons("invented", saml, ANN);
    assert_eq!(why(r), Some(Refusal::SessionInvalid));
    w.s.step_up_totp(token, &w.code(&secret), ip(1)).unwrap();
    let r = w.s.link_persons(token, saml, BOB);
    assert_eq!(why(r), Some(Refusal::LinkNotAllowed), "own account");
    let r = w.s.link_persons(token, ANN, BOB);
    assert_eq!(why(r), Some(Refusal::LinkNotAllowed), "one source");

    w.s.link_persons(token, saml, ANN).unwrap();
    assert_eq!(w.s.people().person_of(saml).unwrap(), ANN);
    let seen = w.alerts.0.lock().unwrap().last().cloned();
    assert_eq!(
        seen,
        Some(Alert::PersonsLinked {
            identity: saml.into(),
            person: ANN.into(),
            by: Some(BOB.into()),
        })
    );
    // The account that stands for the person goes on; the link ends when it is taken away.
    let ann = ann.token.expose();
    assert!(w.s.sessions().check(ann, true).is_ok());
    assert!(w.s.unlink_person(token, saml).unwrap());
    assert!(!w.s.unlink_person(token, saml).unwrap());
    assert!(w.s.sessions().check(ann, true).is_err());
    assert_eq!(w.s.people().person_of(saml).unwrap(), saml);
}
