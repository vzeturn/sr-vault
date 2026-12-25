//! Guessing at a break-glass account, wrong codes that the owner hears about, and what a link proves.
use super::*;
use sv_auth::PersonMatch;
use sv_auth::totp::Codes;

const SAML: &str = "saml:https://idp.test/|ann";

fn two<'a>(code: &'a str, next: &'a str) -> Codes<'a> {
    Codes {
        code,
        next: Some(next),
    }
}

impl World {
    async fn root_from(&self, password: &Secret, from: IpAddr) -> Result<FirstFactor, AuthError> {
        self.s
            .password(Realm::BreakGlass, "root", password, from)
            .await
    }

    /// Wrong codes until single codes are over.
    async fn slow_down(&self, password: &Secret) {
        for n in 0..200 {
            let first = self.root_from(password, ip(200)).await.unwrap();
            let r = self.s.second_factor(first.ticket.expose(), "x", ip(200));
            self.clock.advance(31_000 + i64::from(n));
            let slowed = Alert::FactorSlowed {
                factor: first.principal.id,
            };
            if self.alerts.0.lock().unwrap().contains(&slowed) {
                return;
            }
            // The address of the thief waits longer and longer, so the thief takes others.
            assert!(r.is_err());
            self.clock.advance(15 * 60_000);
        }
        panic!("never slowed");
    }

    /// The person reads one code, waits for the next one and types both.
    fn pair(&self, secret: &str) -> (String, String) {
        let first = self.code(secret);
        self.clock.advance(STEP);
        (first, self.code(secret))
    }
}

/// R30: password known, a new address each time, single codes and pairs, one try every 5 s for 12 h.
#[tokio::test]
async fn r30_a_thief_cannot_keep_the_owner_out() {
    let w = world();
    let (password, secret, _) = w.root().await;
    let thief = async |n: u32| {
        w.clock.advance(5_000);
        let from = ip(u8::try_from(50 + n % 200).unwrap());
        if let Ok(first) = w.root_from(&password, from).await {
            let ticket = first.ticket.expose();
            let r = if n.is_multiple_of(2) {
                w.s.second_factor(ticket, "000000", from)
            } else {
                w.s.second_factor(ticket, two("000000", "000001"), from)
            };
            assert!(r.is_err());
        }
    };
    let (mut one_code, mut two_codes) = (0, 0);
    for n in 0..12 * 720 {
        thief(n).await;
        if n % 36 != 0 {
            continue;
        }
        // Every 3 minutes the owner comes, now from the usual address, now from a new one.
        let visit = u8::try_from(n / 36).unwrap();
        let from = if visit.is_multiple_of(2) {
            ip(1)
        } else {
            IpAddr::from([10, 0, 1, visit])
        };
        let first = w.root_from(&password, from).await.unwrap();
        let ticket = first.ticket.expose();
        let code = w.code(&secret);
        match w.s.second_factor(ticket, &code, from) {
            Ok(_) => one_code += 1,
            Err(e) => {
                assert_eq!(e.refusal(), Some(Refusal::TwoCodesNeeded), "visit {visit}");
                for more in 0..6 {
                    thief(n + more).await;
                }
                let next = w.code(&secret);
                let r = w.s.second_factor(ticket, two(&code, &next), from);
                assert!(r.unwrap().wrong_codes > 0, "visit {visit}");
                two_codes += 1;
            }
        }
    }
    assert_eq!(one_code + two_codes, 240);
    assert!(two_codes > 0);
}

/// R39 and R40: a stranger who knows only the name of the account tries a wrong password from `thieves`
/// addresses, each of them as often as it may, for 12 h.
async fn a_stranger_without_the_password(thieves: u8) {
    let w = world();
    let (password, secret, _) = w.root().await;
    let wrong = random_token().unwrap();
    let thief = |n: u8| IpAddr::from([10, 0, 2, n]);
    let before = w.local.hashes_done();
    let mut visits = 0;
    for tick in 0..12 * 120u32 {
        w.clock.advance(30_000);
        for n in 0..thieves {
            let e = w.root_from(&wrong, thief(n)).await.unwrap_err();
            let told = e.public_code();
            assert!(
                matches!(told, "sign_in_refused" | "too_many_attempts"),
                "{told}"
            );
        }
        if tick % 60 != 0 {
            continue;
        }
        // Every half hour the owner comes, each time from an address that the vault has never seen.
        let from = IpAddr::from([10, 0, 1, visits]);
        let first = w.root_from(&password, from).await.unwrap();
        let code = w.code(&secret);
        let new = w.s.second_factor(first.ticket.expose(), &code, from);
        assert_eq!(new.unwrap().wrong_codes, 0);
        // At the address of the stranger the owner waits as well: this one is really closed.
        if tick > 120 {
            let r = w.root_from(&password, thief(0)).await;
            assert!(matches!(r, Err(AuthError::Throttled { .. })), "{tick}");
        }
        visits += 1;
    }
    assert_eq!(visits, 24);
    // The limit per address holds: 12 h of trying give each address few hashes.
    let per_address = (w.local.hashes_done() - before) / u64::from(thieves);
    assert!((20..120).contains(&per_address), "{per_address}");
    let counts: Vec<_> = w
        .alerts
        .0
        .lock()
        .unwrap()
        .iter()
        .filter_map(count_of)
        .collect();
    let doubled: Vec<_> = (0..counts.len()).map(|n| 10 << n).collect();
    assert!((4..=12).contains(&counts.len()), "{counts:?}");
    assert_eq!(counts, doubled);
}

fn count_of(alert: &Alert) -> Option<u32> {
    match alert {
        Alert::WrongPasswords { account, count } if account == "root" => Some(*count),
        _ => None,
    }
}

#[tokio::test]
async fn r39_a_stranger_at_3_addresses_does_not_keep_the_owner_out() {
    a_stranger_without_the_password(3).await;
}

#[tokio::test]
async fn r39_a_stranger_at_20_addresses_does_not_keep_the_owner_out() {
    a_stranger_without_the_password(20).await;
}

#[tokio::test]
async fn r39_a_stranger_at_200_addresses_does_not_keep_the_owner_out() {
    a_stranger_without_the_password(200).await;
}

/// R40: the alert does not depend on the way the name is written, and there is none for a name that does
/// not exist or for a directory account.
#[tokio::test]
async fn r40_wrong_passwords_raise_an_alert_only_for_an_account_that_exists() {
    let w = world();
    w.root().await;
    let wrong = random_token().unwrap();
    let alerts = || {
        w.alerts
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.code() == "wrong_passwords")
            .count()
    };
    for n in 0..30 {
        let r =
            w.s.password(Realm::BreakGlass, "nobody", &wrong, ip(100 + n))
                .await;
        assert_eq!(r.unwrap_err().public_code(), "sign_in_refused");
        let r =
            w.s.password(Realm::Directory, "ann", &wrong, ip(100 + n))
                .await;
        assert!(r.is_err());
    }
    assert_eq!(alerts(), 0);
    for n in 0..10 {
        assert_eq!(alerts(), 0);
        let name = if n % 2 == 0 { "root" } else { " ROOT " };
        let r =
            w.s.password(Realm::BreakGlass, name, &wrong, ip(150 + n))
                .await;
        assert_eq!(r.unwrap_err().public_code(), "sign_in_refused");
    }
    assert_eq!(alerts(), 1);
}

/// R32 and R33.
#[tokio::test]
async fn r32_r33_a_code_that_nobody_checks_costs_nothing() {
    let w = world();
    let (password, secret, session) = w.root().await;
    w.slow_down(&password).await;
    // Without the password the account looks like every other.
    let bad = random_token().unwrap();
    let r = w.root_from(&bad, ip(3)).await;
    assert_eq!(r.unwrap_err().public_code(), "sign_in_refused");

    let first = w.root_from(&password, ip(2)).await.unwrap();
    let ticket = first.ticket.expose();
    for n in 0..120 {
        let right = w.code(&secret);
        let code = if n % 2 == 0 { "000000" } else { &right };
        let e = w.s.second_factor(ticket, code, ip(2)).unwrap_err();
        assert_eq!(e.refusal(), Some(Refusal::TwoCodesNeeded));
        assert_eq!(e.public_code(), "two_codes_needed");
        w.clock.advance(1_000);
    }
    let (code, next) = w.pair(&secret);
    assert!(w.s.second_factor(ticket, two(&code, &next), ip(2)).is_ok());
    // Wrong pairs do use the ticket up.
    let first = w.root_from(&password, ip(2)).await.unwrap();
    let ticket = first.ticket.expose();
    for _ in 0..5 {
        let r = w.s.second_factor(ticket, two("000000", "000000"), ip(2));
        assert_eq!(why(r), Some(Refusal::BadTotp));
    }
    let (code, next) = w.pair(&secret);
    let r = w.s.second_factor(ticket, two(&code, &next), ip(2));
    assert_eq!(why(r), Some(Refusal::TicketInvalid));
    drop(session);
}

/// R32 for everybody else: the ticket is still good when the administrator has unblocked the factor.
#[tokio::test]
async fn r32_a_blocked_factor_leaves_the_ticket_alone() {
    let w = world();
    let (_, secret) = w.enrol("ann").await;
    for n in 0..50 {
        w.clock.advance(31_000);
        let first = w.first("ann").await;
        let r = w.s.second_factor(first.ticket.expose(), "x", ip(2 + n));
        assert_eq!(why(r), Some(Refusal::BadTotp));
    }
    w.clock.advance(31_000);
    let first = w.first("ann").await;
    let ticket = first.ticket.expose();
    for n in 0..7 {
        let r = w.s.second_factor(ticket, &w.code(&secret), ip(100 + n));
        assert_eq!(why(r), Some(Refusal::FactorBlocked));
        w.clock.advance(31_000);
    }
    assert!(w.s.unblock_factor(ANN).unwrap());
    let r = w.s.second_factor(ticket, &w.code(&secret), ip(1));
    assert_eq!(r.unwrap().wrong_codes, 50);
}

/// A step-up of a slowed break-glass account asks for two codes as well.
#[tokio::test]
async fn a_slowed_account_can_still_step_up() {
    let w = world();
    let (password, secret, _) = w.root().await;
    w.slow_down(&password).await;
    let first = w.root_from(&password, ip(2)).await.unwrap();
    let (code, next) = w.pair(&secret);
    let new =
        w.s.second_factor(first.ticket.expose(), two(&code, &next), ip(2))
            .unwrap();
    let token = new.token.expose();
    for _ in 0..60 {
        let _ = w.s.step_up_totp(token, "x", ip(9));
        let _ = w.s.step_up_totp(token, two("x", "x"), ip(9));
    }
    w.clock.advance(STEP);
    let r = w.s.step_up_totp(token, &w.code(&secret), ip(9));
    assert_eq!(why(r), Some(Refusal::TwoCodesNeeded));
    let (code, next) = w.pair(&secret);
    let s = w.s.step_up_totp(token, two(&code, &next), ip(9)).unwrap();
    assert!(s.step_up_until.is_some());
}

/// R34.
#[tokio::test]
async fn r34_the_owner_hears_about_wrong_codes() {
    let w = world();
    let (session, secret) = w.enrol("ann").await;
    assert_eq!(session.wrong_codes, 0);
    let stolen = w.first("ann").await;
    for _ in 0..3 {
        assert!(
            w.s.second_factor(stolen.ticket.expose(), "x", ip(66))
                .is_err()
        );
    }
    // The good code of a step-up between does not hide them.
    w.clock.advance(STEP);
    w.s.step_up_totp(session.token.expose(), &w.code(&secret), ip(1))
        .unwrap();
    w.clock.advance(STEP);
    let sign_in = async || {
        let first = w.first("ann").await;
        let new =
            w.s.second_factor(first.ticket.expose(), &w.code(&secret), ip(1));
        w.clock.advance(STEP);
        new.unwrap().wrong_codes
    };
    assert_eq!(sign_in().await, 3);
    assert_eq!(sign_in().await, 0);
}

fn proof(w: &World, a: &str, b: &str) -> (PersonMatch, Option<Refusal>) {
    let m = w.s.people().same_or_unlinked_person(a, b).unwrap();
    (m, m.refusal())
}

const NOT_PROVED: (PersonMatch, Option<Refusal>) = (
    PersonMatch::NotProvedDifferent,
    Some(Refusal::PersonsNotLinked),
);

/// R28: one administrator can make both accounts.
#[tokio::test]
async fn r28_two_break_glass_accounts_prove_nothing() {
    let w = world();
    let mut ids = Vec::new();
    for name in ["emergency-1", "emergency-2"] {
        let made = w.local.create(name, random_token().unwrap()).await.unwrap();
        ids.push(format!("local:{}", made.id));
    }
    assert_eq!(proof(&w, &ids[0], &ids[1]), NOT_PROVED);
    // Also when each is linked to a directory account.
    let (admin, _) = w.enrol("ann").await;
    w.s.link_persons(admin.token.expose(), &ids[0], BOB)
        .unwrap();
    assert_eq!(proof(&w, &ids[0], &ids[1]), NOT_PROVED);
}

/// R29: ann links her own break-glass account and her own SAML account to bob, to look like somebody else.
#[tokio::test]
async fn r29_a_link_by_hand_never_proves_somebody_else() {
    let w = world();
    let (ann, _) = w.enrol("ann").await;
    let made = w.local.create("spare", random_token().unwrap()).await;
    let spare = format!("local:{}", made.unwrap().id);
    for own in [&*spare, SAML] {
        assert_eq!(proof(&w, own, ANN), NOT_PROVED);
        w.s.link_persons(ann.token.expose(), own, BOB).unwrap();
        assert_eq!(proof(&w, own, ANN), NOT_PROVED);
        assert_eq!(proof(&w, ANN, own), NOT_PROVED);
        let same = (PersonMatch::Same, Some(Refusal::ApproverIsRequester));
        assert_eq!(proof(&w, own, BOB), same);
    }
    // Two accounts of the directory are two people.
    assert_eq!(proof(&w, ANN, BOB), (PersonMatch::Different, None));
}

/// R36: a factor that the directory account enrolled itself has nothing to do with the link.
#[tokio::test]
async fn r36_the_own_factor_stays_when_a_link_goes() {
    let w = world();
    let (admin, secret) = w.enrol("bob").await;
    let (ann, _) = w.enrol("ann").await;
    let token = admin.token.expose();
    w.s.link_persons(token, SAML, ANN).unwrap();
    w.clock.advance(6 * 60_000);
    w.s.step_up_totp(token, &w.code(&secret), ip(1)).unwrap();
    assert!(w.s.unlink_person(token, SAML).unwrap());
    assert!(w.s.totp().is_enrolled(ANN).unwrap());
    assert!(w.s.sessions().check(ann.token.expose(), true).is_err());
}
