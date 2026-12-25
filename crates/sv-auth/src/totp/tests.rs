#![allow(clippy::unwrap_used)]
use super::*;
use crate::alert::Kept;
use crate::clock::ManualClock;
use crate::store::MemoryStore;

const T0: i64 = 1_800_000_000_000;
const STEP: i64 = 30_000;

fn setup() -> (TotpService, Arc<ManualClock>) {
    let (s, clock, _) = setup_with_alerts();
    (s, clock)
}

fn setup_with_alerts() -> (TotpService, Arc<ManualClock>, Arc<Kept>) {
    let clock = Arc::new(ManualClock::new(T0));
    let alerts = Arc::new(Kept::default());
    let store = Arc::new(MemoryStore::default());
    let policy = TotpPolicy::default();
    let s = TotpService::new(store, clock.clone(), "SR Vault", policy, alerts.clone());
    (s, clock, alerts)
}

fn enrol(s: &TotpService, clock: &ManualClock) -> Secret {
    enrol_as(s, clock, "directory/alice")
}

fn enrol_as(s: &TotpService, clock: &ManualClock, key: &str) -> Secret {
    let e = s.begin(key, "alice@vault.test", key).unwrap();
    let code = code_for_tests(e.secret_base32.expose(), clock.now_ms()).unwrap();
    s.confirm(key, &code).unwrap();
    e.secret_base32
}

/// R11.
#[test]
fn wrong_codes_add_up_for_ever_and_block() {
    let (s, clock, alerts) = setup_with_alerts();
    let key = "ldap:vault.test|1";
    let secret = enrol_as(&s, &clock, key);
    let now = || code_for_tests(secret.expose(), clock.now_ms()).unwrap();
    for _ in 0..50 {
        clock.advance(60 * 60_000);
        let e = s.verify(key, "x").unwrap_err();
        assert_eq!(e.refusal(), Some(Refusal::BadTotp));
    }
    clock.advance(365 * 24 * 60 * 60_000);
    for code in ["x", &now()] {
        let e = s.verify(key, code).unwrap_err();
        assert_eq!(e.refusal(), Some(Refusal::FactorBlocked));
        assert_eq!(e.public_code(), "factor_blocked");
    }
    let factor = || key.to_owned();
    let want = [
        Alert::WrongCodes {
            factor: factor(),
            count: 10,
        },
        Alert::FactorBlocked { factor: factor() },
    ];
    assert_eq!(*alerts.0.lock().unwrap(), want, "each once");
    // Two codes do not open a blocked factor.
    let two = Codes {
        code: "000000",
        next: Some("000000"),
    };
    let e = s.verify(key, two).unwrap_err();
    assert_eq!(e.refusal(), Some(Refusal::FactorBlocked));
    assert!(s.unblock(key).unwrap() && !s.unblock("nobody").unwrap());
    // A right code starts the count again, so honest mistakes never add up.
    for _ in 0..3 {
        for _ in 0..49 {
            assert!(s.verify(key, "x").is_err());
        }
        clock.advance(60_000);
        s.verify(key, &now()).unwrap();
    }
    assert!(s.reset(key).unwrap());
    enrol_as(&s, &clock, key);
}

/// R12.
#[test]
fn a_break_glass_factor_needs_two_codes_and_never_waits() {
    let (s, clock, alerts) = setup_with_alerts();
    let key = "local:1";
    let secret = enrol_as(&s, &clock, key);
    let at = |t| code_for_tests(secret.expose(), t).unwrap();
    clock.advance(60_000);
    for _ in 0..50 {
        let e = s.verify(key, "x").unwrap_err();
        assert_eq!(e.refusal(), Some(Refusal::BadTotp));
    }
    // One code, right or wrong, is not looked at and not counted.
    let now = clock.now_ms();
    for code in ["x", &at(now), "x"] {
        let e = s.verify(key, code).unwrap_err();
        assert_eq!(e.refusal(), Some(Refusal::TwoCodesNeeded));
        assert_eq!(e.public_code(), "two_codes_needed");
    }
    // Whatever others try in the same moment.
    for _ in 0..1_000 {
        let two = Codes {
            code: "000000",
            next: Some("000001"),
        };
        assert!(s.verify(key, two).is_err());
    }
    let (first, second) = (at(now - STEP), at(now));
    let two = Codes {
        code: &first,
        next: Some(&second),
    };
    s.verify(key, two).unwrap();
    let count = |n| Alert::WrongCodes {
        factor: key.into(),
        count: n,
    };
    let slowed = Alert::FactorSlowed { factor: key.into() };
    assert_eq!(*alerts.0.lock().unwrap(), [count(10), slowed]);
    assert_eq!(s.take_wrong_codes(key).unwrap(), 1_050);
    // The count is back at zero: one code is enough.
    clock.advance(STEP);
    s.verify(key, &at(clock.now_ms())).unwrap();
}

/// R31.
#[test]
fn two_codes_must_follow_each_other() {
    // Right and wrong pairs, as steps from now.
    for (first, second, good) in [
        (-1, 0, true),
        (0, 1, true),
        (-2, -1, true),
        (1, 2, false),
        (-3, -2, false),
        (0, -1, false),
        (0, 0, false),
        (-1, 1, false),
        (-2, 0, false),
    ] {
        let (s, clock) = setup();
        let key = "local:1";
        let secret = enrol_as(&s, &clock, key);
        clock.advance(10 * STEP);
        let at = |n| code_for_tests(secret.expose(), clock.now_ms() + n * STEP).unwrap();
        let (code, next) = (at(first), at(second));
        let two = Codes {
            code: &code,
            next: Some(&next),
        };
        let r = s.verify(key, two).map_err(|e| e.refusal());
        let want = if good {
            Ok(())
        } else {
            Err(Some(Refusal::BadTotp))
        };
        assert_eq!(r, want, "{first} {second}");
        if !good {
            continue;
        }
        // Used up, also the first of the two, and as a pair.
        for old in [Codes::from(&code), Codes::from(&next), two] {
            assert!(s.verify(key, old).is_err());
        }
    }
    // Half right, and the code of the enrolment in a pair: the answer is always the same.
    let (s, clock) = setup();
    let secret = enrol_as(&s, &clock, "local:1");
    clock.advance(STEP);
    let at = |t| code_for_tests(secret.expose(), t).unwrap();
    let (used, now) = (at(T0), at(T0 + STEP));
    for (code, next) in [
        (&*used, &*now),
        (&*used, "x"),
        ("x", &*now),
        ("", &*now),
        (&*used, ""),
    ] {
        let two = Codes {
            code,
            next: Some(next),
        };
        let e = s.verify("local:1", two).unwrap_err();
        assert_eq!(e.refusal(), Some(Refusal::BadTotp));
    }
    s.verify("local:1", &now).unwrap();
}

#[test]
fn one_pair_used_by_many_at_once_has_one_winner() {
    let (s, clock) = setup();
    let secret = enrol(&s, &clock);
    clock.advance(2 * STEP);
    let at = |t| code_for_tests(secret.expose(), t).unwrap();
    let (code, next) = (at(T0 + STEP), at(T0 + 2 * STEP));
    let two = Codes {
        code: &code,
        next: Some(&next),
    };
    let wins = std::sync::atomic::AtomicU32::new(0);
    std::thread::scope(|sc| {
        for _ in 0..16 {
            sc.spawn(|| {
                if s.verify("directory/alice", two).is_ok() {
                    wins.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(wins.into_inner(), 1);
}

/// R34.
#[test]
fn ten_wrong_codes_in_a_row_are_told() {
    let (s, clock, alerts) = setup_with_alerts();
    let key = "ldap:vault.test|1";
    let secret = enrol_as(&s, &clock, key);
    let wrong = |n: u32| (0..n).for_each(|_| assert!(s.verify(key, "x").is_err()));
    for round in 1..=3 {
        wrong(9);
        clock.advance(STEP);
        let now = code_for_tests(secret.expose(), clock.now_ms()).unwrap();
        s.verify(key, &now).unwrap();
        assert!(alerts.0.lock().unwrap().is_empty(), "round {round}");
    }
    assert_eq!(
        s.take_wrong_codes(key).unwrap(),
        27,
        "a good code hides none"
    );
    assert_eq!(s.take_wrong_codes(key).unwrap(), 0);
    wrong(29);
    let want = Alert::WrongCodes {
        factor: key.into(),
        count: 10,
    };
    assert_eq!(*alerts.0.lock().unwrap(), [want]);
    assert_eq!(s.take_wrong_codes("nobody").unwrap(), 0);
}

/// R13.
#[test]
fn wrong_codes_at_the_same_time_all_count() {
    let (s, clock) = setup();
    enrol(&s, &clock);
    std::thread::scope(|t| {
        for _ in 0..5 {
            t.spawn(|| (0..10).for_each(|_| assert!(s.verify("directory/alice", "x").is_err())));
        }
    });
    let e = s.verify("directory/alice", "x").unwrap_err();
    assert_eq!(e.refusal(), Some(Refusal::FactorBlocked));
}

/// R22.
#[test]
fn a_reset_also_ends_the_enrolment_code() {
    let (s, _) = setup();
    let code = s.issue_enrol_code("directory/alice").unwrap();
    s.reset("directory/alice").unwrap();
    let e = s.redeem_enrol_code("directory/alice", code.expose());
    assert_eq!(e.unwrap_err().refusal(), Some(Refusal::EnrolmentNotAllowed));
}

/// RFC 6238 appendix B, SHA-1 rows, last six digits.
#[test]
fn rfc_6238_vectors() {
    let secret = b"12345678901234567890";
    for (secs, code) in [
        (59, "287082"),
        (1_111_111_109, "081804"),
        (1_111_111_111, "050471"),
        (1_234_567_890, "005924"),
        (2_000_000_000, "279037"),
        (20_000_000_000, "353130"),
    ] {
        let step = matching_step(secret, code.into(), secs * 1000).unwrap();
        assert_eq!(step, Some(secs / 30), "{secs}");
    }
}

#[test]
fn window_is_one_step_and_input_is_strict() {
    let secret = b"12345678901234567890";
    let now = 1_111_111_109_000;
    assert!(
        matching_step(secret, "081804".into(), now + 30_000)
            .unwrap()
            .is_some()
    );
    assert!(
        matching_step(secret, "081804".into(), now - 30_000)
            .unwrap()
            .is_some()
    );
    assert!(
        matching_step(secret, "081804".into(), now + 60_000)
            .unwrap()
            .is_none()
    );
    assert!(
        matching_step(secret, "081804".into(), now - 90_000)
            .unwrap()
            .is_none()
    );
    for bad in ["", "81804", "0818044", " 81804", "08180a", "०८१८०४"] {
        assert!(matching_step(secret, bad.into(), now).unwrap().is_none());
    }
}

#[test]
fn a_code_works_once_and_never_an_older_one() {
    let (s, clock) = setup();
    let secret = enrol(&s, &clock);
    let key = "directory/alice";
    let at = |t| code_for_tests(secret.expose(), t).unwrap();
    // The code of the enrolment itself is used up.
    let e = s.verify(key, &at(T0)).unwrap_err();
    assert_eq!(e.refusal(), Some(Refusal::TotpReplayed));
    clock.advance(60_000);
    s.verify(key, &at(T0 + 60_000)).unwrap();
    assert!(s.verify(key, &at(T0 + 60_000)).is_err());
    assert!(s.verify(key, &at(T0 + 30_000)).is_err(), "older step");
    clock.advance(30_000);
    s.verify(key, &at(T0 + 90_000)).unwrap();
    assert!(s.verify("directory/bob", &at(T0 + 90_000)).is_err());
}

#[test]
fn one_code_used_by_many_at_once_has_one_winner() {
    let (s, clock) = setup();
    let secret = enrol(&s, &clock);
    clock.advance(60_000);
    let code = code_for_tests(secret.expose(), T0 + 60_000).unwrap();
    let wins = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..16)
            .map(|_| sc.spawn(|| s.verify("directory/alice", &code).is_ok()))
            .collect();
        hs.into_iter()
            .filter_map(|h| h.join().ok())
            .filter(|x| *x)
            .count()
    });
    assert_eq!(wins, 1);
}

#[test]
fn enrolment_rules() {
    let (s, clock) = setup();
    assert!(s.confirm("directory/alice", "123456").is_err());
    let e = s
        .begin("directory/alice", "alice", "directory/alice")
        .unwrap();
    assert!(e.uri.expose().starts_with("otpauth://totp/"));
    assert!(!format!("{e:?}").contains(e.secret_base32.expose()));
    assert!(
        !s.is_enrolled("directory/alice").unwrap(),
        "not before a first code"
    );
    clock.advance(PENDING_TTL_MS);
    let code = code_for_tests(e.secret_base32.expose(), clock.now_ms()).unwrap();
    assert!(s.confirm("directory/alice", &code).is_err(), "too late");
    enrol(&s, &clock);
    let again = s
        .begin("directory/alice", "alice", "directory/alice")
        .unwrap_err();
    assert_eq!(again.refusal(), Some(Refusal::TotpAlreadyEnrolled));
    assert!(s.reset("directory/alice").unwrap());
    assert!(
        s.begin("directory/alice", "alice", "directory/alice")
            .is_ok()
    );
}

#[test]
fn enrol_code_is_bound_to_the_person_and_works_once() {
    let (s, clock) = setup();
    let old = s.issue_enrol_code("directory/alice").unwrap();
    let code = s.issue_enrol_code("directory/alice").unwrap();
    assert!(
        s.redeem_enrol_code("directory/alice", old.expose())
            .is_err()
    );
    assert!(s.redeem_enrol_code("directory/bob", code.expose()).is_err());
    assert!(s.redeem_enrol_code("directory/alice", "").is_err());
    s.redeem_enrol_code("directory/alice", code.expose())
        .unwrap();
    assert!(
        s.redeem_enrol_code("directory/alice", code.expose())
            .is_err()
    );
    let late = s.issue_enrol_code("directory/alice").unwrap();
    clock.advance(ENROL_CODE_TTL_MS);
    assert!(
        s.redeem_enrol_code("directory/alice", late.expose())
            .is_err()
    );
}
