#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use sv_readiness::facts::*;
use sv_readiness::watch::AlertKind;
use sv_readiness::{AlertBook, CheckResult, Limits, changes, next_due, results};

fn run(all: &[Observation]) -> Vec<CheckResult> {
    results(all, NOW, &Limits::default())
}
fn ldaps(good: bool) -> Observation {
    let seen = if good {
        Seen::Fact(Fact::Ldaps)
    } else {
        Seen::Fault(Fault::Refused)
    };
    Observation::new(Check::Ldaps, Source::Vault, NOW, seen).on("dc1.example.test:636")
}

#[test]
fn r10_one_alert_and_one_when_well() {
    let mut book = AlertBook::default();
    let mut told = Vec::new();
    let skipped = Observation::new(
        Check::Ldaps,
        Source::Vault,
        NOW,
        Seen::NotTested(Why::Cancelled),
    );
    let steps = [
        ldaps(true),
        ldaps(false),
        ldaps(true),
        ldaps(false),
        skipped.on("dc1.example.test:636"),
        ldaps(false),
        ldaps(false),
        ldaps(false),
        ldaps(true),
        ldaps(true),
    ];
    for (n, o) in steps.into_iter().enumerate() {
        // Stored and loaded after every run.
        let json = serde_json::to_string(&book).unwrap();
        book = serde_json::from_str(&json).unwrap();
        told.extend(book.record(&run(&[o])).into_iter().map(|a| (n, a.kind)));
    }
    assert_eq!(told, [(5, AlertKind::Lost), (8, AlertKind::WellAgain)]);
}

#[test]
fn r10_points_are_apart() {
    let mut book = AlertBook::default();
    let other = vault_fault(Check::Ldaps, Fault::Refused).on("dc2.example.test:636");
    let bad = run(&[ldaps(false), other]);
    // The same run twice in one list counts once.
    let twice: Vec<_> = bad.iter().chain(&bad).cloned().collect();
    assert!(book.record(&twice).is_empty());
    assert_eq!(book.record(&bad).len(), 2);
    assert_eq!(book.record(&run(&[ldaps(true)])).len(), 1);
    book.keep(|_, _| false);
    assert_eq!(book, AlertBook::default());
    // A browser raises no alert.
    let lie = run(&[browser("ann", Fact::MsSignInPage { reachable: false })]);
    for _ in 0..3 {
        assert!(book.record(&lie).is_empty());
    }
}

#[test]
fn r11_changes() {
    let before = run(&[ldaps(true), vault(Fact::ServiceAccount), time("a", 1)]);
    assert!(changes(&before, &before).is_empty());
    let now = run(&[ldaps(false), vault(Fact::ServiceAccount), time("b", 1)]);
    let found: Vec<_> = changes(&before, &now)
        .into_iter()
        .map(|c| (c.check, c.before, c.now))
        .collect();
    assert_eq!(
        found,
        [
            (Check::TimeServer, Some(State::Ok), None),
            (Check::TimeServer, None, Some(State::Ok)),
            (Check::Ldaps, Some(State::Ok), Some(State::Failed)),
        ]
    );
}

#[test]
fn r12_next_run() {
    const MINUTE: i64 = 60_000;
    for &check in Check::ALL {
        for random in [0, 1, 299_999, 300_000, 3_600_000, u32::MAX] {
            let wait = next_due(check, NOW, random) - NOW;
            let daily = (24 * 60 * MINUTE..=25 * 60 * MINUTE).contains(&wait);
            assert!(
                daily || (15 * MINUTE..=20 * MINUTE).contains(&wait),
                "{check:?} {wait}"
            );
            // Never so rare that a result is outdated before the next one.
            assert!(wait < sv_readiness::results::max_age_ms(check));
        }
        assert_eq!(next_due(check, i64::MAX, 1), i64::MAX);
    }
}
