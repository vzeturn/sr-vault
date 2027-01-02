#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use sv_readiness::facts::*;
use sv_readiness::rules::Topic;
use sv_readiness::{BrowserReport, Limits, can_go_live, recommend, results};

fn report(json: &str) -> Result<BrowserReport, serde_json::Error> {
    serde_json::from_str(json)
}

#[test]
fn b1_what_a_browser_cannot_say() {
    for bad in [
        r#"{"test_sign_in": true}"#,
        r#"{"sign_in_page": true, "source": "vault"}"#,
        r#"{"sign_in_page": "ok"}"#,
        r#"{"state": "ok"}"#,
        r#"{"at": 1}"#,
        r#"{"test_sign_in_fault": "<b>hello</b>"}"#,
        r#"{"keys": -1}"#,
        r#""ok""#,
    ] {
        assert!(report(bad).is_err(), "{bad}");
    }
    let all = report(
        r#"{"sign_in_page":true,"tenant":true,"keys":4,"clock_offset_ms":-20,
        "test_sign_in_fault":"consent_missing","certificate_trusted":false}"#,
    );
    let seen = all.unwrap().observations(&"ann".to_owned(), NOW);
    assert_eq!(seen.len(), 6);
    for o in &seen {
        assert!(o.is_valid() && o.from == Source::Browser && o.reporter.as_deref() == Some("ann"));
        assert!(!matches!(o.seen, Seen::Fact(Fact::MsTestSignIn)));
    }
    assert!(
        report("{}")
            .unwrap()
            .observations(&"ann".to_owned(), NOW)
            .is_empty()
    );
}

/// Every report on top of a good, an empty and a bad vault.
#[test]
fn b2_a_lie_decides_nothing() {
    let limits = Limits::default();
    let bad_time = but(
        &[Check::TimeServer, Check::DirectoryClock],
        vec![time("a", 60_000)],
    );
    let yes_no = [None, Some(true), Some(false)];
    for facts in [good(), vec![], bad_time] {
        // The browser facts of the fixture would be replaced by a newer report anyway.
        let facts: Vec<_> = facts
            .into_iter()
            .filter(|o| o.from != Source::Browser)
            .collect();
        let decided = |all: &[Observation]| {
            let cards = recommend(all, NOW, &limits);
            let blocking: Vec<_> = cards
                .iter()
                .filter(|r| r.blocks)
                .map(|r| r.id.clone())
                .collect();
            let time: Vec<_> = cards
                .iter()
                .filter(|r| r.topic == Topic::Time)
                .map(|r| r.id.clone())
                .collect();
            (blocking, time, can_go_live(all, NOW, &limits))
        };
        let before = decided(&facts);
        for page in yes_no {
            for tenant in yes_no {
                for keys in [None, Some(0), Some(u32::MAX)] {
                    for clock in [None, Some(0), Some(90_000), Some(i64::MIN)] {
                        for fault in [None, Some(Fault::Internal)] {
                            let r = BrowserReport {
                                sign_in_page: page,
                                tenant,
                                keys,
                                clock_offset_ms: clock,
                                test_sign_in_fault: fault,
                                certificate_trusted: page,
                            };
                            let mut all = facts.clone();
                            all.extend(r.observations(&"eve".to_owned(), NOW));
                            assert_eq!(decided(&all), before, "{r:?}");
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn b3_two_networks() {
    let mut all = good();
    let from_bob = BrowserReport {
        sign_in_page: Some(false),
        ..BrowserReport::default()
    };
    all.extend(from_bob.observations(&"bob".to_owned(), NOW));
    assert_eq!(card(&all, Topic::SignIn), "microsoft_some_networks");
    let rows = results(&all, NOW, &Limits::default());
    let pages: Vec<_> = rows
        .iter()
        .filter(|r| r.check == Check::MsSignInPage)
        .collect();
    assert_eq!(pages.len(), 2);
    assert_ne!(pages[0].state, pages[1].state);
}

#[test]
fn b4_a_proof_stands() {
    let mut all = good();
    let r = BrowserReport {
        test_sign_in_fault: Some(Fault::NotAssigned),
        ..BrowserReport::default()
    };
    all.extend(r.observations(&"eve".to_owned(), NOW + 1000));
    assert_eq!(card(&all, Topic::SignIn), "microsoft_first");
}

#[test]
fn b5_numbers_beyond_sense() {
    let r = BrowserReport {
        keys: Some(u32::MAX),
        clock_offset_ms: Some(i64::MAX),
        ..BrowserReport::default()
    };
    let seen = r.observations(&"eve".to_owned(), NOW);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].seen, Seen::Fact(Fact::MsKeys { count: 100 }));
}
