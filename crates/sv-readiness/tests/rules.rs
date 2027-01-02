#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use std::collections::BTreeSet;
use sv_readiness::facts::*;
use sv_readiness::results::max_age_ms;
use sv_readiness::rules::{Kind, Topic};
use sv_readiness::{Limits, RULES, Setting, Way, can_go_live, recommend, results};

fn live(all: &[Observation]) -> bool {
    can_go_live(all, NOW, &Limits::default())
}
fn blocking(all: &[Observation]) -> BTreeSet<String> {
    let cards = cards(all).into_iter().filter(|r| r.blocks);
    cards.map(|r| r.id.into_owned()).collect()
}
fn state(all: &[Observation], check: Check) -> State {
    let all = results(all, NOW, &Limits::default());
    all.iter().find(|r| r.check == check).unwrap().state
}

#[test]
fn r1_nothing_is_known() {
    let all = results(&[], NOW, &Limits::default());
    assert_eq!(all.len(), Check::ALL.len());
    assert!(
        all.iter()
            .all(|r| r.state == State::NotTested && r.at.is_none())
    );
    let cards = cards(&[]);
    assert!(cards.iter().all(|r| r.setting.is_none()));
    assert!(
        cards
            .iter()
            .all(|r| matches!(r.kind, Kind::Test | Kind::Open)),
        "{cards:#?}"
    );
    let expected = [
        "break_glass_untested",
        "certificate_untested",
        "machine_untested",
        "shares_untested",
        "time_untested",
        "way_in_untested",
    ];
    assert!(blocking(&[]).iter().eq(expected.iter()));
}

#[test]
fn r1_good_environment() {
    assert!(live(&good()));
    let settings: Vec<_> = cards(&good()).iter().map(|r| (r.kind, r.setting)).collect();
    assert!(
        settings.iter().all(|(k, _)| *k == Kind::Use),
        "{settings:?}"
    );
    let bad: Vec<_> = results(&good(), NOW, &Limits::default())
        .into_iter()
        .filter(|r| r.state != State::Ok)
        .collect();
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The table of docs/readiness.md, and the other rules one by one.
#[test]
fn r2_every_rule_can_be_reached() {
    use Check as C;
    let no_ms_vault = &[C::MsVaultDirect, C::MsVaultProxy];
    let ldap = &[C::Ldaps, C::StartTls, C::DirectoryClock];
    let blocked = |c| vault_fault(c, Fault::TimedOut);
    let page = |who, reachable| browser(who, Fact::MsSignInPage { reachable });
    let not_needed = |c, from| Observation::new(c, from, NOW, Seen::NotNeeded);
    let cases: Vec<(&str, Vec<Observation>)> = vec![
        (
            "machine_small",
            but(&[C::Memory], vec![vault(Fact::Memory { mib: 2048 })]),
        ),
        ("machine_untested", but(&[C::Cores], vec![])),
        (
            "address_taken",
            but(
                &[C::AddressFree],
                vec![vault(Fact::AddressFree { free: false })],
            ),
        ),
        (
            "address_static",
            but(
                &[C::StaticAddress],
                vec![vault(Fact::StaticAddress { fixed: false })],
            ),
        ),
        (
            "name_missing",
            but(
                &[C::DnsForward],
                vec![vault_fault(C::DnsForward, Fault::NameNotFound)],
            ),
        ),
        ("time_wrong", but(&[C::TimeServer], vec![time("a", 31_000)])),
        (
            "time_disagrees",
            but(&[C::TimeServer], vec![time("a", 31_000), time("b", 1)]),
        ),
        (
            "time_untested",
            but(&[C::TimeServer, C::DirectoryClock], vec![]),
        ),
        (
            "directory_clock_off",
            but(
                &[C::DirectoryClock],
                vec![vault(Fact::DirectoryClock { offset_ms: 60_000 })],
            ),
        ),
        (
            "directory_first",
            but(
                &[C::MsSignInPage, C::MsTestSignIn],
                vec![page("ann", false)],
            ),
        ),
        (
            "microsoft_waits_for_time",
            but(&[C::TimeServer], vec![time("a", -90_000)]),
        ),
        (
            "microsoft_tenant_wrong",
            but(
                &[C::MsTenant, C::MsTestSignIn],
                vec![browser("ann", Fact::MsTenant { found: false })],
            ),
        ),
        (
            "microsoft_keys_blocked",
            but(
                &[C::MsKeys, C::MsTestSignIn],
                vec![browser("ann", Fact::MsKeys { count: 0 })],
            ),
        ),
        (
            "microsoft_test_failed",
            but(
                &[C::MsTestSignIn],
                vec![vault_fault(C::MsTestSignIn, Fault::ConsentMissing)],
            ),
        ),
        ("microsoft_test_first", but(&[C::MsTestSignIn], vec![])),
        (
            "microsoft_some_networks",
            but(&[], vec![page("bob", false)]),
        ),
        ("microsoft_tenant_untested", but(&[C::MsTenant], vec![])),
        ("microsoft_first", good()),
        ("microsoft_untested", but(&[C::MsSignInPage], vec![])),
        ("keys_by_vault", good()),
        (
            "keys_by_proxy",
            but(&[C::MsVaultDirect], vec![blocked(C::MsVaultDirect)]),
        ),
        (
            "keys_by_administrators",
            but(no_ms_vault, vec![blocked(C::MsVaultDirect)]),
        ),
        (
            "keys_by_one_administrator",
            but(
                &[C::MsVaultDirect, C::MsVaultProxy, C::Administrators],
                vec![people(Fact::Administrators { count: 1 })],
            ),
        ),
        (
            "keys_untested",
            but(
                &[C::MsVaultDirect, C::MsVaultProxy, C::Administrators],
                vec![],
            ),
        ),
        (
            "directory_account_refused",
            but(
                &[C::ServiceAccount],
                vec![vault_fault(C::ServiceAccount, Fault::SignInRefused)],
            ),
        ),
        ("directory_test_account", but(&[C::ServiceAccount], vec![])),
        ("directory_ready", good()),
        (
            "directory_start_tls",
            but(
                &[C::Ldaps],
                vec![vault_fault(C::Ldaps, Fault::Refused).on("dc1.example.test:636")],
            ),
        ),
        (
            "directory_ca_missing",
            but(ldap, vec![vault_fault(C::Ldaps, Fault::TlsNotTrusted)]),
        ),
        (
            "directory_certificate_bad",
            but(ldap, vec![vault_fault(C::Ldaps, Fault::TlsWrongName)]),
        ),
        (
            "directory_no_ldaps",
            but(ldap, vec![blocked(C::Ldaps), blocked(C::StartTls)]),
        ),
        (
            "directory_not_found",
            but(
                &[C::Ldaps, C::StartTls, C::Controllers],
                vec![vault_fault(C::Controllers, Fault::NameNotFound)],
            ),
        ),
        ("directory_untested", but(&[C::Ldaps, C::StartTls], vec![])),
        (
            "one_controller",
            but(
                &[C::Controllers],
                vec![vault(Fact::Controllers { count: 1 })],
            ),
        ),
        ("unseal_tpm", good()),
        (
            "unseal_tpm_without_secure_boot",
            but(
                &[C::SecureBoot],
                vec![vault(Fact::SecureBoot { on: false })],
            ),
        ),
        (
            "unseal_shares",
            but(&[C::Tpm], vec![vault(Fact::Tpm { present: false })]),
        ),
        ("unseal_untested", but(&[C::Tpm], vec![])),
        (
            "certificate_name",
            but(
                &[C::CertName],
                vec![vault(Fact::CertName { matches: false })],
            ),
        ),
        (
            "certificate_expired",
            but(&[C::CertExpiry], vec![vault(Fact::CertExpiry { days: -1 })]),
        ),
        (
            "certificate_chain",
            but(
                &[C::CertChain],
                vec![vault(Fact::CertChain {
                    trusted: false,
                    self_issued: false,
                })],
            ),
        ),
        ("certificate_untested", but(&[C::CertName], vec![])),
        (
            "certificate_soon",
            but(&[C::CertExpiry], vec![vault(Fact::CertExpiry { days: 20 })]),
        ),
        (
            "certificate_internal",
            but(
                &[C::CertChain],
                vec![vault(Fact::CertChain {
                    trusted: false,
                    self_issued: true,
                })],
            ),
        ),
        (
            "browser_trust",
            but(
                &[C::CertBrowser],
                vec![browser("ann", Fact::CertBrowser { trusted: false })],
            ),
        ),
        (
            "log_failed",
            but(&[C::LogConnection], vec![blocked(C::LogConnection)]),
        ),
        (
            "log_missing",
            but(&[C::LogConnection, C::LogMessage], vec![]),
        ),
        (
            "backup_failed",
            but(
                &[C::BackupWrite],
                vec![vault_fault(C::BackupWrite, Fault::NotPermitted)],
            ),
        ),
        (
            "backup_missing",
            but(&[C::BackupTarget, C::BackupWrite], vec![]),
        ),
        (
            "restore_missing",
            but(
                &[C::RestoreTest],
                vec![vault(Fact::RestoreTest { days_ago: None })],
            ),
        ),
        (
            "services_waiting",
            but(
                &[C::Services],
                vec![Observation::fact(
                    Source::Services,
                    NOW,
                    Fact::Services {
                        ready: 1,
                        needs_check: 2,
                        other: 0,
                    },
                )],
            ),
        ),
        (
            "second_administrator",
            but(
                &[C::Administrators],
                vec![people(Fact::Administrators { count: 1 })],
            ),
        ),
        (
            "second_approver",
            but(&[C::Approvers], vec![people(Fact::Approvers { count: 1 })]),
        ),
        (
            "break_glass_missing",
            but(
                &[C::BreakGlass],
                vec![people(Fact::BreakGlass { enrolled: 0 })],
            ),
        ),
        ("break_glass_untested", but(&[C::BreakGlass], vec![])),
        (
            "shares_open",
            but(
                &[C::KeyShares],
                vec![people(Fact::KeyShares {
                    confirmed: 4,
                    total: 5,
                })],
            ),
        ),
        ("shares_untested", but(&[C::KeyShares], vec![])),
        (
            "time_no_source",
            but(
                &[C::TimeServer, C::DirectoryClock],
                vec![Observation::new(
                    C::TimeServer,
                    Source::Vault,
                    NOW,
                    Seen::NotTested(Why::NoTimeSource),
                )],
            ),
        ),
        (
            "no_way_in",
            but(
                &[C::MsTestSignIn, C::ServiceAccount],
                vec![
                    vault_fault(C::MsTestSignIn, Fault::NotAssigned),
                    vault_fault(C::ServiceAccount, Fault::SignInRefused),
                ],
            ),
        ),
        (
            "way_in_untested",
            but(&[C::MsTestSignIn, C::ServiceAccount], vec![]),
        ),
    ];
    let mut reached = BTreeSet::new();
    for (id, facts) in &cases {
        let cards = cards(facts);
        let card = cards.iter().find(|r| r.id == *id);
        let card = card.unwrap_or_else(|| {
            panic!(
                "{id}: {:?}",
                cards.iter().map(|r| &r.id).collect::<Vec<_>>()
            )
        });
        assert!(!card.facts.is_empty(), "{id} rests on nothing");
        reached.insert(*id);
    }
    for r in RULES.iter().filter(|r| r.kind != Kind::Fine) {
        assert!(reached.contains(r.id), "no case for {}", r.id);
    }
    // Ways that are not wanted leave no card.
    let without = but(
        &[C::MsSignInPage, C::Ldaps],
        vec![
            not_needed(C::MsSignInPage, Source::Browser),
            not_needed(C::Ldaps, Source::Vault),
        ],
    );
    assert_eq!(card(&without, Topic::SignIn), "");
    assert_eq!(card(&without, Topic::MicrosoftKeys), "");
}

#[test]
fn rules_are_whole() {
    let ids: BTreeSet<_> = RULES.iter().map(|r| r.id).collect();
    assert_eq!(ids.len(), RULES.len());
    for t in Topic::ALL {
        let last = RULES.iter().rfind(|r| r.topic == *t).unwrap();
        // Fits with no facts and with all.
        for facts in [vec![], good()] {
            let one = recommend(&facts, NOW, &Limits::default());
            assert!(one.iter().filter(|r| r.topic == *t).count() <= 1);
        }
        assert!(matches!(last.kind, Kind::Fine | Kind::Test), "{}", last.id);
    }
    for r in RULES {
        assert!(r.kind == Kind::Fine || !r.rests_on.is_empty(), "{}", r.id);
        assert!(
            !r.blocks || r.must,
            "{} blocks but can be passed over",
            r.id
        );
        assert_eq!(r.kind == Kind::Use, r.setting.is_some(), "{}", r.id);
    }
}

#[test]
fn r3_sign_in_in_every_combination() {
    let page = |who, reachable| browser(who, Fact::MsSignInPage { reachable });
    let pages = [
        vec![],
        vec![page("ann", true)],
        vec![page("ann", false)],
        vec![page("ann", true), page("bob", false)],
        vec![Observation::new(
            Check::MsSignInPage,
            Source::Browser,
            NOW,
            Seen::NotTested(Why::NotSupported),
        )],
    ];
    let tenant = |found| browser("ann", Fact::MsTenant { found });
    let tenants = [vec![], vec![tenant(true)], vec![tenant(false)]];
    let fail = Observation::fault(
        Check::MsTestSignIn,
        Source::Browser,
        NOW,
        Fault::ConsentMissing,
    );
    let tests = [
        vec![],
        vec![vault(Fact::MsTestSignIn)],
        vec![fail.clone().by("ann")],
        vec![vault(Fact::MsTestSignIn), fail.by("ann")],
        vec![vault_fault(Check::MsTestSignIn, Fault::ClientIdUnknown)],
    ];
    let times = [
        vec![],
        vec![time("a", 5)],
        vec![time("a", 50_000)],
        vec![time("a", 5), time("b", -50_000)],
    ];
    let keys = [
        vec![],
        vec![vault(Fact::MsVaultDirect { keys: 3 })],
        vec![
            vault(Fact::MsVaultDirect { keys: 0 }),
            vault_fault(Check::MsVaultProxy, Fault::ProxyRefused),
        ],
    ];
    let mut n = 0;
    for (p, page) in pages.iter().enumerate() {
        for (t, tenant) in tenants.iter().enumerate() {
            for (s, test) in tests.iter().enumerate() {
                for (c, clock) in times.iter().enumerate() {
                    for (k, key) in keys.iter().enumerate() {
                        for admins in 0..3 {
                            let mut all: Vec<_> = [page, tenant, test, clock, key]
                                .into_iter()
                                .flatten()
                                .cloned()
                                .collect();
                            all.push(people(Fact::Administrators { count: admins }));
                            let cards = cards(&all);
                            let name = format!("{p}{t}{s}{c}{k}{admins}");
                            let topics: BTreeSet<_> = cards.iter().map(|r| r.topic).collect();
                            assert_eq!(topics.len(), cards.len(), "{name}");
                            let setting = |s| cards.iter().any(|r| r.setting == Some(s));
                            let proved = p == 1 && t == 1 && matches!(s, 1 | 3) && c == 1;
                            assert_eq!(setting(Setting::MicrosoftFirstAutomatic), proved, "{name}");
                            if setting(Setting::MicrosoftOffered) {
                                assert!(matches!(s, 1 | 3) && c == 1, "{name}");
                            }
                            assert_eq!(
                                setting(Setting::KeysByVaultDirect),
                                k == 1 && matches!(p, 1 | 3)
                                    || k == 1 && p == 2 && matches!(s, 1 | 3),
                                "{name}"
                            );
                            let held = cards.iter().any(|r| r.holds.contains(&Way::Totp));
                            assert_eq!(held, c >= 2, "{name}");
                            n += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(n, 5 * 3 * 5 * 4 * 3 * 3);
}

#[test]
fn r3_directory_and_unseal_in_every_combination() {
    let on = |f, port: u16, host| vault(f).on(format!("{host}.example.test:{port}"));
    let ldaps = [
        vec![],
        vec![on(Fact::Ldaps, 636, "dc1")],
        vec![on(Fact::Ldaps, 636, "dc1"), on(Fact::Ldaps, 636, "dc2")],
        vec![vault_fault(Check::Ldaps, Fault::TlsNotTrusted)],
        vec![vault_fault(Check::Ldaps, Fault::ConnectionClosed)],
        vec![Observation::new(
            Check::Ldaps,
            Source::Vault,
            NOW,
            Seen::NotNeeded,
        )],
    ];
    let starts = [
        vec![],
        vec![on(Fact::StartTls, 389, "dc1")],
        vec![vault_fault(Check::StartTls, Fault::StartTlsRefused)],
    ];
    let accounts = [
        vec![],
        vec![vault(Fact::ServiceAccount)],
        vec![vault_fault(Check::ServiceAccount, Fault::SignInRefused)],
    ];
    let tpms = [
        vec![],
        vec![vault(Fact::Tpm { present: true })],
        vec![vault(Fact::Tpm { present: false })],
    ];
    let boots = [
        vec![],
        vec![vault(Fact::SecureBoot { on: true })],
        vec![vault(Fact::SecureBoot { on: false })],
    ];
    for (l, ldap) in ldaps.iter().enumerate() {
        for (s, start) in starts.iter().enumerate() {
            for (a, account) in accounts.iter().enumerate() {
                for (t, tpm) in tpms.iter().enumerate() {
                    for boot in &boots {
                        let all: Vec<_> = [ldap, start, account, tpm, boot]
                            .into_iter()
                            .flatten()
                            .cloned()
                            .collect();
                        let cards = cards(&all);
                        let name = format!("{l}{s}{a}{t}");
                        let topics: BTreeSet<_> = cards.iter().map(|r| r.topic).collect();
                        assert_eq!(topics.len(), cards.len(), "{name}");
                        let setting = |s| cards.iter().any(|r| r.setting == Some(s));
                        let secure = matches!(l, 1 | 2);
                        assert_eq!(setting(Setting::DirectoryLdaps), secure && a == 1, "{name}");
                        assert_eq!(
                            setting(Setting::DirectoryStartTls),
                            !secure && s == 1 && a == 1,
                            "{name}"
                        );
                        assert_eq!(setting(Setting::AutomaticUnseal), t == 1, "{name}");
                        assert_eq!(setting(Setting::KeySharesAtStart), t == 2, "{name}");
                        let way_in = cards.iter().any(|r| r.topic == Topic::WayIn);
                        assert_eq!(!way_in, (secure || s == 1) && a == 1, "{name}");
                    }
                }
            }
        }
    }
}

#[test]
fn r4_one_fact_is_missing() {
    use Check::*;
    for &check in Check::ALL {
        let all = but(&[check], vec![]);
        assert_eq!(state(&all, check), State::NotTested, "{check:?}");
        let blocks = matches!(
            check,
            Processor | Cores | Memory | DiskSize | CertName | CertExpiry | BreakGlass | KeyShares
        );
        assert_eq!(live(&all), !blocks, "{check:?}");
    }
    assert!(!live(&but(&[TimeServer, DirectoryClock, MsClock], vec![])));
    assert!(!live(&but(&[MsTestSignIn, ServiceAccount], vec![])));
    assert!(!live(&but(&[MsTestSignIn, Ldaps, StartTls], vec![])));
}

#[test]
fn r5_time() {
    let clocks = |instead| but(&[Check::TimeServer, Check::DirectoryClock], instead);
    let answer = |instead| card(&clocks(instead), Topic::Time);
    assert_eq!(answer(vec![time("a", 30_000)]), "");
    assert_eq!(
        answer(vec![time("a", 30_001), time("b", -99_000)]),
        "time_wrong"
    );
    assert_eq!(
        answer(vec![time("a", 1), time("b", 2), time("c", 99_000)]),
        ""
    );
    assert_eq!(
        answer(vec![time("a", 1), time("b", 99_000)]),
        "time_disagrees"
    );
    let silent = |h: &str| vault_fault(Check::TimeServer, Fault::TimedOut).on(h);
    assert_eq!(answer(vec![silent("a"), silent("b")]), "time_untested");
    let controller = |ms| vault(Fact::DirectoryClock { offset_ms: ms });
    assert_eq!(answer(vec![silent("a"), controller(900)]), "");
    assert_eq!(answer(vec![silent("a"), controller(45_000)]), "time_wrong");
    // The controller is off, the time servers are right: the vault is right.
    let all = clocks(vec![time("a", 1), controller(45_000)]);
    assert_eq!(card(&all, Topic::Time), "directory_clock_off");
    assert!(live(&all));
    for extreme in [i64::MIN, i64::MAX] {
        assert_eq!(answer(vec![time("a", extreme)]), "time_wrong");
    }
    // Held back: sign-in with TOTP and Microsoft.
    let cards = cards(&clocks(vec![time("a", 40_000)]));
    let wrong = cards.iter().find(|r| r.topic == Topic::Time).unwrap();
    assert_eq!(wrong.holds, [Way::Totp, Way::Microsoft]);
    assert_eq!(wrong.values["seconds"], "40");
}

#[test]
fn r6_never_plain_ldap() {
    use Fault::*;
    for fault in [
        TlsNotTrusted,
        TlsWrongName,
        TlsExpired,
        Refused,
        TimedOut,
        ConnectionClosed,
    ] {
        let gone = &[Check::Ldaps, Check::StartTls, Check::DirectoryClock];
        let all = but(
            gone,
            vec![
                vault_fault(Check::Ldaps, fault).on("dc1.example.test:636"),
                vault_fault(Check::StartTls, fault).on("dc1.example.test:389"),
            ],
        );
        let cards = cards(&all);
        let card = cards.iter().find(|r| r.topic == Topic::Directory).unwrap();
        assert_eq!(card.kind, Kind::Repair);
        assert!(card.repair.is_some() && card.otherwise.is_none() && card.setting.is_none());
    }
    // Two controllers, one answers.
    let one = but(
        &[Check::Ldaps, Check::StartTls],
        vec![
            vault(Fact::Ldaps).on("dc1.example.test:636"),
            vault_fault(Check::Ldaps, Refused).on("dc2.example.test:636"),
        ],
    );
    assert_eq!(card(&one, Topic::Failover), "one_controller");
    assert_eq!(card(&one, Topic::Directory), "directory_ready");
    assert!(live(&one));
}

#[test]
fn r7_old_future_and_impossible_facts() {
    let limits = Limits::default();
    for o in good() {
        let mut old = o.clone();
        old.at = NOW - max_age_ms(o.check) - 1;
        let mut future = o.clone();
        future.at = NOW + 10 * 60_000;
        for (o, why) in [(old, "why.outdated"), (future, "why.outdated")] {
            let r = sv_readiness::results::judge(&o, NOW, &limits);
            assert_eq!(
                (r.state, r.meaning.as_ref()),
                (State::NotTested, why),
                "{o:?}"
            );
        }
    }
    // A clock that jumped to the end of all days.
    let mut o = vault(Fact::Ldaps);
    o.at = i64::MIN;
    assert_eq!(
        sv_readiness::results::judge(&o, i64::MAX, &limits).state,
        State::NotTested
    );
    let fake = [
        Observation::fact(Source::Browser, NOW, Fact::MsTestSignIn),
        Observation::fact(
            Source::Browser,
            NOW,
            Fact::KeyShares {
                confirmed: 5,
                total: 5,
            },
        ),
        Observation::fact(
            Source::Browser,
            NOW,
            Fact::TimeServer {
                offset_ms: 0,
                stratum: 1,
            },
        ),
        Observation::fact(Source::Vault, NOW, Fact::BreakGlass { enrolled: 1 }),
        Observation::new(Check::Ldaps, Source::Vault, NOW, Seen::Fact(Fact::StartTls)),
    ];
    for o in &fake {
        let r = sv_readiness::results::judge(o, NOW, &limits);
        assert_eq!(
            (r.state, r.meaning.as_ref()),
            (State::NotTested, "why.invalid")
        );
    }
    assert_eq!(cards(&fake), cards(&[]));
}

#[test]
fn r8_order_does_not_matter() {
    let mut all = good();
    let mut older = vault_fault(Check::Ldaps, Fault::Refused).on("dc1.example.test:636");
    older.at = NOW - 60_000;
    all.push(older);
    all.push(browser("bob", Fact::MsSignInPage { reachable: false }));
    let (cards_before, results_before) = (cards(&all), results(&all, NOW, &Limits::default()));
    for n in 1..all.len() {
        all.rotate_left(n);
        let (mut a, mut b) = (cards(&all), cards_before.clone());
        for r in a.iter_mut().chain(&mut b) {
            r.facts.sort_by_key(|f| format!("{f:?}"));
        }
        assert_eq!(a, b);
        assert_eq!(results(&all, NOW, &Limits::default()), results_before);
    }
    let dc1 = results_before
        .iter()
        .find(|r| r.check == Check::Ldaps)
        .unwrap();
    assert_eq!(dc1.state, State::Ok);
}

#[test]
fn r9_start_tls_is_not_needed_beside_ldaps() {
    let refused =
        |h: &str| vault_fault(Check::StartTls, Fault::Refused).on(format!("{h}.example.test:389"));
    let all = but(
        &[Check::StartTls, Check::Ldaps],
        vec![
            vault(Fact::Ldaps).on("dc1.example.test:636"),
            refused("dc1"),
            refused("dc2"),
        ],
    );
    let all = results(&all, NOW, &Limits::default());
    let find = |h: &str| all.iter().find(|r| r.target.as_deref() == Some(h)).unwrap();
    assert_eq!(find("dc1.example.test:389").state, State::NotNeeded);
    assert!(find("dc1.example.test:389").repair.is_none());
    assert_eq!(find("dc2.example.test:389").state, State::Failed);
}
