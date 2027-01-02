#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use std::collections::BTreeSet;
use sv_readiness::facts::*;
use sv_readiness::results::{judge, repair_of};
use sv_readiness::rules::{Kind, Setting, Topic, Way};
use sv_readiness::texts::{all, placeholders, text};
use sv_readiness::{Lang, Limits, RULES, Values, render};

/// One good and one bad fact of every kind.
fn facts() -> Vec<Fact> {
    let mut out: Vec<Fact> = good()
        .into_iter()
        .filter_map(|o| match o.seen {
            Seen::Fact(f) => Some(f),
            _ => None,
        })
        .collect();
    out.extend([
        Fact::Processor {
            arch: Arch::Other,
            aes: false,
        },
        Fact::Cores { count: 1 },
        Fact::Memory { mib: 1 },
        Fact::DiskSize { gib: 1 },
        Fact::DiskDelay { p95_us: 90_000 },
        Fact::Firmware { uefi: false },
        Fact::SecureBoot { on: false },
        Fact::Tpm { present: false },
        Fact::Link { up: false },
        Fact::StaticAddress { fixed: false },
        Fact::AddressFree { free: false },
        Fact::Gateway { answers: false },
        Fact::DnsForward { matches: false },
        Fact::DnsReverse { matches: false },
        Fact::Mtu { bytes: 1400 },
        Fact::Mtu { bytes: 576 },
        Fact::TimeServer {
            offset_ms: 9_000,
            stratum: 3,
        },
        Fact::TimeServer {
            offset_ms: 90_000,
            stratum: 3,
        },
        Fact::DirectoryClock { offset_ms: 90_000 },
        Fact::MsClock { offset_ms: 90_000 },
        Fact::MsSignInPage { reachable: false },
        Fact::MsKeys { count: 0 },
        Fact::MsTenant { found: false },
        Fact::MsVaultDirect { keys: 0 },
        Fact::MsVaultProxy { keys: 0 },
        Fact::Controllers { count: 0 },
        Fact::Controllers { count: 1 },
        Fact::Groups {
            direct: 0,
            nested: 0,
        },
        Fact::CertName { matches: false },
        Fact::CertChain {
            trusted: false,
            self_issued: true,
        },
        Fact::CertChain {
            trusted: false,
            self_issued: false,
        },
        Fact::CertExpiry { days: -3 },
        Fact::CertExpiry { days: 3 },
        Fact::CertBrowser { trusted: false },
        Fact::BackupSpace { free_mib: 1 },
        Fact::RestoreTest { days_ago: None },
        Fact::RestoreTest {
            days_ago: Some(900),
        },
        Fact::Services {
            ready: 0,
            needs_check: 3,
            other: 1,
        },
        Fact::Administrators { count: 0 },
        Fact::Administrators { count: 1 },
        Fact::Approvers { count: 1 },
        Fact::BreakGlass { enrolled: 0 },
        Fact::KeyShares {
            confirmed: 1,
            total: 5,
        },
    ]);
    out
}

/// Every key that a row of the page can show, with the values it brings.
fn rows() -> Vec<(String, Values)> {
    let source = |c: Check| {
        *Source::ALL
            .iter()
            .rev()
            .find(|s| c.may_come_from(**s))
            .unwrap()
    };
    let mut seen: Vec<Observation> = Vec::new();
    for f in facts() {
        let mut from = source(f.check());
        if f == Fact::MsTestSignIn {
            from = Source::Vault;
        }
        seen.push(Observation::fact(from, NOW, f).on("dc1.example.test:636"));
    }
    for &c in Check::ALL {
        seen.extend(
            Fault::ALL
                .iter()
                .map(|f| Observation::fault(c, source(c), NOW, *f).on("10.9.0.7:636")),
        );
        seen.extend(
            Why::ALL
                .iter()
                .map(|w| Observation::new(c, source(c), NOW, Seen::NotTested(*w))),
        );
        seen.push(Observation::new(c, source(c), NOW, Seen::NotNeeded));
    }
    let mut out = vec![(
        "start_tls.not_needed".to_owned(),
        Values::from([("host".into(), "dc1".into())]),
    )];
    for o in &seen {
        assert!(o.is_valid(), "{o:?}");
        let r = judge(o, NOW, &Limits::default());
        if r.state != State::Ok && !matches!(o.seen, Seen::NotTested(_) | Seen::NotNeeded) {
            assert!(r.repair.is_some(), "{o:?} has no repair");
        }
        for key in [Some(r.meaning), r.repair, r.command].into_iter().flatten() {
            out.push((key.into_owned(), r.values.clone()));
        }
    }
    out
}

/// Keys that are named after an id.
fn names() -> Vec<String> {
    let mut out = Vec::new();
    let mut put =
        |kind: &str, ids: Vec<&str>| out.extend(ids.iter().map(|i| format!("{kind}.{i}")));
    put("check", Check::ALL.iter().map(|c| c.id()).collect());
    put("area", Area::ALL.iter().map(|c| c.id()).collect());
    put("state", State::ALL.iter().map(|c| c.id()).collect());
    put("source", Source::ALL.iter().map(|c| c.id()).collect());
    put("topic", Topic::ALL.iter().map(|c| c.id()).collect());
    put("setting", Setting::ALL.iter().map(|c| c.id()).collect());
    put("way", Way::ALL.iter().map(|c| c.id()).collect());
    out
}

fn rule_keys() -> Vec<String> {
    let mut out = Vec::new();
    for r in RULES.iter().filter(|r| r.kind != Kind::Fine) {
        out.extend([format!("rule.{}", r.id), format!("rule.{}.why", r.id)]);
        if r.kind == Kind::Use && !r.must {
            out.push(format!("rule.{}.else", r.id));
        }
        if let Some(f) = r.repair {
            out.push(f.to_owned());
            let cmd = f.replacen("fix.", "cmd.", 1);
            out.extend(text(&cmd).map(|_| cmd));
        }
    }
    out
}

#[test]
fn r13_every_text_exists_once_in_both_languages() {
    let keys: BTreeSet<_> = all().map(|t| t.key).collect();
    assert_eq!(keys.len(), all().count(), "a key is there twice");
    for t in all() {
        assert!(
            !t.vi.trim().is_empty() && !t.en.trim().is_empty(),
            "{}",
            t.key
        );
        let names = |s| placeholders(s).into_iter().collect::<BTreeSet<_>>();
        assert_eq!(names(t.vi), names(t.en), "{}", t.key);
        assert!(
            !t.vi.contains(['\u{2013}', '\u{2014}']) && !t.en.contains(['\u{2013}', '\u{2014}']),
            "{}",
            t.key
        );
        if t.key.starts_with("cmd.") {
            assert_eq!(t.vi, t.en);
        }
    }
    let mut used: BTreeSet<String> = names().into_iter().chain(rule_keys()).collect();
    used.extend(rows().into_iter().map(|(k, _)| k));
    used.insert("why.never".into());
    let missing: Vec<_> = used.iter().filter(|k| !keys.contains(k.as_str())).collect();
    assert!(missing.is_empty(), "missing: {missing:?}");
    let unused: Vec<_> = keys.iter().filter(|k| !used.contains(**k)).collect();
    assert!(unused.is_empty(), "unused: {unused:?}");
}

#[test]
fn r13_every_placeholder_is_filled() {
    for (key, values) in rows() {
        for name in placeholders(text(&key).unwrap().en) {
            assert!(values.contains_key(name), "{key} needs {name}");
        }
    }
    // The cards of r2 bring their own values.
    for r in cards(&good()).iter().chain(&cards(&[])) {
        for key in [Some(&r.title), Some(&r.reason), r.otherwise.as_ref()]
            .into_iter()
            .flatten()
        {
            for name in placeholders(text(key).unwrap().en) {
                assert!(r.values.contains_key(name), "{key} needs {name}");
            }
        }
    }
}

#[test]
fn repair_exists_for_every_check_and_fault() {
    for c in Check::ALL {
        for f in Fault::ALL {
            assert!(text(repair_of(*c, *f)).is_some(), "{c:?} {f:?}");
        }
    }
}

#[test]
fn r14_hostile_values() {
    let values = |host: &str| Values::from([("host".to_owned(), host.to_owned())]);
    for evil in [
        "a; Remove-Item C:\\",
        "$(id)",
        "`id`",
        "a b",
        "'x'",
        "a|b",
        "a\nb",
        "-Force",
        "",
        "a&b",
        "ä",
    ] {
        let cmd = render("cmd.address_taken", Lang::En, &values(evil));
        assert!(
            cmd.contains("<host>") && (evil.is_empty() || !cmd.contains(&format!(" {evil}"))),
            "{cmd}"
        );
    }
    let good = render("cmd.address_taken", Lang::En, &values("10.9.0.7"));
    assert!(good.starts_with("Test-Connection 10.9.0.7"));
    // A value with braces stays what it is.
    let key = all()
        .find(|t| t.key.starts_with("fault.") && t.en.contains("{host}"))
        .map(|t| t.key);
    if let Some(key) = key {
        let mut v = values("{port}");
        v.insert("port".into(), "SECOND".into());
        let text = render(key, Lang::En, &v);
        assert!(text.contains("{port}"), "{text}");
    }
    assert_eq!(
        render("no.such.key", Lang::Vi, &Values::new()),
        "no.such.key"
    );
}

#[test]
fn r13_no_command_with_a_gap() {
    let of = |target| {
        let o = Observation::fault(Check::Ldaps, Source::Vault, NOW, Fault::TimedOut);
        let r = judge(&o.on(target), NOW, &Limits::default());
        (r.repair.is_some(), r.command.is_some())
    };
    assert_eq!(of("dc1.example.test:636"), (true, true));
    assert_eq!(of("dc1.example.test"), (true, false));
}
