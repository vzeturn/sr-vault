#![cfg(feature = "checks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod net;
use net::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use sv_readiness::checks::{Caller, Protocol, Refused, Request};
use sv_readiness::facts::*;
use sv_types::SystemRole;

fn person(roles: &[SystemRole]) -> Caller {
    Caller::Person {
        id: "ann".into(),
        roles: roles.to_vec(),
    }
}
/// Accepts and says nothing.
async fn silent(net: &Arc<Net>, shown: &[&str]) {
    let real = serve(|s| async move {
        tokio::time::sleep(Duration::from_secs(60)).await;
        drop(s);
    });
    let real = real.await;
    shown.iter().for_each(|s| net.lead(s, real));
}

#[tokio::test]
async fn t6_who_may_check() {
    let c = Net::new().checker();
    let ask = || vec![log_target("10.9.0.6", None)];
    for roles in [
        &[][..],
        &[SystemRole::Auditor],
        &[SystemRole::Operator, SystemRole::Auditor],
    ] {
        assert_eq!(
            c.plan(person(roles), ask()).await.unwrap_err(),
            Refused::NotAllowed
        );
    }
    for by in [
        person(&[SystemRole::Admin]),
        person(&[SystemRole::Owner]),
        Caller::Background,
    ] {
        assert_eq!(c.plan(by, ask()).await.unwrap().targets().len(), 1);
    }
}

#[tokio::test]
async fn t7_one_run_at_a_time() {
    let net = Net::new();
    silent(&net, &["10.9.0.6:6514"]).await;
    let c = net.checker();
    let plan = || c.plan(Caller::Background, vec![log_target("10.9.0.6", None)]);
    let run = c.start(plan().await.unwrap()).unwrap();
    assert_eq!(c.start(plan().await.unwrap()).err(), Some(Refused::Busy));
    run.cancel();
    run.finished().await;
    // The place is free again.
    drop(c.start(plan().await.unwrap()).unwrap());
}

#[tokio::test(start_paused = true)]
async fn t7_an_old_plan() {
    let c = Net::new().checker();
    let plan = c.plan(Caller::Background, vec![]).await.unwrap();
    tokio::time::advance(Duration::from_secs(601)).await;
    assert_eq!(c.start(plan).err(), Some(Refused::Expired));
}

#[tokio::test(start_paused = true)]
async fn t8_limits() {
    let c = Net::new().checker();
    let admin = || person(&[SystemRole::Admin]);
    for _ in 0..20 {
        c.plan(admin(), vec![]).await.unwrap();
    }
    assert_eq!(
        c.plan(admin(), vec![]).await.unwrap_err(),
        Refused::TooOften
    );
    // The background is not held back by people.
    c.plan(Caller::Background, vec![]).await.unwrap();
    tokio::time::advance(Duration::from_secs(601)).await;
    c.plan(admin(), vec![]).await.unwrap();

    // One more than the settings hold; exactly as many as they hold pass.
    let hosts: Vec<String> = (10..21).map(|n| format!("10.9.0.{n}")).collect();
    let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
    assert_eq!(hosts.len(), sv_readiness::MAX_DIRECTORY_SERVERS + 1);
    let many = |n| {
        (0..n)
            .map(|_| time_servers(&hosts[..8]))
            .collect::<Vec<_>>()
    };
    for too_many in [
        vec![time_servers(&hosts)],
        many(6),
        (0..41).map(|_| time_servers(&[])).collect(),
    ] {
        assert_eq!(
            c.plan(Caller::Background, too_many).await.unwrap_err(),
            Refused::TooManyTargets
        );
    }
    assert!(c.plan(Caller::Background, many(5)).await.is_ok());
}

#[tokio::test]
async fn t9_exactly_the_shown_address_is_opened() {
    let net = Net::new();
    net.name("log.example.test", &["10.9.0.6", "10.9.0.7"]);
    let r = net
        .run(vec![
            log_target("log.example.test", None),
            time_servers(&["10.9.0.8"]),
        ])
        .await;
    assert_eq!(fault(&r, Check::LogConnection), Fault::Refused);
    assert_eq!(
        net.wall.opened(),
        [at("10.9.0.6:6514"), at("10.9.0.7:6514"), at("10.9.0.8:123")]
    );
    for rule in net.wall.opened.lock().unwrap().iter() {
        let udp = rule.to.port() == 123;
        assert_eq!(
            rule.protocol,
            if udp { Protocol::Udp } else { Protocol::Tcp }
        );
        assert!(rule.lasts > Duration::from_secs(60) && rule.lasts < Duration::from_secs(300));
    }
}

#[tokio::test]
async fn t9_opening_fails_hangs_panics_or_comes_late() {
    for mode in ["fail", "hang", "panic", "late"] {
        let net = Net::new();
        *net.wall.mode.lock().unwrap() = mode;
        let r = net.run(vec![log_target("10.9.0.6", None)]).await;
        assert_eq!(
            fault(&r, Check::LogConnection),
            Fault::RuleNotOpened,
            "{mode}"
        );
        assert_eq!(
            find(&r, Check::LogMessage).seen,
            Seen::NotTested(Why::StepBefore)
        );
        assert!(net.dialed.lock().unwrap().is_empty(), "{mode}");
        if mode == "late" {
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(net.wall.opened().len(), 1);
            assert!(net.wall.is_shut(), "opened late and forgotten");
        }
    }
}

#[tokio::test]
async fn t9_cancel_and_drop() {
    for drop_it in [false, true] {
        let net = Net::new();
        let hosts: Vec<String> = (20..28).map(|n| format!("10.9.0.{n}")).collect();
        let shown: Vec<String> = hosts.iter().map(|h| format!("{h}:6514")).collect();
        silent(&net, &shown.iter().map(String::as_str).collect::<Vec<_>>()).await;
        let c = net.checker();
        let requests = hosts.iter().map(|h| log_target(h, None)).collect();
        let run = c
            .start(c.plan(Caller::Background, requests).await.unwrap())
            .unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!net.wall.is_shut());
        let start = Instant::now();
        if drop_it {
            drop(run);
            while !net.wall.is_shut() {
                assert!(start.elapsed() < Duration::from_secs(3));
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        } else {
            run.cancel();
            let r = run.finished().await;
            assert!(start.elapsed() < Duration::from_secs(3));
            assert_eq!(r.observations.len(), 16);
            assert!(
                r.observations
                    .iter()
                    .all(|o| o.seen == Seen::NotTested(Why::Cancelled))
            );
            assert!(net.wall.is_shut());
        }
        // Those that waited never opened anything.
        assert_eq!(net.wall.opened().len(), 4);
    }
}

#[tokio::test]
async fn t9_the_check_panics() {
    let net = Net::new();
    net.panics.store(true, Ordering::SeqCst);
    let r = net.run(vec![log_target("10.9.0.6", None)]).await;
    assert_eq!(fault(&r, Check::LogConnection), Fault::Internal);
    assert_eq!(net.wall.opened().len(), 1);
}

#[tokio::test]
async fn t10_closing_fails() {
    let net = Net::new();
    net.wall.closing_fails.store(2, Ordering::SeqCst);
    let r = net.run(vec![log_target("10.9.0.6", None)]).await;
    assert!(r.left_open.is_empty());

    net.wall.closing_fails.store(1000, Ordering::SeqCst);
    let r = net
        .start(vec![log_target("10.9.0.6", None)])
        .await
        .finished()
        .await;
    assert!(r.finished);
    assert_eq!(r.left_open, [at("10.9.0.6:6514")]);
}

#[tokio::test]
async fn t11_four_at_once() {
    static NOW: AtomicUsize = AtomicUsize::new(0);
    static MOST: AtomicUsize = AtomicUsize::new(0);
    let net = Net::new();
    let real = serve(|s| async move {
        let n = NOW.fetch_add(1, Ordering::SeqCst) + 1;
        MOST.fetch_max(n, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(150)).await;
        NOW.fetch_sub(1, Ordering::SeqCst);
        drop(s);
    })
    .await;
    let mut requests = Vec::new();
    for n in 30..42 {
        let host = format!("10.9.0.{n}");
        net.lead(&format!("{host}:6514"), real);
        requests.push(log_target(&host, None));
    }
    let run = net.start(requests).await;
    assert_eq!(run.progress().total, 12);
    let r = run.finished().await;
    assert_eq!((r.done, r.observations.len()), (12, 24));
    // The server may notice an end a little later than the next start.
    assert!((2..=5).contains(&MOST.load(Ordering::SeqCst)), "{MOST:?}");
}

/// Names of the vault in the DNS, without contacting anything.
#[tokio::test]
async fn vault_name() {
    let net = Net::new();
    net.name("vault.example.test", &[OWN]);
    net.name("other.example.test", &["10.9.0.9"]);
    let ask = |name: &str, address: &str| Request::VaultName {
        name: name.into(),
        address: ip(address),
    };
    let r = net.run(vec![ask("Vault.example.test", OWN)]).await;
    assert_eq!(
        fact(&r, Check::DnsForward),
        &Fact::DnsForward { matches: true }
    );
    assert_eq!(
        fact(&r, Check::DnsReverse),
        &Fact::DnsReverse { matches: true }
    );
    let r = net.run(vec![ask("other.example.test", OWN)]).await;
    assert_eq!(
        fact(&r, Check::DnsForward),
        &Fact::DnsForward { matches: false }
    );
    assert_eq!(
        fact(&r, Check::DnsReverse),
        &Fact::DnsReverse { matches: false }
    );
    let r = net.run(vec![ask("gone.example.test", "10.9.0.77")]).await;
    assert_eq!(fault(&r, Check::DnsForward), Fault::NameNotFound);
    assert_eq!(fault(&r, Check::DnsReverse), Fault::NameNotFound);
    let r = net.run(vec![ask("10.9.0.9", OWN)]).await;
    assert_eq!(fault(&r, Check::DnsForward), Fault::AddressInvalid);
    assert!(net.wall.opened().is_empty());
}
