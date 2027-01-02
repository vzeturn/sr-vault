#![cfg(feature = "checks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod net;
use net::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use sv_readiness::checks::target::{Host, TargetPolicy};
use sv_readiness::checks::{Caller, Request};
use sv_readiness::facts::*;

const BAD_V4: &[&str] = &[
    "0.0.0.0",
    "0.1.2.3",
    "127.0.0.1",
    "127.8.8.8",
    "169.254.0.1",
    "169.254.169.254",
    "168.63.129.16",
    "100.100.100.200",
    "192.0.0.192",
    "224.0.0.1",
    "239.1.1.1",
    "240.0.0.1",
    "255.255.255.255",
    OWN,
    "10.9.0.250",
];
const BAD_V6: &[&str] = &[
    "::",
    "::1",
    "fe80::1",
    "ff02::1",
    "fd00:ec2::254",
    "fd20:ce::254",
    "2001:0:1:2::3",
    "2001:db8::5",
];
const GOOD: &[&str] = &[
    "10.9.0.6",
    "192.168.1.1",
    "172.17.0.2",
    "8.8.8.8",
    "100.64.0.1",
    "2001:db8::6",
    "fd12::1",
];

fn policy() -> TargetPolicy {
    TargetPolicy::new([ip(OWN), ip("10.9.0.250"), ip("2001:db8::5")])
}

/// The same IPv4 address in every IPv6 form that leads there.
fn hidden(v4: Ipv4Addr) -> Vec<Ipv6Addr> {
    let [a, b, c, d] = v4.octets();
    let (h, l) = (u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]));
    vec![
        v4.to_ipv6_mapped(),
        Ipv6Addr::new(0, 0, 0, 0, 0, 0, h, l),
        Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, h, l),
        Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, h, l),
        Ipv6Addr::new(0x2002, h, l, 0, 0, 0, 0, 1),
    ]
}

#[test]
fn t1_addresses() {
    let p = policy();
    for bad in BAD_V4 {
        let v4: Ipv4Addr = bad.parse().unwrap();
        assert_eq!(p.check(v4.into()), Err(Fault::AddressForbidden), "{bad}");
        for v6 in hidden(v4) {
            assert_eq!(p.check(v6.into()), Err(Fault::AddressForbidden), "{v6}");
        }
    }
    for bad in BAD_V6 {
        assert_eq!(p.check(ip(bad)), Err(Fault::AddressForbidden), "{bad}");
    }
    for good in GOOD {
        assert_eq!(p.check(ip(good)), Ok(ip(good)), "{good}");
    }
    let mapped: IpAddr = Ipv4Addr::new(10, 9, 0, 6).to_ipv6_mapped().into();
    assert_eq!(p.check(mapped), Ok(ip("10.9.0.6")));
}

#[test]
fn t4_spellings() {
    let long = format!("{}.example.test", "a".repeat(64));
    let longer = ["abcdefgh"; 32].join(".");
    for bad in [
        "",
        " ",
        ".",
        "127.1",
        "0x7f.1",
        "0x7f000001",
        "2130706433",
        "0177.0.0.1",
        "1.2.3",
        "a..b",
        "user@host",
        "host/path",
        "host:22",
        "a b",
        "a\nb",
        "a\r\nHost: b",
        "-a.test",
        "a-.test",
        "é.test",
        "http://a.test",
        "a.test?",
        "a.test#",
        "%31.test",
        "[::1",
        "fe80::1%eth0",
        &long,
        &longer,
    ] {
        assert_eq!(Host::parse(bad), Err(Fault::AddressInvalid), "{bad:?}");
    }
    for bad in ["localhost", "LOCALHOST.", "a.localhost"] {
        assert_eq!(Host::parse(bad), Err(Fault::AddressForbidden), "{bad:?}");
    }
    let name = |s: &str| Host::parse(s).unwrap().to_string();
    assert_eq!(name(" DC1.Example.Test. "), "dc1.example.test");
    assert_eq!(name("[2001:db8::6]"), "2001:db8::6");
    assert_eq!(name("::ffff:10.9.0.6"), "10.9.0.6");
    assert_eq!(
        Host::parse("2001:db8::6").unwrap().with_port(636),
        "[2001:db8::6]:636"
    );
}

fn everything(host: &str) -> Vec<Request> {
    use sv_readiness::checks::Cloud;
    vec![
        time_servers(&[host]),
        directory(host, None),
        log_target(host, None),
        Request::Backup {
            host: host.into(),
            port: 22,
            host_key: None,
            login: None,
            path: "backup".into(),
        },
        Request::MicrosoftProxy {
            host: host.into(),
            port: 3128,
            cloud: Cloud::Global,
            tenant: "example.test".into(),
            extra_ca_pem: None,
        },
        Request::Gateway {
            address: host.into(),
        },
    ]
}

/// Entered as it is, and as the answer of the DNS: nothing is opened, nothing is sent.
#[tokio::test]
async fn t1_t2_nothing_reaches_a_forbidden_address() {
    let net = Net::new();
    let c = net.checker();
    for (n, bad) in BAD_V4.iter().chain(&BAD_V6[..5]).enumerate() {
        let name = format!("evil{n}.example.test");
        net.name(&name, &[bad]);
        for host in [(*bad).to_owned(), name] {
            let plan = c.plan(Caller::Background, everything(&host)).await.unwrap();
            assert_eq!(plan.targets(), [], "{host}");
            let r = c.start(plan).unwrap().finished().await;
            for o in r
                .observations
                .iter()
                .filter(|o| o.check != Check::Controllers)
            {
                let named = o.check == Check::Gateway && host.contains("evil");
                match &o.seen {
                    Seen::Fault(Fault::AddressInvalid) if named => {}
                    Seen::Fault(f) => assert_eq!(*f, Fault::AddressForbidden, "{host} {o:?}"),
                    other => assert_eq!(*other, Seen::NotTested(Why::StepBefore), "{host}"),
                }
            }
        }
    }
    assert!(net.wall.opened().is_empty() && net.dialed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn t2_only_the_good_address_is_used() {
    let net = Net::new();
    net.name(
        "mixed.example.test",
        &["127.0.0.1", "10.9.0.6", OWN, "10.9.0.6"],
    );
    net.name("none.example.test", &[]);
    let r = net
        .run(vec![time_servers(&[
            "mixed.example.test",
            "none.example.test",
            "gone.example.test",
        ])])
        .await;
    let of = |h: &str| {
        r.observations
            .iter()
            .find(|o| o.target.as_deref() == Some(h))
            .unwrap()
            .seen
            .clone()
    };
    assert_eq!(of("mixed.example.test:123"), Seen::Fault(Fault::Refused));
    assert_eq!(
        of("none.example.test:123"),
        Seen::Fault(Fault::NameNotFound)
    );
    assert_eq!(
        of("gone.example.test:123"),
        Seen::Fault(Fault::NameNotFound)
    );
    assert_eq!(net.wall.opened(), [at("10.9.0.6:123")]);
}

/// The DNS gives another address after the plan was shown.
#[tokio::test]
async fn t3_the_shown_address_counts() {
    let net = Net::new();
    net.name("dc1.example.test", &["10.9.0.6"]);
    let c = net.checker();
    let plan = c
        .plan(
            Caller::Background,
            vec![log_target("dc1.example.test", None)],
        )
        .await
        .unwrap();
    assert_eq!(plan.targets()[0].addresses, [ip("10.9.0.6")]);
    let looked_up = net.looked_up.load(Ordering::SeqCst);
    net.name("dc1.example.test", &["127.0.0.1"]);
    c.start(plan).unwrap().finished().await;
    assert_eq!(*net.dialed.lock().unwrap(), [at("10.9.0.6:6514")]);
    assert_eq!(net.looked_up.load(Ordering::SeqCst), looked_up);
}

/// The vault gets the address of the target between plan and start.
#[tokio::test]
async fn t3_the_own_address_changes() {
    let net = Net::new();
    let c = net.checker();
    let plan = c
        .plan(Caller::Background, vec![log_target("10.9.0.6", None)])
        .await
        .unwrap();
    net.own
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .push(ip("10.9.0.6"));
    let r = c.start(plan).unwrap().finished().await;
    assert_eq!(fault(&r, Check::LogConnection), Fault::AddressForbidden);
    assert!(net.wall.opened().is_empty());
}

#[tokio::test]
async fn t5_own_addresses_are_unknown() {
    for own in [None, Some(vec![])] {
        let net = Net::new();
        *net.own.lock().unwrap() = own;
        let r = net.run(everything("10.9.0.6")).await;
        assert!(net.wall.opened().is_empty());
        assert!(
            !r.observations
                .iter()
                .any(|o| matches!(&o.seen, Seen::Fact(f) if f.check() != Check::Controllers))
        );
        assert_eq!(fault(&r, Check::LogConnection), Fault::Internal);
    }
}

#[tokio::test]
async fn own_address_is_not_a_taken_address() {
    let net = Net::new();
    let r = net
        .run(vec![Request::AddressFree {
            address: OWN.into(),
        }])
        .await;
    assert_eq!(
        find(&r, Check::AddressFree).seen,
        Seen::NotTested(Why::OwnAddress)
    );
}
