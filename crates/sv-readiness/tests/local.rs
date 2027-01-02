#![cfg(feature = "checks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! H13 and H14: the certificate of the vault, and the machine, from made-up files. T12: the limit of
//! 30 seconds for a whole check.
mod net;
use net::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use sv_readiness::checks::{Caller, Checker, CheckerConfig, Request, RunReport};
use sv_readiness::facts::*;
use tokio::time::Instant;

const NAME: &str = "vault.example.test";

async fn certificate(chain: &str, name: &str, ca: Option<&Ca>) -> RunReport {
    let ask = Request::Certificate {
        chain_pem: chain.into(),
        name: name.into(),
        ca_pem: ca.map(|c| c.pem.clone()),
    };
    Net::new().run(vec![ask]).await
}

#[tokio::test]
async fn h13_own_certificate() {
    let (ca, other) = (Ca::new("made up CA"), Ca::new("other CA"));
    let (pem, _) = ca.leaf(|p| p.subject_alt_names = vec![dns(NAME)]);
    let r = certificate(&pem, NAME, Some(&ca)).await;
    assert_eq!(fact(&r, Check::CertName), &Fact::CertName { matches: true });
    let chain = |trusted, self_issued| Fact::CertChain {
        trusted,
        self_issued,
    };
    assert_eq!(fact(&r, Check::CertChain), &chain(true, false));
    assert!(matches!(fact(&r, Check::CertExpiry), Fact::CertExpiry { days } if *days > 10_000));
    assert_eq!(
        find(&r, Check::CertChain).cert.as_ref().unwrap().names,
        [NAME]
    );

    let r = certificate(&pem, "other.example.test", Some(&other)).await;
    assert_eq!(
        fact(&r, Check::CertName),
        &Fact::CertName { matches: false }
    );
    assert_eq!(fact(&r, Check::CertChain), &chain(false, false));
    let r = certificate(&pem, NAME, None).await;
    assert_eq!(fact(&r, Check::CertChain), &chain(false, false));

    let (old, _) = ca.leaf(|p| {
        p.subject_alt_names = vec![dns(NAME)];
        p.not_after = rcgen::date_time_ymd(2021, 1, 1);
    });
    let r = certificate(&old, NAME, Some(&ca)).await;
    // Expired is its own point; name and chain are still right.
    assert_eq!(fact(&r, Check::CertName), &Fact::CertName { matches: true });
    assert_eq!(fact(&r, Check::CertChain), &chain(true, false));
    assert!(matches!(fact(&r, Check::CertExpiry), Fact::CertExpiry { days } if *days < 0));
    let (early, _) = ca.leaf(|p| p.not_before = rcgen::date_time_ymd(2098, 1, 1));
    let r = certificate(&early, NAME, Some(&ca)).await;
    assert_eq!(fact(&r, Check::CertExpiry), &Fact::CertExpiry { days: -1 });

    let r = certificate(&ca.pem, NAME, None).await;
    assert_eq!(fact(&r, Check::CertChain), &chain(false, true));
    let cut = &pem[..pem.len() / 2];
    for junk in [
        "",
        "hello",
        cut,
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
    ] {
        let r = certificate(junk, NAME, Some(&ca)).await;
        for c in [Check::CertName, Check::CertChain, Check::CertExpiry] {
            assert_eq!(fault(&r, c), Fault::CaInvalid);
        }
    }
}

struct Tree(PathBuf);
impl Tree {
    fn new(files: &[(&str, &[u8])]) -> Self {
        let dir = std::env::temp_dir().join(format!("sv-readiness-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        for (name, content) in files {
            let path = dir.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }
        Self(dir)
    }
}
impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn rooted(root: &Path) -> (Arc<Net>, Checker) {
    let net = Net::new();
    for h in ["10.9.0.6", "10.9.0.7", "10.9.0.8", "10.9.0.9"] {
        // Port 9 swallows everything.
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        net.lead(&format!("{h}:9"), sink.local_addr().unwrap());
        std::mem::forget(sink);
    }
    let c = Checker::new(CheckerConfig {
        wire: net.clone(),
        outbound: net.wall.clone(),
        source: Source::Installer,
        own: vec![],
        root: root.into(),
    });
    (net, c)
}
async fn look(root: &Path, requests: Vec<Request>) -> RunReport {
    let (net, c) = rooted(root).await;
    let r = c
        .start(c.plan(Caller::Background, requests).await.unwrap())
        .unwrap()
        .finished()
        .await;
    assert!(net.wall.is_shut());
    r
}
const CPU: &[u8] = b"processor : 0\nflags\t: fpu aes sse\n\nprocessor : 1\nflags\t: fpu aes sse\n";
const SB: &str = "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

#[tokio::test]
async fn h14_machine() {
    let data = Tree::new(&[]);
    let machine = || {
        vec![Request::Machine {
            data_dir: data.0.clone(),
        }]
    };
    let tree = Tree::new(&[
        ("proc/cpuinfo", CPU),
        (
            "proc/meminfo",
            b"MemTotal:        4015524 kB\nMemFree: 1 kB\n",
        ),
        ("sys/class/tpm/tpm0/tpm_version_major", b"2\n"),
        ("sys/class/dmi/id/sys_vendor", b"Microsoft Corporation\n"),
        ("sys/class/dmi/id/product_name", b"Virtual Machine\n"),
        (SB, b"\x06\0\0\0\x01"),
    ]);
    let r = look(&tree.0, machine()).await;
    assert!(matches!(
        fact(&r, Check::Processor),
        Fact::Processor { aes: true, .. }
    ));
    assert_eq!(fact(&r, Check::Cores), &Fact::Cores { count: 2 });
    assert_eq!(fact(&r, Check::Memory), &Fact::Memory { mib: 3921 });
    assert_eq!(fact(&r, Check::Firmware), &Fact::Firmware { uefi: true });
    assert_eq!(fact(&r, Check::SecureBoot), &Fact::SecureBoot { on: true });
    assert_eq!(fact(&r, Check::Tpm), &Fact::Tpm { present: true });
    assert_eq!(
        fact(&r, Check::Hypervisor),
        &Fact::Hypervisor {
            found: Hypervisor::HyperV
        }
    );
    assert!(matches!(fact(&r, Check::DiskSize), Fact::DiskSize { .. }));
    assert!(matches!(
        fact(&r, Check::DiskDelay),
        Fact::DiskDelay { p95_us: 1.. }
    ));
    assert_eq!(
        fs::read_dir(&data.0).unwrap().count(),
        0,
        "a file stayed behind"
    );

    // One core without AES, old TPM, BIOS, other hypervisors.
    let one = b"processor : 0\nflags : aes\nprocessor : 1\nflags : vaes\n";
    for (vendor, product, found) in [
        ("VMware, Inc.", "VMware7,1", Hypervisor::Vmware),
        ("QEMU", "Standard PC (Q35 + ICH9, 2009)", Hypervisor::Kvm),
        ("innotek GmbH", "VirtualBox", Hypervisor::VirtualBox),
        ("Xen", "HVM domU", Hypervisor::Xen),
        ("Microsoft Corporation", "Surface Book", Hypervisor::None),
        ("Made Up Ltd", "Server", Hypervisor::None),
    ] {
        let tree = Tree::new(&[
            ("proc/cpuinfo", one),
            ("sys/class/tpm/tpm0/tpm_version_major", b"1\n"),
            ("sys/class/dmi/id/sys_vendor", vendor.as_bytes()),
            ("sys/class/dmi/id/product_name", product.as_bytes()),
        ]);
        let r = look(&tree.0, machine()).await;
        assert!(matches!(
            fact(&r, Check::Processor),
            Fact::Processor { aes: false, .. }
        ));
        assert_eq!(fact(&r, Check::Firmware), &Fact::Firmware { uefi: false });
        assert_eq!(fact(&r, Check::SecureBoot), &Fact::SecureBoot { on: false });
        assert_eq!(fact(&r, Check::Tpm), &Fact::Tpm { present: false });
        assert_eq!(fact(&r, Check::Hypervisor), &Fact::Hypervisor { found });
    }
}

#[tokio::test]
async fn h14_empty_and_broken() {
    let empty = Tree::new(&[]);
    let broken = Tree::new(&[
        ("proc/cpuinfo", b"\xff\xfe"),
        ("proc/meminfo", b"MemTotal: lots\n"),
        ("proc/net/arp", b"\xff"),
        ("sys/class/net/eth0/mtu", b"-5\n"),
        (SB, b"\x06"),
    ]);
    for tree in [&empty, &broken] {
        let r = look(
            &tree.0,
            vec![
                Request::Machine {
                    data_dir: tree.0.join("not/there"),
                },
                Request::Network {
                    interface: "eth0".into(),
                    dhcp: true,
                },
                Request::Gateway {
                    address: "10.9.0.6".into(),
                },
            ],
        );
        let r = r.await;
        for c in [
            Check::Processor,
            Check::Cores,
            Check::Memory,
            Check::DiskSize,
            Check::DiskDelay,
            Check::Hypervisor,
            Check::Mtu,
            Check::Link,
            Check::Gateway,
        ] {
            assert_eq!(
                find(&r, c).seen,
                Seen::NotTested(Why::NotSupported),
                "{c:?}"
            );
        }
        assert_eq!(
            fact(&r, Check::StaticAddress),
            &Fact::StaticAddress { fixed: false }
        );
    }
}

#[tokio::test]
async fn h14_network() {
    let arp = b"IP address       HW type     Flags       HW address            Mask     Device
10.9.0.6         0x1         0x2         02:42:ac:11:00:02     *        eth0
10.9.0.60        0x1         0x2         02:42:ac:11:00:03     *        eth0
10.9.0.7         0x1         0x0         00:00:00:00:00:00     *        eth0
";
    let tree = Tree::new(&[
        ("proc/net/arp", arp),
        ("sys/class/net/eth0/operstate", b"up\n"),
        ("sys/class/net/eth0/mtu", b"1500\n"),
        ("sys/class/net/eth1/operstate", b"down\n"),
        ("sys/class/net/eth2/operstate", b"unknown\n"),
        ("sys/class/net/eth2/carrier", b"1\n"),
        ("secret", b"up\n"),
    ]);
    let link = |i: &str| {
        vec![Request::Network {
            interface: i.into(),
            dhcp: false,
        }]
    };
    let r = look(&tree.0, link("eth0")).await;
    assert_eq!(fact(&r, Check::Link), &Fact::Link { up: true });
    assert_eq!(fact(&r, Check::Mtu), &Fact::Mtu { bytes: 1500 });
    assert_eq!(
        fact(&r, Check::StaticAddress),
        &Fact::StaticAddress { fixed: true }
    );
    assert_eq!(
        fact(&look(&tree.0, link("eth1")).await, Check::Link),
        &Fact::Link { up: false }
    );
    assert_eq!(
        fact(&look(&tree.0, link("eth2")).await, Check::Link),
        &Fact::Link { up: true }
    );
    for bad in ["", "..", "../../..", "a/b", "averyveryverylongname"] {
        let r = look(&tree.0, link(bad)).await;
        assert_eq!(
            find(&r, Check::Link).seen,
            Seen::NotTested(Why::NotSupported),
            "{bad}"
        );
    }
    let r = look(
        &tree.0,
        ["10.9.0.6", "10.9.0.7", "10.9.0.8"]
            .map(|a| Request::AddressFree { address: a.into() })
            .to_vec(),
    )
    .await;
    let of = |a: &str| {
        r.observations
            .iter()
            .find(|o| o.target.as_deref() == Some(a))
            .unwrap()
            .seen
            .clone()
    };
    assert_eq!(
        of("10.9.0.6"),
        Seen::Fact(Fact::AddressFree { free: false })
    );
    assert_eq!(of("10.9.0.7"), Seen::Fact(Fact::AddressFree { free: true }));
    assert_eq!(of("10.9.0.8"), Seen::NotTested(Why::OtherNetwork));
}

/// The clock is the paused one of tokio: nothing here waits for real.
#[tokio::test(start_paused = true)]
async fn t12_a_step_without_an_end() {
    let tree = Tree::new(&[("proc/net/arp", b"IP address HW type Flags HW address\n")]);
    let (net, c) = rooted(&tree.0).await;
    net.hangs.store(true, Ordering::SeqCst);
    let gateway = Request::Gateway {
        address: "10.9.0.6".into(),
    };
    let plan = c.plan(Caller::Background, vec![gateway]).await.unwrap();
    let start = Instant::now();
    let run = c.start(plan).unwrap();
    let r = tokio::time::timeout(Duration::from_secs(300), run.finished()).await;
    let r = r.expect("nothing ended the check");
    let took = start.elapsed();
    assert!((30..31).contains(&took.as_secs()), "{took:?}");
    assert_eq!(r.observations.len(), 1);
    assert_eq!(fault(&r, Check::Gateway), Fault::TimedOut);
    assert_eq!(net.wall.opened(), [at("10.9.0.6:9")]);
    assert!(net.wall.is_shut() && r.left_open.is_empty());
    // The place is free again.
    let plan = c.plan(Caller::Background, vec![]).await.unwrap();
    assert!(c.start(plan).is_ok());
}

/// A thread that waits for a disk cannot be stopped, but the run ends without it.
#[tokio::test(start_paused = true)]
async fn t12_a_disk_that_does_not_answer() {
    let tree = Tree::new(&[("proc/meminfo", b"")]);
    let pipe = tree.0.join("proc/cpuinfo");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    let (_net, c) = rooted(&tree.0).await;
    let machine = Request::Machine {
        data_dir: tree.0.clone(),
    };
    let plan = c.plan(Caller::Background, vec![machine]).await.unwrap();
    let run = c.start(plan).unwrap();
    let settle = || async {
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    };
    settle().await;
    tokio::time::advance(Duration::from_secs(29)).await;
    settle().await;
    assert!(!run.progress().finished, "too early");
    tokio::time::advance(Duration::from_secs(2)).await;
    settle().await;
    let r = run.progress();
    // Lets the thread go on, else the test itself never ends.
    drop(fs::File::options().write(true).open(&pipe).unwrap());
    assert!(r.finished, "nothing ended the check");
    assert_eq!(r.observations.len(), 9);
    assert_eq!(r.observations[0].seen, Seen::Fault(Fault::TimedOut));
    // Nothing that was read half way is shown as known.
    let unknown = |o: &Observation| o.seen == Seen::NotTested(Why::StepBefore);
    assert!(r.observations[1..].iter().all(unknown));
}
