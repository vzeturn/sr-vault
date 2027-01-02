#![allow(dead_code)]
//! Made-up facts of a good environment.
use sv_readiness::facts::*;
use sv_readiness::rules::Topic;
use sv_readiness::{Limits, Recommendation, recommend};

pub const NOW: i64 = 1_800_000_000_000;
pub const DAY: i64 = 86_400_000;

pub fn vault(f: Fact) -> Observation {
    Observation::fact(Source::Vault, NOW, f)
}
pub fn vault_fault(c: Check, f: Fault) -> Observation {
    Observation::fault(c, Source::Vault, NOW, f)
}
pub fn browser(who: &str, f: Fact) -> Observation {
    Observation::fact(Source::Browser, NOW, f).by(who)
}
pub fn people(f: Fact) -> Observation {
    Observation::fact(Source::People, NOW, f)
}
pub fn time(host: &str, offset_ms: i64) -> Observation {
    vault(Fact::TimeServer {
        offset_ms,
        stratum: 2,
    })
    .on(format!("{host}:123"))
}

pub fn good() -> Vec<Observation> {
    vec![
        vault(Fact::Processor {
            arch: Arch::X86_64,
            aes: true,
        }),
        vault(Fact::Cores { count: 4 }),
        vault(Fact::Memory { mib: 7900 }),
        vault(Fact::DiskSize { gib: 100 }),
        vault(Fact::DiskDelay { p95_us: 900 }),
        vault(Fact::Firmware { uefi: true }),
        vault(Fact::SecureBoot { on: true }),
        vault(Fact::Tpm { present: true }),
        vault(Fact::Hypervisor {
            found: Hypervisor::HyperV,
        }),
        vault(Fact::Link { up: true }),
        vault(Fact::StaticAddress { fixed: true }),
        vault(Fact::AddressFree { free: true }).on("10.9.0.5"),
        vault(Fact::Gateway { answers: true }).on("10.9.0.1"),
        vault(Fact::DnsForward { matches: true }),
        vault(Fact::DnsReverse { matches: true }),
        vault(Fact::Mtu { bytes: 1500 }),
        time("ntp1.example.test", 12),
        time("ntp2.example.test", -40),
        time("ntp3.example.test", 7),
        vault(Fact::DirectoryClock { offset_ms: 300 }).on("dc1.example.test:636"),
        browser("ann", Fact::MsSignInPage { reachable: true }),
        browser("ann", Fact::MsKeys { count: 6 }),
        browser("ann", Fact::MsTenant { found: true }),
        browser("ann", Fact::MsClock { offset_ms: 500 }),
        vault(Fact::MsTestSignIn),
        vault(Fact::MsVaultDirect { keys: 6 }),
        vault(Fact::MsVaultProxy { keys: 6 }).on("proxy.example.test:3128"),
        vault(Fact::Controllers { count: 2 }).on("example.test"),
        vault(Fact::Ldaps).on("dc1.example.test:636"),
        vault(Fact::Ldaps).on("dc2.example.test:636"),
        vault(Fact::StartTls).on("dc1.example.test:389"),
        vault(Fact::ServiceAccount),
        vault(Fact::Groups {
            direct: 3,
            nested: 2,
        }),
        vault(Fact::CertName { matches: true }),
        vault(Fact::CertChain {
            trusted: true,
            self_issued: false,
        }),
        vault(Fact::CertExpiry { days: 300 }),
        browser("ann", Fact::CertBrowser { trusted: true }),
        vault(Fact::LogConnection).on("log.example.test:6514"),
        vault(Fact::LogMessage {
            id: "readiness-1".into(),
        })
        .on("log.example.test:6514"),
        vault(Fact::BackupTarget).on("backup.example.test:22"),
        vault(Fact::BackupWrite).on("backup.example.test:22"),
        vault(Fact::BackupSpace { free_mib: 90_000 }).on("backup.example.test:22"),
        vault(Fact::RestoreTest { days_ago: Some(10) }),
        Observation::fact(
            Source::Services,
            NOW,
            Fact::Services {
                ready: 4,
                needs_check: 0,
                other: 1,
            },
        ),
        people(Fact::Administrators { count: 2 }),
        people(Fact::Approvers { count: 2 }),
        people(Fact::BreakGlass { enrolled: 1 }),
        people(Fact::KeyShares {
            confirmed: 5,
            total: 5,
        }),
    ]
}

/// The good environment without these checks, and with these observations instead.
pub fn but(gone: &[Check], instead: Vec<Observation>) -> Vec<Observation> {
    let mut all = good();
    all.retain(|o| !gone.contains(&o.check));
    all.extend(instead);
    all
}

pub fn cards(all: &[Observation]) -> Vec<Recommendation> {
    recommend(all, NOW, &Limits::default())
}

/// Name of the card of a topic; "" if there is nothing to say.
pub fn card(all: &[Observation], topic: Topic) -> String {
    let found = cards(all).into_iter().find(|r| r.topic == topic);
    found.map(|r| r.id.into_owned()).unwrap_or_default()
}
