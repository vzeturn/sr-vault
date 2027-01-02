//! Facts in, state and meaning out. An old, missing or impossible fact is "not tested", never ok.
use crate::facts::{Area, CertSeen, Check, Fact, Fault, Observation, Seen, Source, State, Why};
use crate::{Key, Values, texts};
use serde::{Deserialize, Serialize};
use sv_types::{Id, TimeMs};

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;

/// Every number the rules compare with. The defaults are the product; the server may load others.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    pub min_cores: u32,
    /// A machine with 4 GB shows a little less than 4096.
    pub min_memory_mib: u64,
    pub min_disk_gib: u64,
    pub slow_disk_us: u64,
    /// Above this the time is wrong, and sign-in with TOTP or Microsoft is held back.
    pub max_offset_ms: i64,
    pub warn_offset_ms: i64,
    pub cert_warn_days: i64,
    pub restore_test_days: u32,
    pub min_backup_mib: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            min_cores: 2,
            min_memory_mib: 3_500,
            min_disk_gib: 30,
            slow_disk_us: 20_000,
            max_offset_ms: 30_000,
            warn_offset_ms: 5_000,
            cert_warn_days: 60,
            restore_test_days: 90,
            min_backup_mib: 5 * 1024,
        }
    }
}

/// How long a passed test sign-in with Microsoft counts: for the server and for the results.
pub const MS_TEST_COUNTS_MS: i64 = 24 * 60 * 60 * 1000;

/// After this time a result is outdated: about four missed runs of the background.
pub const fn max_age_ms(check: Check) -> i64 {
    match check.area() {
        Area::Microsoft | Area::Certificate => match check {
            Check::MsTestSignIn => MS_TEST_COUNTS_MS,
            _ => 7 * DAY,
        },
        Area::Machine | Area::Backup => 3 * DAY,
        Area::Directory if matches!(check, Check::ServiceAccount | Check::Groups) => 3 * DAY,
        _ => 2 * HOUR,
    }
}
/// A clock that was set back a little must not make every result outdated.
const FUTURE: i64 = 5 * 60_000;

/// One row of the page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub check: Check,
    pub area: Area,
    pub from: Option<Source>,
    pub reporter: Option<Id>,
    pub target: Option<String>,
    /// None: never tested.
    pub at: Option<TimeMs>,
    pub state: State,
    /// What it means.
    pub meaning: Key,
    pub repair: Option<Key>,
    /// A command to copy. The same in both languages.
    pub command: Option<Key>,
    pub values: Values,
    pub cert: Option<CertSeen>,
    pub host_key: Option<String>,
}

/// What the observation still says at `now`.
pub(crate) fn valid_now(o: &Observation, now: TimeMs) -> Result<(), Why> {
    if !o.is_valid() {
        return Err(Why::Invalid);
    }
    let age = now.saturating_sub(o.at);
    if (-FUTURE..=max_age_ms(o.check)).contains(&age) {
        Ok(())
    } else {
        Err(Why::Outdated)
    }
}

/// The newest observation of each point. The browsers of different administrators stay apart.
pub(crate) fn newest(all: &[Observation]) -> Vec<&Observation> {
    let mut out: Vec<&Observation> = Vec::new();
    for o in all {
        let same = |p: &&mut &Observation| {
            p.check == o.check
                && p.target == o.target
                && p.reporter == o.reporter
                && (p.from == Source::Browser) == (o.from == Source::Browser)
        };
        match out.iter_mut().find(same) {
            Some(p) if p.at <= o.at => *p = o,
            Some(_) => {}
            None => out.push(o),
        }
    }
    out
}

/// One row for every point that was tested, and one "not tested" for every check that was not.
/// Give only observations of targets that are still configured.
pub fn results(all: &[Observation], now: TimeMs, limits: &Limits) -> Vec<CheckResult> {
    let newest = newest(all);
    let mut out: Vec<CheckResult> = newest.iter().map(|o| judge(o, now, limits)).collect();
    // Port 389 does not matter for a server that already answers on LDAPS.
    let secure: Vec<String> = out
        .iter()
        .filter(|r| r.check == Check::Ldaps && r.state == State::Ok)
        .filter_map(|r| r.values.get("host").cloned())
        .collect();
    for r in &mut out {
        let covered = r.values.get("host").is_some_and(|h| secure.contains(h));
        if r.check == Check::StartTls && r.state != State::Ok && covered {
            r.state = State::NotNeeded;
            r.meaning = "start_tls.not_needed".into();
            (r.repair, r.command) = (None, None);
        }
    }
    for &check in Check::ALL {
        if !out.iter().any(|r| r.check == check) {
            out.push(CheckResult {
                check,
                area: check.area(),
                from: None,
                reporter: None,
                target: None,
                at: None,
                state: State::NotTested,
                meaning: "why.never".into(),
                repair: None,
                command: None,
                values: Values::new(),
                cert: None,
                host_key: None,
            });
        }
    }
    out.sort_by(|a, b| {
        (a.check, a.from, &a.target, &a.reporter).cmp(&(b.check, b.from, &b.target, &b.reporter))
    });
    out
}

/// "name:port" or "[address]:port".
fn split_target(target: &str) -> (&str, Option<&str>) {
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') || h.ends_with(']') => (h, Some(p)),
        _ => (target, None),
    };
    (host.trim_start_matches('[').trim_end_matches(']'), port)
}

pub(crate) fn seconds(ms: i64) -> String {
    let ms = ms.unsigned_abs();
    if ms >= 10_000 {
        (ms / 1000).to_string()
    } else {
        format!("{}.{}", ms / 1000, ms % 1000 / 100)
    }
}

pub fn judge(o: &Observation, now: TimeMs, limits: &Limits) -> CheckResult {
    let mut values = Values::new();
    if let Some(t) = &o.target {
        let (host, port) = split_target(t);
        values.insert("host".into(), host.into());
        if let Some(p) = port {
            values.insert("port".into(), p.into());
        }
    }
    let (state, meaning, repair): (State, Key, Option<&'static str>) = match valid_now(o, now) {
        Err(why) => (State::NotTested, format!("why.{}", why.id()).into(), None),
        Ok(()) => match &o.seen {
            Seen::NotNeeded => (State::NotNeeded, "why.not_needed".into(), None),
            Seen::NotTested(why) => (State::NotTested, format!("why.{}", why.id()).into(), None),
            Seen::Fault(f) => (
                State::Failed,
                format!("fault.{}", f.id()).into(),
                Some(repair_of(o.check, *f)),
            ),
            Seen::Fact(f) => {
                let (state, key, fix) = judge_fact(f, limits, &mut values);
                (state, key.into(), fix)
            }
        },
    };
    let command = repair
        .and_then(|r| r.strip_prefix("fix."))
        .map(|r| format!("cmd.{r}"))
        // A command with a gap is no command.
        .filter(|k| {
            texts::text(k).is_some_and(|t| {
                let names = texts::placeholders(t.en);
                names.iter().all(|n| values.contains_key(*n))
            })
        })
        .map(Key::from);
    CheckResult {
        check: o.check,
        area: o.check.area(),
        from: Some(o.from),
        reporter: o.reporter.clone(),
        target: o.target.clone(),
        at: Some(o.at),
        state,
        meaning,
        repair: repair.map(Key::from),
        command,
        values,
        cert: o.cert.clone(),
        host_key: o.host_key.clone(),
    }
}

type Judged = (State, &'static str, Option<&'static str>);

/// (good, meaning if good, state if not, meaning if not, repair)
const fn yes_no(
    good: bool,
    yes: &'static str,
    state: State,
    no: &'static str,
    fix: &'static str,
) -> Judged {
    if good {
        (State::Ok, yes, None)
    } else {
        (state, no, Some(fix))
    }
}

fn judge_fact(fact: &Fact, l: &Limits, v: &mut Values) -> Judged {
    use State::{Failed, Ok, Warning};
    let mut put = |k: &str, val: String| {
        v.insert(k.into(), val);
    };
    match *fact {
        Fact::Processor { arch, aes } => {
            put("arch", arch.id().into());
            yes_no(aes, "processor.ok", Failed, "processor.no_aes", "fix.aes")
        }
        Fact::Cores { count } => {
            put("count", count.to_string());
            put("minimum", l.min_cores.to_string());
            let good = count >= l.min_cores;
            yes_no(good, "cores.ok", Failed, "cores.few", "fix.vm_size")
        }
        Fact::Memory { mib } => {
            // Whole GiB, rounded up: a machine with 4 GB shows 3.8.
            put("count", mib.div_ceil(1024).to_string());
            put("minimum", l.min_memory_mib.div_ceil(1024).to_string());
            let good = mib >= l.min_memory_mib;
            yes_no(good, "memory.ok", Failed, "memory.small", "fix.vm_size")
        }
        Fact::DiskSize { gib } => {
            put("count", gib.to_string());
            put("minimum", l.min_disk_gib.to_string());
            let good = gib >= l.min_disk_gib;
            yes_no(
                good,
                "disk_size.ok",
                Failed,
                "disk_size.small",
                "fix.vm_size",
            )
        }
        Fact::DiskDelay { p95_us } => {
            put("ms", format!("{}.{}", p95_us / 1000, p95_us % 1000 / 100));
            let good = p95_us <= l.slow_disk_us;
            yes_no(
                good,
                "disk_delay.ok",
                Warning,
                "disk_delay.slow",
                "fix.disk",
            )
        }
        Fact::Firmware { uefi } => {
            yes_no(uefi, "firmware.uefi", Warning, "firmware.bios", "fix.uefi")
        }
        Fact::SecureBoot { on } => yes_no(
            on,
            "secure_boot.on",
            Warning,
            "secure_boot.off",
            "fix.secure_boot",
        ),
        Fact::Tpm { present } => yes_no(present, "tpm.present", Warning, "tpm.absent", "fix.tpm"),
        Fact::Hypervisor { found } => {
            put("hypervisor", found.id().into());
            (Ok, "hypervisor.found", None)
        }
        Fact::Link { up } => yes_no(up, "link.up", Failed, "link.down", "fix.link"),
        Fact::StaticAddress { fixed } => yes_no(
            fixed,
            "static_address.fixed",
            Warning,
            "static_address.dhcp",
            "fix.static_address",
        ),
        Fact::AddressFree { free } => yes_no(
            free,
            "address_free.free",
            Failed,
            "address_free.taken",
            "fix.address_taken",
        ),
        Fact::Gateway { answers } => yes_no(
            answers,
            "gateway.answers",
            Failed,
            "gateway.silent",
            "fix.gateway",
        ),
        Fact::DnsForward { matches } => yes_no(
            matches,
            "dns_forward.ok",
            Failed,
            "dns_forward.other",
            "fix.dns_record",
        ),
        Fact::DnsReverse { matches } => yes_no(
            matches,
            "dns_reverse.ok",
            Warning,
            "dns_reverse.other",
            "fix.dns_reverse",
        ),
        Fact::Mtu { bytes } => {
            put("count", bytes.to_string());
            let state = if bytes < 1280 { Failed } else { Warning };
            yes_no(bytes >= 1500, "mtu.ok", state, "mtu.small", "fix.mtu")
        }
        Fact::TimeServer { offset_ms, .. } => {
            put("seconds", seconds(offset_ms));
            clock(offset_ms, l, "fix.time")
        }
        Fact::DirectoryClock { offset_ms } => {
            put("seconds", seconds(offset_ms));
            clock(offset_ms, l, "fix.directory_clock")
        }
        Fact::MsClock { offset_ms } => {
            put("seconds", seconds(offset_ms));
            clock(offset_ms, l, "fix.time")
        }
        Fact::MsSignInPage { reachable } => yes_no(
            reachable,
            "ms_sign_in_page.reachable",
            Failed,
            "ms_sign_in_page.blocked",
            "fix.ms_browser",
        ),
        Fact::MsKeys { count } => {
            put("count", count.to_string());
            yes_no(
                count > 0,
                "ms_keys.read",
                Failed,
                "ms_keys.none",
                "fix.ms_browser",
            )
        }
        Fact::MsTenant { found } => yes_no(
            found,
            "ms_tenant.found",
            Failed,
            "ms_tenant.unknown",
            "fix.tenant",
        ),
        Fact::MsTestSignIn => (Ok, "ms_test_sign_in.passed", None),
        Fact::MsVaultDirect { keys } | Fact::MsVaultProxy { keys } => {
            put("count", keys.to_string());
            yes_no(
                keys > 0,
                "ms_vault.keys",
                Failed,
                "ms_keys.none",
                "fix.ms_vault",
            )
        }
        Fact::Controllers { count } => {
            put("count", count.to_string());
            match count {
                0 => (Failed, "controllers.none", Some("fix.dns_domain")),
                1 => (Warning, "controllers.one", Some("fix.second_controller")),
                _ => (Ok, "controllers.several", None),
            }
        }
        Fact::Ldaps => (Ok, "ldaps.ok", None),
        Fact::StartTls => (Ok, "start_tls.ok", None),
        Fact::ServiceAccount => (Ok, "service_account.ok", None),
        Fact::Groups { direct, nested } => {
            put("count", direct.to_string());
            put("nested", nested.to_string());
            let good = direct > 0 || nested > 0;
            yes_no(good, "groups.found", Warning, "groups.none", "fix.groups")
        }
        Fact::CertName { matches } => yes_no(
            matches,
            "cert_name.ok",
            Failed,
            "cert_name.other",
            "fix.own_certificate",
        ),
        Fact::CertChain {
            trusted,
            self_issued,
        } => match (self_issued, trusted) {
            (true, _) => (Warning, "cert_chain.internal", Some("fix.internal_ca")),
            (false, true) => (Ok, "cert_chain.ok", None),
            (false, false) => (Failed, "cert_chain.broken", Some("fix.own_chain")),
        },
        Fact::CertExpiry { days } => {
            put("count", days.max(0).to_string());
            match days {
                d if d < 0 => (Failed, "cert_expiry.over", Some("fix.own_certificate")),
                d if d <= l.cert_warn_days => {
                    (Warning, "cert_expiry.soon", Some("fix.own_certificate"))
                }
                _ => (Ok, "cert_expiry.ok", None),
            }
        }
        Fact::CertBrowser { trusted } => yes_no(
            trusted,
            "cert_browser.trusted",
            Warning,
            "cert_browser.not_trusted",
            "fix.internal_ca",
        ),
        Fact::LogConnection => (Ok, "log_connection.ok", None),
        Fact::LogMessage { ref id } => {
            put("id", id.clone());
            (Ok, "log_message.sent", None)
        }
        Fact::BackupTarget => (Ok, "backup_target.ok", None),
        Fact::BackupWrite => (Ok, "backup_write.ok", None),
        Fact::BackupSpace { free_mib } => {
            put("count", (free_mib / 1024).to_string());
            put("minimum", (l.min_backup_mib / 1024).to_string());
            let good = free_mib >= l.min_backup_mib;
            yes_no(
                good,
                "backup_space.ok",
                Warning,
                "backup_space.low",
                "fix.backup_space",
            )
        }
        Fact::RestoreTest { days_ago } => match days_ago {
            None => (Warning, "restore_test.never", Some("fix.restore_test")),
            Some(d) => {
                put("count", d.to_string());
                let good = d <= l.restore_test_days;
                yes_no(
                    good,
                    "restore_test.ok",
                    Warning,
                    "restore_test.old",
                    "fix.restore_test",
                )
            }
        },
        Fact::Services {
            ready,
            needs_check,
            other,
        } => {
            put("count", ready.to_string());
            put("waiting", needs_check.to_string());
            put("other", other.to_string());
            yes_no(
                needs_check == 0,
                "services.ok",
                Warning,
                "services.waiting",
                "fix.services",
            )
        }
        Fact::Administrators { count } => {
            put("count", count.to_string());
            let state = if count == 0 { Failed } else { Warning };
            yes_no(
                count >= 2,
                "administrators.ok",
                state,
                "administrators.few",
                "fix.administrators",
            )
        }
        Fact::Approvers { count } => {
            put("count", count.to_string());
            yes_no(
                count >= 2,
                "approvers.ok",
                Warning,
                "approvers.few",
                "fix.approvers",
            )
        }
        Fact::BreakGlass { enrolled } => {
            put("count", enrolled.to_string());
            yes_no(
                enrolled > 0,
                "break_glass.ok",
                Failed,
                "break_glass.none",
                "fix.break_glass",
            )
        }
        Fact::KeyShares { confirmed, total } => {
            put("count", confirmed.to_string());
            put("total", total.to_string());
            yes_no(
                total > 0 && confirmed >= total,
                "key_shares.ok",
                Failed,
                "key_shares.open",
                "fix.key_shares",
            )
        }
    }
}

fn clock(offset_ms: i64, l: &Limits, fix: &'static str) -> Judged {
    match offset_ms.saturating_abs() {
        o if o > l.max_offset_ms => (State::Failed, "clock.wrong", Some(fix)),
        o if o > l.warn_offset_ms => (State::Warning, "clock.drifts", Some(fix)),
        _ => (State::Ok, "clock.ok", None),
    }
}

/// The repair for a fault. Its command, if there is one, has the same name with "cmd.".
pub const fn repair_of(check: Check, fault: Fault) -> &'static str {
    use Fault::*;
    let microsoft = matches!(check.area(), Area::Microsoft);
    let ldap = matches!(check, Check::Ldaps | Check::StartTls);
    match fault {
        // A domain controller without a certificate accepts the connection and drops it.
        Refused | ConnectionClosed | TlsFailed | StartTlsRefused if ldap => "fix.ldaps_cert",
        TimedOut | Refused | Unreachable if matches!(check, Check::TimeServer) => "fix.ntp",
        TimedOut | Refused | Unreachable if microsoft => "fix.ms_vault",
        TimedOut | Refused | Unreachable | ConnectionClosed => "fix.firewall",
        NameNotFound | DnsFailed if matches!(check, Check::Controllers) => "fix.dns_domain",
        NameNotFound if matches!(check, Check::DnsForward) => "fix.dns_record",
        NameNotFound if matches!(check, Check::DnsReverse) => "fix.dns_reverse",
        NameNotFound | DnsFailed => "fix.dns",
        AddressInvalid | AddressForbidden => "fix.address",
        RuleNotOpened | Internal => "fix.again",
        TlsNotTrusted if microsoft => "fix.ms_inspection",
        TlsNotTrusted => "fix.import_ca",
        TlsWrongName => "fix.cert_name",
        TlsExpired => "fix.renew_cert",
        TlsNotYetValid => "fix.time",
        CaInvalid => "fix.ca_file",
        TooLarge | BadAnswer | TlsFailed | SshFailed | StartTlsRefused => "fix.wrong_service",
        NotSynchronised => "fix.ntp_source",
        HostKeyUnknown => "fix.host_key",
        HostKeyChanged => "fix.host_key_changed",
        SignInRefused if matches!(check.area(), Area::Backup) => "fix.sftp_key",
        SignInRefused => "fix.service_account",
        NotPermitted => "fix.sftp_rights",
        PathNotFound => "fix.sftp_path",
        ProxyRefused => "fix.proxy",
        ProxyWantsSignIn => "fix.proxy_sign_in",
        TenantUnknown => "fix.tenant",
        RedirectAddress => "fix.redirect",
        ConsentMissing => "fix.consent",
        NotAssigned => "fix.assign",
        ClientIdUnknown => "fix.client_id",
        LastRunFailed if matches!(check, Check::RestoreTest) => "fix.restore_test",
        LastRunFailed => "fix.backup",
    }
}
