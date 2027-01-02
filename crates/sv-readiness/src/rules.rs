//! The rules as a table. Within a topic the first rule that fits wins, and the last one fits always, so
//! no combination of facts is without an answer. Unknown never counts as yes.
use crate::facts::{Check, Fact, Fault, Observation, Seen, Source, State, ids};
use crate::results::{Limits, judge};
use crate::texts;
use crate::view::{Verdict, View};
use crate::{Key, Values};
use Verdict::{Mixed, No, NotNeeded, Unknown, Yes};
use serde::{Deserialize, Serialize};
use sv_types::TimeMs;

ids!(Topic {
    Machine = "machine",
    Address = "address",
    Name = "name",
    Time = "time",
    SignIn = "sign_in",
    MicrosoftKeys = "microsoft_keys",
    Directory = "directory",
    Failover = "failover",
    Unseal = "unseal",
    Certificate = "certificate",
    BrowserTrust = "browser_trust",
    Log = "log",
    Backup = "backup",
    Restore = "restore",
    Services = "services",
    Administrators = "administrators",
    Approvers = "approvers",
    BreakGlass = "break_glass",
    KeyShares = "key_shares",
    WayIn = "way_in",
});
ids!(Kind {
    /// A choice that fits; it can be applied.
    Use = "use",
    /// Something is wrong; repair it.
    Repair = "repair",
    /// Not known yet; run the check.
    Test = "test",
    /// Works, but a point stays open.
    Open = "open",
    /// Nothing to say; not shown.
    Fine = "fine",
});
ids!(
    /// A way to sign in that is held back.
    Way {
        Totp = "totp",
        Microsoft = "microsoft",
    }
);
ids!(
    /// What POST /readiness/apply fills in. Saving follows the usual rules for changes.
    Setting {
        MicrosoftFirstAutomatic = "microsoft_first_automatic",
        MicrosoftOffered = "microsoft_offered",
        DirectoryFirstMicrosoftHidden = "directory_first_microsoft_hidden",
        KeysByVaultDirect = "keys_by_vault_direct",
        KeysByVaultProxy = "keys_by_vault_proxy",
        KeysByAdministrators = "keys_by_administrators",
        DirectoryLdaps = "directory_ldaps",
        DirectoryStartTls = "directory_start_tls",
        AutomaticUnseal = "automatic_unseal",
        KeySharesAtStart = "key_shares_at_start",
        StaticAddress = "static_address",
    }
);

pub struct Rule {
    /// Texts: "rule.ID", "rule.ID.why" and, if people may choose otherwise, "rule.ID.else".
    pub id: &'static str,
    pub topic: Topic,
    pub kind: Kind,
    pub when: fn(&View<'_>) -> bool,
    /// The facts the reason names.
    pub rests_on: &'static [Check],
    pub setting: Option<Setting>,
    /// "fix.X"; its command, if there is one, is "cmd.X".
    pub repair: Option<&'static str>,
    /// Without this the vault does not go live.
    pub blocks: bool,
    pub holds: &'static [Way],
    /// Security forbids to choose otherwise.
    pub must: bool,
}

const FINE: Rule = Rule {
    id: "",
    topic: Topic::Machine,
    kind: Kind::Fine,
    when: |_| true,
    rests_on: &[],
    setting: None,
    repair: None,
    blocks: false,
    holds: &[],
    must: false,
};

macro_rules! rule { ($topic:ident $kind:ident $id:literal, [$($c:ident),*], $when:expr $(, $f:ident : $v:expr)* $(,)?) => {
    Rule { id: $id, topic: Topic::$topic, kind: Kind::$kind, when: $when, rests_on: &[$(Check::$c),*], $($f: $v,)* ..FINE }
}; }

const TIME: &[Way] = &[Way::Totp, Way::Microsoft];
const UNTRUSTED: &[Fault] = &[Fault::TlsNotTrusted];
const BAD_CERT: &[Fault] = &[
    Fault::TlsWrongName,
    Fault::TlsExpired,
    Fault::TlsNotYetValid,
];

fn microsoft_not_wanted(v: &View<'_>) -> bool {
    v.microsoft_page() == NotNeeded
}
fn has(v: &View<'_>, check: Check, good: fn(&Fact) -> bool) -> Verdict {
    v.all(check, good)
}
fn either(v: &View<'_>, checks: &[Check], fault: &[Fault]) -> bool {
    checks.iter().any(|c| v.has_fault(*c, fault))
}
const LDAP: &[Check] = &[Check::Ldaps, Check::StartTls];

pub static RULES: &[Rule] = &[
    rule!(Machine Repair "machine_small", [Processor, Cores, Memory, DiskSize],
        |v| v.machine() == No, repair: Some("fix.vm_size"), blocks: true, must: true),
    rule!(Machine Test "machine_untested", [Processor, Cores, Memory, DiskSize],
        |v| v.machine() == Unknown, blocks: true, must: true),
    rule!(Machine Fine "machine_fine", [], |_| true),
    //
    rule!(Address Repair "address_taken", [AddressFree],
        |v| matches!(has(v, Check::AddressFree, |f| matches!(f, Fact::AddressFree { free: true })), No | Mixed),
        repair: Some("fix.address_taken")),
    rule!(Address Use "address_static", [StaticAddress],
        |v| matches!(has(v, Check::StaticAddress, |f| matches!(f, Fact::StaticAddress { fixed: true })), No | Mixed),
        setting: Some(Setting::StaticAddress), repair: Some("fix.static_address")),
    rule!(Address Fine "address_fine", [], |_| true),
    rule!(Name Repair "name_missing", [DnsForward],
        |v| matches!(has(v, Check::DnsForward, |f| matches!(f, Fact::DnsForward { matches: true })), No | Mixed),
        repair: Some("fix.dns_record")),
    rule!(Name Fine "name_fine", [], |_| true),
    //
    rule!(Time Repair "time_wrong", [TimeServer, DirectoryClock],
        |v| v.time() == No, repair: Some("fix.time"), blocks: true, holds: TIME, must: true),
    rule!(Time Repair "time_disagrees", [TimeServer, DirectoryClock],
        |v| v.time() == Mixed, repair: Some("fix.time_sources"), blocks: true, holds: TIME, must: true),
    rule!(Time Test "time_untested", [TimeServer, DirectoryClock],
        |v| v.time() == Unknown && !v.no_time_source(), repair: Some("fix.time_server"), blocks: true,
        must: true),
    rule!(Time Test "time_no_source", [TimeServer],
        |v| v.time() == Unknown && v.no_time_source(), repair: Some("fix.time_no_source"), must: true),
    rule!(Time Repair "directory_clock_off", [TimeServer, DirectoryClock],
        |v| matches!(v.directory_clock(), No | Mixed), repair: Some("fix.directory_clock")),
    rule!(Time Fine "time_fine", [], |_| true),
    //
    rule!(SignIn Fine "microsoft_not_wanted", [], microsoft_not_wanted),
    rule!(SignIn Use "directory_first", [MsSignInPage, Ldaps],
        |v| v.microsoft_page() == No, setting: Some(Setting::DirectoryFirstMicrosoftHidden)),
    rule!(SignIn Repair "microsoft_waits_for_time", [TimeServer, DirectoryClock, MsSignInPage],
        |v| matches!(v.time(), No | Mixed) && matches!(v.microsoft_page(), Yes | Mixed),
        repair: Some("fix.time"), holds: TIME, must: true),
    rule!(SignIn Repair "microsoft_tenant_wrong", [MsSignInPage, MsTenant],
        |v| matches!(v.microsoft_page(), Yes | Mixed) && v.microsoft_tenant() == No && v.microsoft_test() != Yes,
        repair: Some("fix.tenant"), holds: &[Way::Microsoft]),
    rule!(SignIn Repair "microsoft_keys_blocked", [MsSignInPage, MsKeys],
        |v| matches!(v.microsoft_page(), Yes | Mixed) && v.microsoft_keys() == No && v.microsoft_test() != Yes,
        repair: Some("fix.ms_browser"), holds: &[Way::Microsoft]),
    rule!(SignIn Repair "microsoft_test_failed", [MsSignInPage, MsTenant, MsTestSignIn],
        |v| matches!(v.microsoft_page(), Yes | Mixed) && v.microsoft_test() == No,
        repair: Some("fix.ms_test"), holds: &[Way::Microsoft]),
    rule!(SignIn Test "microsoft_test_first", [MsSignInPage, MsTenant, MsTestSignIn, TimeServer],
        |v| matches!(v.microsoft_page(), Yes | Mixed) && (v.microsoft_test() != Yes || v.time() != Yes),
        holds: &[Way::Microsoft]),
    rule!(SignIn Use "microsoft_some_networks", [MsSignInPage, MsTestSignIn, Ldaps],
        |v| v.microsoft_page() == Mixed
            || v.microsoft_page() == Yes && matches!(v.microsoft_tenant(), Mixed | No),
        setting: Some(Setting::MicrosoftOffered)),
    rule!(SignIn Test "microsoft_tenant_untested", [MsSignInPage, MsTenant, MsTestSignIn],
        |v| v.microsoft_page() == Yes && v.microsoft_tenant() != Yes),
    rule!(SignIn Use "microsoft_first", [MsSignInPage, MsTenant, MsTestSignIn, TimeServer],
        |v| v.microsoft_page() == Yes, setting: Some(Setting::MicrosoftFirstAutomatic)),
    rule!(SignIn Test "microsoft_untested", [MsSignInPage, MsTenant, MsTestSignIn], |_| true),
    //
    rule!(MicrosoftKeys Fine "keys_not_wanted", [],
        |v| !matches!(v.microsoft_page(), Yes | Mixed)),
    rule!(MicrosoftKeys Use "keys_by_vault", [MsVaultDirect],
        |v| v.vault_direct(), setting: Some(Setting::KeysByVaultDirect)),
    rule!(MicrosoftKeys Use "keys_by_proxy", [MsVaultProxy, MsVaultDirect],
        |v| v.vault_proxy(), setting: Some(Setting::KeysByVaultProxy)),
    rule!(MicrosoftKeys Use "keys_by_administrators", [MsVaultDirect, MsVaultProxy, Administrators],
        |v| v.number(Check::Administrators).is_some_and(|n| n >= 2),
        setting: Some(Setting::KeysByAdministrators)),
    rule!(MicrosoftKeys Use "keys_by_one_administrator", [MsVaultDirect, MsVaultProxy, Administrators],
        |v| v.number(Check::Administrators).is_some(),
        setting: Some(Setting::KeysByAdministrators), repair: Some("fix.administrators")),
    rule!(MicrosoftKeys Test "keys_untested", [MsVaultDirect, MsVaultProxy, Administrators], |_| true),
    //
    rule!(Directory Fine "directory_not_wanted", [], |v| v.directory() == NotNeeded),
    rule!(Directory Repair "directory_account_refused", [Ldaps, StartTls, ServiceAccount],
        |v| v.directory() == Yes && v.any(Check::ServiceAccount) == No, repair: Some("fix.service_account")),
    rule!(Directory Test "directory_test_account", [Ldaps, StartTls, ServiceAccount],
        |v| v.directory() == Yes && v.any(Check::ServiceAccount) != Yes),
    rule!(Directory Use "directory_ready", [Ldaps, ServiceAccount, Groups],
        |v| v.any(Check::Ldaps) == Yes, setting: Some(Setting::DirectoryLdaps)),
    rule!(Directory Use "directory_start_tls", [Ldaps, StartTls, ServiceAccount],
        |v| v.any(Check::StartTls) == Yes, setting: Some(Setting::DirectoryStartTls)),
    rule!(Directory Repair "directory_ca_missing", [Ldaps, StartTls],
        |v| either(v, LDAP, UNTRUSTED), repair: Some("fix.import_ca"), must: true),
    rule!(Directory Repair "directory_certificate_bad", [Ldaps, StartTls],
        |v| either(v, LDAP, BAD_CERT), repair: Some("fix.ldaps_cert"), must: true),
    rule!(Directory Repair "directory_no_ldaps", [Ldaps, StartTls],
        |v| v.directory() == No, repair: Some("fix.ldaps_cert"), must: true),
    rule!(Directory Repair "directory_not_found", [Controllers],
        |v| has(v, Check::Controllers, |f| matches!(f, Fact::Controllers { count } if *count > 0)) == No,
        repair: Some("fix.dns_domain")),
    rule!(Directory Test "directory_untested", [Controllers, Ldaps, StartTls, ServiceAccount], |_| true),
    rule!(Failover Open "one_controller", [Controllers, Ldaps, StartTls],
        |v| v.directory() == Yes && (v.controllers() == Some(1) || v.directory_servers() < 2),
        repair: Some("fix.second_controller")),
    rule!(Failover Fine "failover_fine", [], |_| true),
    //
    rule!(Unseal Use "unseal_tpm", [Tpm, SecureBoot, Hypervisor],
        |v| has(v, Check::Tpm, tpm) == Yes
            && has(v, Check::SecureBoot, |f| matches!(f, Fact::SecureBoot { on: true })) == Yes,
        setting: Some(Setting::AutomaticUnseal)),
    rule!(Unseal Use "unseal_tpm_without_secure_boot", [Tpm, SecureBoot, Hypervisor],
        |v| has(v, Check::Tpm, tpm) == Yes,
        setting: Some(Setting::AutomaticUnseal), repair: Some("fix.secure_boot")),
    rule!(Unseal Use "unseal_shares", [Tpm, Hypervisor],
        |v| matches!(has(v, Check::Tpm, tpm), No | Mixed),
        setting: Some(Setting::KeySharesAtStart), repair: Some("fix.tpm")),
    rule!(Unseal Test "unseal_untested", [Tpm, SecureBoot], |_| true),
    //
    rule!(Certificate Repair "certificate_name", [CertName],
        |v| matches!(has(v, Check::CertName, |f| matches!(f, Fact::CertName { matches: true })), No | Mixed),
        repair: Some("fix.own_certificate"), blocks: true, must: true),
    rule!(Certificate Repair "certificate_expired", [CertExpiry],
        |v| matches!(has(v, Check::CertExpiry, |f| matches!(f, Fact::CertExpiry { days } if *days >= 0)), No | Mixed),
        repair: Some("fix.own_certificate"), blocks: true, must: true),
    rule!(Certificate Repair "certificate_chain", [CertChain],
        |v| matches!(has(v, Check::CertChain, |f| {
            matches!(f, Fact::CertChain { trusted: true, .. } | Fact::CertChain { self_issued: true, .. })
        }), No | Mixed),
        repair: Some("fix.own_chain")),
    rule!(Certificate Test "certificate_untested", [CertName, CertExpiry],
        |v| v.any(Check::CertName) != Yes || v.any(Check::CertExpiry) != Yes, blocks: true, must: true),
    rule!(Certificate Open "certificate_soon", [CertExpiry],
        |v| {
            let warn = v.limits.cert_warn_days;
            v.of(Check::CertExpiry)
                .any(|o| matches!(o.seen, Seen::Fact(Fact::CertExpiry { days }) if days <= warn))
        },
        repair: Some("fix.own_certificate")),
    rule!(Certificate Open "certificate_internal", [CertChain],
        |v| has(v, Check::CertChain, |f| matches!(f, Fact::CertChain { self_issued: true, .. })) == Yes,
        repair: Some("fix.internal_ca")),
    rule!(Certificate Fine "certificate_fine", [], |_| true),
    rule!(BrowserTrust Open "browser_trust", [CertBrowser],
        |v| matches!(has(v, Check::CertBrowser, |f| matches!(f, Fact::CertBrowser { trusted: true })), No | Mixed),
        repair: Some("fix.internal_ca")),
    rule!(BrowserTrust Fine "browser_trust_fine", [], |_| true),
    //
    rule!(Log Repair "log_failed", [LogConnection, LogMessage],
        |v| v.any(Check::LogConnection) == No || v.any(Check::LogMessage) == No, repair: Some("fix.log")),
    rule!(Log Open "log_missing", [LogConnection, LogMessage],
        |v| v.any(Check::LogMessage) != Yes, repair: Some("fix.log")),
    rule!(Log Fine "log_fine", [], |_| true),
    rule!(Backup Repair "backup_failed", [BackupTarget, BackupWrite],
        |v| v.any(Check::BackupTarget) == No || v.any(Check::BackupWrite) == No, repair: Some("fix.backup")),
    rule!(Backup Open "backup_missing", [BackupTarget, BackupWrite],
        |v| v.any(Check::BackupWrite) != Yes, repair: Some("fix.backup")),
    rule!(Backup Fine "backup_fine", [], |_| true),
    rule!(Restore Open "restore_missing", [RestoreTest],
        |v| {
            let days = v.limits.restore_test_days;
            v.all(Check::RestoreTest, |f| {
                matches!(f, Fact::RestoreTest { days_ago: Some(d) } if *d <= days)
            }) != Yes
        },
        repair: Some("fix.restore_test")),
    rule!(Restore Fine "restore_fine", [], |_| true),
    rule!(Services Open "services_waiting", [Services],
        |v| matches!(has(v, Check::Services, |f| matches!(f, Fact::Services { needs_check: 0, .. })), No | Mixed),
        repair: Some("fix.services")),
    rule!(Services Fine "services_fine", [], |_| true),
    //
    rule!(Administrators Open "second_administrator", [Administrators],
        |v| v.number(Check::Administrators).is_some_and(|n| n < 2), repair: Some("fix.administrators")),
    rule!(Administrators Fine "administrators_fine", [], |_| true),
    rule!(Approvers Open "second_approver", [Approvers],
        |v| v.number(Check::Approvers).is_some_and(|n| n < 2), repair: Some("fix.approvers")),
    rule!(Approvers Fine "approvers_fine", [], |_| true),
    rule!(BreakGlass Repair "break_glass_missing", [BreakGlass],
        |v| v.number(Check::BreakGlass) == Some(0), repair: Some("fix.break_glass"), blocks: true, must: true),
    rule!(BreakGlass Test "break_glass_untested", [BreakGlass],
        |v| v.number(Check::BreakGlass).is_none(), blocks: true, must: true),
    rule!(BreakGlass Fine "break_glass_fine", [], |_| true),
    rule!(KeyShares Repair "shares_open", [KeyShares],
        |v| matches!(has(v, Check::KeyShares, shares), No | Mixed),
        repair: Some("fix.key_shares"), blocks: true, must: true),
    rule!(KeyShares Test "shares_untested", [KeyShares],
        |v| has(v, Check::KeyShares, shares) != Yes, blocks: true, must: true),
    rule!(KeyShares Fine "shares_fine", [], |_| true),
    rule!(WayIn Repair "no_way_in", [MsTestSignIn, Ldaps, StartTls, ServiceAccount],
        |v| v.way_in() == No, repair: Some("fix.way_in"), blocks: true, must: true),
    rule!(WayIn Test "way_in_untested", [MsTestSignIn, Ldaps, StartTls, ServiceAccount],
        |v| v.way_in() != Yes, repair: Some("fix.way_in"), blocks: true, must: true),
    rule!(WayIn Fine "way_in_fine", [], |_| true),
];

fn tpm(f: &Fact) -> bool {
    matches!(f, Fact::Tpm { present: true })
}
fn shares(f: &Fact) -> bool {
    matches!(f, Fact::KeyShares { confirmed, total } if *total > 0 && confirmed >= total)
}

/// A fact behind a recommendation, with its state at that moment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactRef {
    pub check: Check,
    pub from: Option<Source>,
    pub target: Option<String>,
    pub at: Option<TimeMs>,
    pub state: State,
}

/// One card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recommendation {
    pub id: Key,
    pub topic: Topic,
    pub kind: Kind,
    pub title: Key,
    pub reason: Key,
    /// What happens when somebody chooses otherwise. None: there is no other choice.
    pub otherwise: Option<Key>,
    pub repair: Option<Key>,
    pub command: Option<Key>,
    pub values: Values,
    pub setting: Option<Setting>,
    /// The vault does not go live before this is done.
    pub blocks: bool,
    pub holds: Vec<Way>,
    pub facts: Vec<FactRef>,
}

/// The cards for these facts, blocking ones first.
pub fn recommend(all: &[Observation], now: TimeMs, limits: &Limits) -> Vec<Recommendation> {
    let view = View::new(all, now, limits);
    let values = view.values();
    let mut out: Vec<Recommendation> = Topic::ALL
        .iter()
        .filter_map(|t| RULES.iter().find(|r| r.topic == *t && (r.when)(&view)))
        .filter(|r| r.kind != Kind::Fine)
        .map(|r| card(r, &view, &values, now))
        .collect();
    out.sort_by_key(|r| !r.blocks);
    out
}

/// Nothing blocks. The server asks this again itself before it goes live, with its own facts.
pub fn can_go_live(all: &[Observation], now: TimeMs, limits: &Limits) -> bool {
    recommend(all, now, limits).iter().all(|r| !r.blocks)
}

fn card(r: &Rule, view: &View<'_>, values: &Values, now: TimeMs) -> Recommendation {
    let key = |end: &str| Key::from(format!("rule.{}{end}", r.id));
    let command = r
        .repair
        .and_then(|f| f.strip_prefix("fix."))
        .map(|f| Key::from(format!("cmd.{f}")))
        .filter(|k| texts::text(k).is_some());
    let mut card = Recommendation {
        id: r.id.into(),
        topic: r.topic,
        kind: r.kind,
        title: key(""),
        reason: key(".why"),
        otherwise: (!r.must && r.kind == Kind::Use).then(|| key(".else")),
        repair: r.repair.map(Key::from),
        command,
        values: Values::new(),
        setting: r.setting,
        blocks: r.blocks,
        holds: r.holds.to_vec(),
        facts: Vec::new(),
    };
    for &check in r.rests_on {
        let before = card.facts.len();
        card.facts.extend(view.of(check).map(|o| FactRef {
            check,
            from: Some(o.from),
            target: o.target.clone(),
            at: Some(o.at),
            state: judge(o, now, view.limits).state,
        }));
        if card.facts.len() == before {
            card.facts.push(FactRef {
                check,
                from: None,
                target: None,
                at: None,
                state: State::NotTested,
            });
        }
    }
    // Only what the texts of this card use.
    let used: Vec<&str> = [
        Some(&card.title),
        Some(&card.reason),
        card.otherwise.as_ref(),
    ]
    .into_iter()
    .chain([card.repair.as_ref(), card.command.as_ref()])
    .flatten()
    .filter_map(|k| texts::text(k))
    .flat_map(|t| texts::placeholders(t.en))
    .collect();
    card.values = values
        .iter()
        .filter(|(k, _)| used.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    card
}
