//! Words for the values of sv-types.
use crate::i18n::{L, tx};
use crate::k;
use sv_types::*;

macro_rules! list_all { ($t:ident { $($v:ident),* }) => {
    impl All for $t { const ALL: &'static [Self] = &[$($t::$v),*]; }
}; }
macro_rules! labels { ($($f:ident($t:ident) { $($v:ident => $k:ident),* $(,)? })*) => { $(
    pub fn $f(v: $t) -> L { match v { $($t::$v => k!($k)),* } }
    list_all!($t { $($v),* });
)* }; }
/// `T::ALL`: every value in order, for lists to choose from.
pub trait All: Sized + 'static {
    const ALL: &'static [Self];
}

labels! {
    kind(SecretKind) { Login => kind_login, ServiceAccount => kind_service, ConnectionString => kind_connection, ApiKey => kind_api,
        Certificate => kind_cert, SshKey => kind_ssh, KeyValue => kind_kv, Note => kind_note }
    sensitivity(Sensitivity) { Normal => sens_normal, High => sens_high, Critical => sens_critical }
    capability(Capability) { List => cap_list, Reveal => cap_reveal, Use => cap_use, Write => cap_write, Rotate => cap_rotate,
        Manage => cap_manage }
    weakening(Weakening) { ApprovalOff => weak_approval, ReasonOff => weak_reason, SensitivityDown => weak_sensitivity,
        LeavesProtectedFolder => weak_folder }
    role(SystemRole) { Owner => role_owner, Admin => role_admin, Operator => role_operator, Auditor => role_auditor }
    method(AuthMethod) { Saml => auth_saml, Ldap => auth_ldap, BreakGlass => auth_break_glass, MachineSecret => auth_machine_secret,
        MachineCert => auth_machine_cert, MachineToken => auth_machine_token, SigV4 => auth_sigv4, Console => auth_console }
    subject(SubjectKind) { SamlGroup => sub_saml, LdapGroup => sub_ldap, User => sub_user, Machine => sub_machine }
    outcome(Outcome) { Success => out_success, Denied => out_denied, Failure => out_failure }
    driver(RotationDriver) { Mssql => drv_mssql, Postgres => drv_postgres, Mysql => drv_mysql, ActiveDirectory => drv_ad,
        Linux => drv_linux, Webhook => drv_webhook }
    strategy(RotationStrategy) { SingleUser => strat_single, AlternatingUsers => strat_two }
    rotation(RotationState) { Idle => rot_idle, Pending => rot_pending, Set => rot_set, Tested => rot_tested, Finished => rot_finished,
        Failed => rot_failed }
    approval(ApprovalState) { Waiting => app_waiting, Approved => app_approved, Refused => app_refused, Expired => app_expired }
    ldap_mode(LdapMode) { Always => ldap_always, AdminEnabled => ldap_admin, Off => ldap_off }
}

/// Who did it, for a list. The server writes "unknown" for somebody who has not signed in, and the name of its own part
/// for what it did itself; neither says anything to a person.
pub fn who(r: &AuditRecord) -> impl Fn() -> String + Send + 'static {
    let (kind, id, name) = (r.actor_kind, r.actor_id.clone(), r.actor_display.clone());
    move || match kind {
        ActorKind::System => tx().who_server.to_owned(),
        ActorKind::User if id.is_empty() => tx().who_nobody.to_owned(),
        _ if name.is_empty() => id.clone(),
        _ => name.clone(),
    }
}

/// An author as a history shows it: the vault's own rotation in words.
pub fn author(by: &str) -> String {
    if by == "rotation" {
        tx().rot.by_vault.to_owned()
    } else {
        by.to_owned()
    }
}

pub fn options<T: All + Copy>(f: fn(T) -> L) -> Vec<(T, L)> {
    T::ALL.iter().map(|v| (*v, f(*v))).collect()
}

pub fn sensitivity_tone(s: Sensitivity) -> &'static str {
    match s {
        Sensitivity::Normal => "plain",
        Sensitivity::High => "gold",
        Sensitivity::Critical => "bad",
    }
}
pub fn outcome_tone(o: Outcome) -> &'static str {
    match o {
        Outcome::Success => "good",
        Outcome::Denied => "bad",
        Outcome::Failure => "warn",
    }
}
pub fn rotation_tone(s: RotationState) -> &'static str {
    match s {
        RotationState::Idle => "plain",
        RotationState::Finished => "good",
        RotationState::Failed => "bad",
        _ => "info",
    }
}
pub fn approval_tone(s: ApprovalState) -> &'static str {
    match s {
        ApprovalState::Waiting => "gold",
        ApprovalState::Approved => "good",
        ApprovalState::Refused => "bad",
        ApprovalState::Expired => "plain",
    }
}

/// The value as the API writes it, for query strings.
pub fn wire<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}
