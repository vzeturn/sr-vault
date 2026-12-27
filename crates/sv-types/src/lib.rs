//! Data types shared by the server and the browser UI. No I/O here: this crate also builds for wasm32.
//! Times are Unix milliseconds in UTC. Ids are UUID strings.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type Id = String;
pub type TimeMs = i64;

macro_rules! dto { ($(#[$m:meta])* $v:vis struct $n:ident { $($(#[$fm:meta])* $f:ident : $t:ty),* $(,)? }) => {
    $(#[$m])* #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] $v struct $n { $($(#[$fm])* pub $f: $t),* }
}; }
/// Like `dto!` without a derived Debug, see `shown!`.
macro_rules! shut_dto { ($(#[$m:meta])* $v:vis struct $n:ident { $($(#[$fm:meta])* $f:ident : $t:ty),* $(,)? }) => {
    $(#[$m])* #[derive(Clone, PartialEq, Serialize, Deserialize)] $v struct $n { $($(#[$fm])* pub $f: $t),* }
}; }
/// For types that carry a secret: like `shut_dto!`, and they wipe their memory.
macro_rules! secret_dto { ($(#[$m:meta])* $v:vis struct $n:ident { $($(#[$fm:meta])* $f:ident : $t:ty),* $(,)? }) => {
    shut_dto!($(#[$m])* $v struct $n { $($(#[$fm])* $f: $t),* });
    $crate::wipe::wiped!($n { $($f),* });
}; }
/// Debug that shows only the fields that are named.
macro_rules! shown { ($n:ident $(, $f:ident)*) => {
    impl std::fmt::Debug for $n {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct(stringify!($n))$(.field(stringify!($f), &self.$f))*.finish_non_exhaustive()
        }
    }
}; }
macro_rules! tags { ($(#[$m:meta])* $n:ident { $($(#[$vm:meta])* $v:ident),* $(,)? }) => {
    $(#[$m])* #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")] pub enum $n { $($(#[$vm])* $v),* }
}; }

/// `BackupInfo` is not exported here: the core has a type of the same name.
pub mod admin;
pub mod microsoft;
pub mod readiness;
pub mod recovery;
pub mod rotation;
pub mod services;
mod wipe;
pub use admin::{
    AppSecret, ApprovalDecision, ApprovalInput, Brand, BrandAsset, BrandColours, BrandFonts,
    BrandInput, ChainReport, ChainState, ChangeDecision, ChangeInput, ChangeRequest, CsrAnswer,
    CsrRequest, EnrolCode, EnrolCodeRequest, FirewallSettings, Folder, GrantInput, Identity,
    InitRequest, InitResult, LinkInput, LinkSource, LocalAccount, LocalAccountInput,
    MachineCreated, MachineInput, MachineSignIn, MachineToken, NetworkChange, NetworkConfirm,
    NetworkState, NtpSettings, Person, RekeyRequest, RestoreState, RotationTargetInput,
    SamlStepUpRequest, SamlStepUpStart, SessionSettings, ShareCheck, SsoSettings, StepUpRequest,
    TestResult, TlsImport, TotpEnrolRequest, TotpEnrolment, UnlinkInput, UnsealRequest, UpdateInfo,
    Weakening,
};
pub use microsoft::*;
pub use readiness::*;
pub use rotation::*;
pub use services::*;

tags!(SecretKind {
    Login,
    ServiceAccount,
    ConnectionString,
    ApiKey,
    Certificate,
    SshKey,
    KeyValue,
    Note
});
tags!(Sensitivity {
    Normal,
    High,
    Critical
});
tags!(Capability {
    List,
    Reveal,
    Use,
    Write,
    Rotate,
    Manage
});
tags!(SystemRole {
    Owner,
    Admin,
    Operator,
    Auditor
});
tags!(
    /// What a person confirms at the identity provider: critical actions, or the enrolment of a second factor.
    StepUpPurpose { Critical, Enrol }
);
tags!(AuthMethod {
    Saml,
    Ldap,
    BreakGlass,
    MachineSecret,
    MachineCert,
    SigV4,
    Console
});
tags!(ActorKind {
    User,
    Machine,
    System
});
tags!(SubjectKind {
    SamlGroup,
    LdapGroup,
    User,
    Machine
});
tags!(Outcome {
    Success,
    Denied,
    Failure
});
tags!(RotationDriver {
    Mssql,
    Postgres,
    Mysql,
    ActiveDirectory,
    Linux,
    Webhook
});
tags!(RotationStrategy {
    SingleUser,
    AlternatingUsers
});
tags!(RotationState {
    Idle,
    Pending,
    Set,
    Tested,
    Finished,
    Failed
});
tags!(ApprovalState {
    Waiting,
    Approved,
    Refused,
    Expired
});
tags!(LdapMode {
    Always,
    AdminEnabled,
    Off
});
tags!(Severity {
    Info,
    Warning,
    Critical
});

dto!(
    pub struct ApiError {
        code: String,
        message: String,
        request_id: String,
    }
);
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

dto!(
    pub struct Status {
        initialised: bool,
        sealed: bool,
        version: String,
        shares_needed: u8,
        shares_given: u8,
        auto_unseal: bool,
        time: TimeMs,
        /// Set: the state on the disk cannot be proven, so nobody signs in until the people with the shares have accepted
        /// a recovery on the console. The text is the reason in one word.
        #[serde(default)]
        recovery: Option<String>,
    }
);

dto!(
    pub struct SecretMeta {
        id: Id,
        /// Unique, for example "erp/prod/sql-app".
        name: String,
        kind: SecretKind,
        sensitivity: Sensitivity,
        description: String,
        /// Names of the fields only, never their values.
        fields: Vec<String>,
        tags: BTreeMap<String, String>,
        current_version: u32,
        created_at: TimeMs,
        updated_at: TimeMs,
        expires_at: Option<TimeMs>,
        deleted_at: Option<TimeMs>,
        require_reason: bool,
        require_approval: bool,
        rotation: Option<RotationSummary>,
        /// What the caller may do with this secret.
        allowed: Vec<Capability>,
    }
);
shut_dto!(
    /// Not wiped by itself, because the core takes it apart: it moves `values`, the only secret part, at once into a
    /// type that is. Who drops one before that calls `wipe` first.
    pub struct SecretInput {
        name: String,
        kind: SecretKind,
        sensitivity: Sensitivity,
        description: String,
        tags: BTreeMap<String, String>,
        expires_at: Option<TimeMs>,
        require_reason: bool,
        require_approval: bool,
        /// None on an edit keeps the stored value.
        values: Option<BTreeMap<String, String>>,
    }
);
shown!(SecretInput, name, kind, sensitivity);
wipe::wiped!(only SecretInput {
    name,
    description,
    tags,
    values
});
impl SecretInput {
    pub fn wipe(&mut self) {
        wipe::Wipe::wipe(self);
    }
}
dto!(
    pub struct RevealRequest {
        fields: Vec<String>,
        reason: Option<String>,
        version: Option<u32>,
    }
);
secret_dto!(
    pub struct Revealed {
        version: u32,
        values: BTreeMap<String, String>,
    }
);
shown!(Revealed, version);
dto!(
    /// The code of "Use in code" for one secret. It holds names and the address of the vault, never a value.
    pub struct SecretSample {
        /// File name for the download.
        file: String,
        code: String,
        /// What installs the packages. Empty: nothing to install.
        install: String,
        /// Keys of the sentences beside the code.
        notes: Vec<String>,
    }
);
dto!(
    pub struct VersionInfo {
        version: u32,
        created_at: TimeMs,
        created_by: String,
        stages: Vec<String>,
    }
);

dto!(
    pub struct RotationSummary {
        driver: RotationDriver,
        state: RotationState,
        last_success: Option<TimeMs>,
        next_run: Option<TimeMs>,
        last_error: Option<String>,
    }
);
dto!(
    pub struct RotationConfig {
        driver: RotationDriver,
        strategy: RotationStrategy,
        target_id: Id,
        interval_days: u16,
        /// Local start hour and length in hours, for example (2, 3) for 02:00 to 05:00.
        window: Option<(u8, u8)>,
        password_length: u16,
        after_reveal: bool,
    }
);
dto!(
    pub struct RotationTarget {
        id: Id,
        name: String,
        driver: RotationDriver,
        host: String,
        port: u16,
        options: BTreeMap<String, String>,
        admin_secret_id: Option<Id>,
    }
);

secret_dto!(
    pub struct Me {
        id: Id,
        display: String,
        method: AuthMethod,
        roles: Vec<SystemRole>,
        groups: Vec<String>,
        csrf: String,
        expires_at: TimeMs,
        step_up_until: Option<TimeMs>,
        /// Until then a SAML session may enrol a second factor.
        #[serde(default)]
        enrol_until: Option<TimeMs>,
        /// Only in the answer of a sign-in with a code: wrong codes since the last one. Above 0 the page warns the
        /// person: codes that they did not type mean that somebody has the password.
        #[serde(default)]
        wrong_codes: u32,
    }
);
shown!(Me, id, method, roles, expires_at, step_up_until);
dto!(
    pub struct AuthMethods {
        saml: bool,
        ldap: bool,
        local: bool,
        sso_label: String,
        /// Sign-in with Microsoft by OIDC. Never together with `saml`.
        #[serde(default)]
        microsoft: bool,
        /// The page may go to the identity provider without a click; its own rules say when it must not.
        #[serde(default)]
        auto_sign_in: bool,
        /// Ways that a recovery has switched off: "saml", "ldap", "microsoft". They come back when an owner confirms their settings.
        #[serde(default)]
        off_after_recovery: Vec<String>,
    }
);
secret_dto!(
    pub struct PasswordSignIn {
        username: String,
        password: String,
    }
);
shown!(PasswordSignIn, username);
secret_dto!(
    pub struct TotpAnswer {
        ticket: String,
        code: String,
        /// The code that the app shows directly after `code`. Only after the answer `two_codes_needed`; the ticket stays
        /// the same.
        #[serde(default)]
        next_code: Option<String>,
    }
);
shown!(TotpAnswer);
secret_dto!(
    /// Answer of a first factor: the caller must continue with TOTP or enrolment.
    pub struct NextFactor {
        ticket: String,
        enrolled: bool,
    }
);
shown!(NextFactor, enrolled);
dto!(
    pub struct Grant {
        id: Id,
        subject_kind: SubjectKind,
        subject: String,
        subject_display: String,
        folder: String,
        capabilities: Vec<Capability>,
        system_role: Option<SystemRole>,
        expires_at: Option<TimeMs>,
    }
);
dto!(
    pub struct Machine {
        id: Id,
        name: String,
        allowed_cidrs: Vec<String>,
        cert_fingerprints: Vec<String>,
        access_key_id: Option<String>,
        token_ttl_secs: u32,
        enabled: bool,
        last_used: Option<TimeMs>,
    }
);
secret_dto!(
    /// Shown exactly once, at creation.
    pub struct MachineCredentials {
        role_id: String,
        secret_id: String,
        access_key_id: String,
        secret_access_key: String,
    }
);
shown!(MachineCredentials, role_id, access_key_id);
dto!(
    pub struct Approval {
        id: Id,
        secret_id: Id,
        secret_name: String,
        requester: String,
        reason: String,
        state: ApprovalState,
        created_at: TimeMs,
        release_until: Option<TimeMs>,
        decided_by: Option<String>,
        /// Set when the request is not for a value but for less protection of the secret.
        #[serde(default)]
        change: Option<ProtectionChange>,
    }
);
dto!(
    /// Name and protection of a secret as they shall be. Less protection than now needs a second person.
    #[derive(Eq)]
    pub struct ProtectionChange {
        name: String,
        sensitivity: Sensitivity,
        require_reason: bool,
        require_approval: bool,
    }
);

dto!(
    pub struct AuditRecord {
        seq: u64,
        time: TimeMs,
        actor_kind: ActorKind,
        actor_id: String,
        actor_display: String,
        method: Option<AuthMethod>,
        source_ip: Option<String>,
        session_id: Option<String>,
        request_id: String,
        /// Dotted verb, for example "secret.reveal" or "auth.ldap".
        action: String,
        target_id: Option<String>,
        target_name: Option<String>,
        outcome: Outcome,
        reason: Option<String>,
        details: BTreeMap<String, String>,
        prev_hash: String,
        hash: String,
    }
);
dto!(
    pub struct ChainStatus {
        ok: bool,
        checked: u64,
        first_bad_seq: Option<u64>,
        last_checkpoint: Option<TimeMs>,
        message: String,
        /// Compared with a record that was kept outside. Without it an older copy of the whole file
        /// cannot be told from the newest one.
        #[serde(default)]
        compared: bool,
    }
);

dto!(
    pub struct NetworkSettings {
        interface: String,
        hostname: String,
        dhcp: bool,
        /// CIDR form, for example "10.0.0.20/24".
        address: Option<String>,
        gateway: Option<String>,
        dns: Vec<String>,
        search_domains: Vec<String>,
        ntp: Vec<String>,
        vlan: Option<u16>,
    }
);
dto!(
    pub struct NetworkPending {
        settings: NetworkSettings,
        confirm_before: TimeMs,
    }
);
dto!(
    pub struct SamlSettings {
        enabled: bool,
        label: String,
        entity_id: String,
        acs_url: String,
        idp_metadata_xml: String,
        group_attribute: String,
        /// Name of the claim that holds the objectGUID of the directory account, as GUID text or as
        /// base64 (ImmutableId). Empty: accounts of the two sources are linked by hand only.
        #[serde(default)]
        object_guid_claim: String,
        idp_cert_expiry: Vec<TimeMs>,
        /// How far the clock of the identity provider may differ when it confirms a person again, 0 to 120.
        #[serde(default = "step_up_tolerance")]
        step_up_tolerance_seconds: u16,
    }
);
const fn step_up_tolerance() -> u16 {
    60
}
secret_dto!(
    pub struct LdapSettings {
        mode: LdapMode,
        urls: Vec<String>,
        start_tls: bool,
        ca_pem: String,
        bind_dn: String,
        bind_password: Option<String>,
        base_dn: String,
        user_filter: String,
        group_base_dn: String,
    }
);
shown!(
    LdapSettings,
    mode,
    urls,
    start_tls,
    bind_dn,
    base_dn,
    user_filter,
    group_base_dn
);
dto!(
    pub struct SyslogSettings {
        enabled: bool,
        host: String,
        port: u16,
        ca_pem: String,
    }
);
dto!(
    pub struct TlsInfo {
        subject: String,
        issuer: String,
        names: Vec<String>,
        not_after: TimeMs,
        fingerprint_sha256: String,
        self_issued: bool,
    }
);
dto!(
    pub struct Warning {
        severity: Severity,
        code: String,
        message: String,
    }
);
dto!(
    /// GET /dashboard. None: not known, or not for the caller. The page must say that and never show 0 instead.
    pub struct Dashboard {
        /// For a person without a role: those that they may list. The same for `expiring` and `approvals_waiting`.
        secrets: u64,
        machines: Option<u64>,
        reveals_24h: Option<u64>,
        denied_24h: Option<u64>,
        rotations_due: Option<u64>,
        rotations_failed: Option<u64>,
        /// Within 30 days.
        expiring: u64,
        approvals_waiting: u64,
        warnings: Vec<Warning>,
        recent: Vec<AuditRecord>,
    }
);

#[cfg(test)]
mod tests {
    use super::*;

    /// R26 of docs/tests/sv-auth.md.
    #[test]
    fn debug_output_shows_no_secret() {
        const HIDDEN: &str = "hide-me";
        let hidden = || HIDDEN.to_owned();
        let values = || BTreeMap::from([("password".to_owned(), hidden())]);
        let all = [
            format!(
                "{:?}",
                MachineCredentials {
                    role_id: "shown".into(),
                    secret_id: hidden(),
                    access_key_id: "id".into(),
                    secret_access_key: hidden(),
                }
            ),
            format!(
                "{:?}",
                LdapSettings {
                    mode: LdapMode::Always,
                    urls: vec!["shown".into()],
                    start_tls: false,
                    ca_pem: String::new(),
                    bind_dn: String::new(),
                    bind_password: Some(hidden()),
                    base_dn: String::new(),
                    user_filter: String::new(),
                    group_base_dn: String::new(),
                }
            ),
            format!(
                "{:?}",
                PasswordSignIn {
                    username: "shown".into(),
                    password: hidden(),
                }
            ),
            format!(
                "{:?} shown",
                TotpAnswer {
                    ticket: hidden(),
                    code: hidden(),
                    next_code: Some(hidden()),
                }
            ),
            format!(
                "{:?} shown",
                NextFactor {
                    ticket: hidden(),
                    enrolled: true,
                }
            ),
            format!(
                "{:?}",
                Me {
                    id: "shown".into(),
                    display: String::new(),
                    method: AuthMethod::Saml,
                    roles: vec![],
                    groups: vec![],
                    csrf: hidden(),
                    expires_at: 0,
                    step_up_until: None,
                    enrol_until: None,
                    wrong_codes: 0,
                }
            ),
            format!(
                "{:?}",
                SecretInput {
                    name: "shown".into(),
                    kind: SecretKind::Login,
                    sensitivity: Sensitivity::Normal,
                    description: String::new(),
                    tags: BTreeMap::new(),
                    expires_at: None,
                    require_reason: false,
                    require_approval: false,
                    values: Some(values()),
                }
            ),
            format!(
                "{:?} shown",
                Revealed {
                    version: 1,
                    values: values(),
                }
            ),
        ];
        for text in all {
            assert!(!text.contains(HIDDEN) && text.contains("shown"), "{text}");
        }
    }
}
