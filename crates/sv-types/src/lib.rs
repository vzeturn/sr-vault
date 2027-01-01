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
pub mod expression;
pub mod microsoft;
pub mod password;
pub mod readiness;
pub mod recovery;
pub mod review;
pub mod rotation;
pub mod services;
pub mod watch;
mod wipe;
pub use admin::{
    AppSecret, ApprovalDecision, ApprovalInput, AutoUnsealChange, Brand, BrandAsset, BrandColours,
    BrandFonts, BrandInput, ChainReport, ChainState, ChangeDecision, ChangeInput, ChangeRequest,
    ClaimRule, CsrAnswer, CsrRequest, EnrolCode, EnrolCodeRequest, FirewallSettings, Folder,
    GrantInput, Identity, InitRequest, InitResult, JwtTrust, LinkInput, LinkSource, LocalAccount,
    LocalAccountInput, MachineCreated, MachineInput, MachineJwtSignIn, MachineSignIn, MachineToken,
    NetworkChange, NetworkConfirm, NetworkState, NtpSettings, Person, RekeyRequest, RestoreState,
    RotationTargetInput, SamlStepUpRequest, SamlStepUpStart, SessionSettings, ShareCheck,
    SsoSettings, StepUpRequest, TestResult, TlsImport, TotpEnrolRequest, TotpEnrolment,
    UnlinkInput, UnsealRequest, UpdateInfo, Weakening,
};
pub use microsoft::*;
pub use readiness::*;
pub use review::*;
pub use rotation::*;
pub use services::*;
pub use watch::*;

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
    MachineToken,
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
impl RotationDriver {
    /// This kind has run against a real server (docs/rotation.md). The others are neither shown nor accepted.
    pub fn proven(self) -> bool {
        matches!(
            self,
            Self::Mssql | Self::Postgres | Self::Mysql | Self::ActiveDirectory | Self::Linux
        )
    }

    /// What an administrator confirms before anything of a sign-in goes to the server.
    pub fn trust_kind(self) -> TrustKind {
        match self {
            Self::Linux => TrustKind::HostKey,
            _ => TrustKind::Certificate,
        }
    }
}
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
        /// The machine has a TPM that can open the vault after a restart.
        #[serde(default)]
        auto_unseal_possible: bool,
        time: TimeMs,
        /// Set: the state on the disk cannot be proven, so nobody signs in until the people with the shares have accepted
        /// a recovery on the console. The text is the reason in one word.
        #[serde(default)]
        recovery: Option<String>,
        /// The vault is still being set up (ADR 0006): it holds nothing, and the setup code on the console opens every way.
        #[serde(default)]
        setup_open: bool,
        /// This request carried the cookie of a session, which may be over. Without it there is no session to ask for.
        #[serde(default)]
        session: bool,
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
    /// Who reads a secret, for who manages it.
    pub struct SecretUses {
        readers: Vec<SecretReader>,
        /// The newest first.
        events: Vec<SecretUse>,
        /// There are older records that were not looked at.
        more: bool,
    }
);
dto!(
    /// An application with the right to read the secret.
    pub struct SecretReader {
        id: Id,
        name: String,
        enabled: bool,
        allowed_cidrs: Vec<String>,
        last_used: Option<TimeMs>,
    }
);
dto!(
    /// One read, one sign-in of an application, or a refusal.
    pub struct SecretUse {
        time: TimeMs,
        /// The application or the person. A refused sign-in has the application whose name was sent.
        who_id: Id,
        who: String,
        kind: ActorKind,
        source_ip: Option<String>,
        action: String,
        outcome: Outcome,
        why: Option<String>,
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
        /// When it changes, as an AWS client reads it.
        #[serde(default)]
        rules: Option<RotationRules>,
        /// An AWS client switched the automatic change off; "change now" goes on working.
        #[serde(default)]
        paused: bool,
    }
);
dto!(
    /// One of `days` and `expression`.
    pub struct RotationRules {
        days: Option<u16>,
        expression: Option<String>,
        /// The length of the window, if one was asked for.
        hours: Option<u8>,
    }
);
dto!(
    /// rate() or cron() as AWS writes it, in UTC; see `expression`.
    pub struct RotationSchedule {
        expression: String,
        /// None: the usual length for this expression.
        hours: Option<u8>,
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
        /// In place of `interval_days` and `window`. A server before this field leaves it out and goes by
        /// `interval_days`, so that is always kept near it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schedule: Option<RotationSchedule>,
        /// No change by the timer.
        #[serde(default)]
        paused: bool,
    }
);

impl RotationConfig {
    /// What an AWS client and the lists read.
    pub fn rules(&self) -> RotationRules {
        match &self.schedule {
            Some(s) => RotationRules {
                days: None,
                expression: Some(s.expression.clone()),
                hours: s.hours,
            },
            None => RotationRules {
                days: Some(self.interval_days),
                expression: None,
                hours: self.window.map(|w| w.1),
            },
        }
    }
}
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
        /// Only the identity provider; the password form is for emergency accounts.
        #[serde(default)]
        only_provider: bool,
    }
);
tags!(
    /// Who proves the second factor of a sign-in through the identity provider.
    #[derive(Default)]
    SecondFactorRule {
        /// The provider is trusted with it.
        #[default]
        Provider,
        /// Its signed answer has to show it, or the code of the vault's own app is asked for.
        Proved,
    }
);
dto!(
    /// PUT /settings/sign-in, and the rules in the answer of GET.
    #[derive(Default)]
    pub struct SignInRules {
        /// Passwords only for local accounts with the Owner role.
        #[serde(default)]
        only_provider: bool,
        #[serde(default)]
        second_factor: SecondFactorRule,
        /// Values of `acr` or `acrs` of a Microsoft token that count as a second factor.
        #[serde(default)]
        acr_values: Vec<String>,
    }
);
dto!(
    /// GET /settings/sign-in, and the answer of PUT.
    pub struct SignInRulesState {
        rules: SignInRules,
        /// Why `only_provider` cannot be switched on now: "no_provider", "no_administrator".
        missing: Vec<String>,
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
        /// A folder, "/" for everything, or "#" and the name of a secret for this one secret.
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
        /// Days a secret id lives, 0 for no end.
        #[serde(default)]
        secret_days: u32,
        #[serde(default)]
        secret_expires_at: Option<TimeMs>,
        /// Sign-ins one secret id allows, 0 for no limit.
        #[serde(default)]
        secret_max_uses: u32,
        #[serde(default)]
        secret_uses: u32,
        /// Until then the secret id before this one works too.
        #[serde(default)]
        previous_secret_until: Option<TimeMs>,
        #[serde(default)]
        jwt: Option<admin::JwtTrust>,
    }
);
dto!(
    /// POST /machines/{id}/secret
    pub struct MachineSecretInput {
        overlap_hours: u32,
    }
);
secret_dto!(
    /// Answer of POST /machines/{id}/secret. Shown once.
    pub struct MachineSecret {
        role_id: String,
        secret_id: String,
        previous_until: Option<TimeMs>,
    }
);
shown!(MachineSecret, role_id, previous_until);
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
    /// GET and PUT /tls/address: how people open this vault.
    #[derive(Default)]
    pub struct VaultAddress {
        /// "https://vault.example.com", with a port only when it is not 443. Empty: nobody told it yet.
        url: String,
        /// Further names and addresses for the certificate of the internal CA.
        names: Vec<String>,
    }
);
secret_dto!(
    /// PUT /tls/acme. The binding key goes in and never comes out.
    pub struct AcmeInput {
        directory_url: String,
        email: String,
        /// External account binding, when the server asks for it. Both empty otherwise.
        eab_key_id: String,
        /// Base64url as the ACME server gives it. Empty keeps the stored one of the same key id.
        eab_hmac_key: String,
        /// The CA certificates (PEM) that the ACME server is trusted by.
        ca_pem: String,
    }
);
shown!(AcmeInput, directory_url, eab_key_id);
dto!(
    /// GET /tls/acme and the answer of PUT and DELETE.
    #[derive(Default)]
    pub struct AcmeState {
        on: bool,
        directory_url: String,
        email: String,
        eab_key_id: String,
        has_eab_key: bool,
        ca_pem: String,
        /// The certificate in use came from this server.
        in_use: bool,
        /// When the next order is due.
        next_order: Option<TimeMs>,
        failing_since: Option<TimeMs>,
        /// Code of the last failure, empty after a success.
        error: String,
        /// The kind of problem that the ACME server told, if it told one.
        problem: String,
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
        /// Over the secrets that the caller may list.
        #[serde(default)]
        rotation: RotationCounts,
    }
);
