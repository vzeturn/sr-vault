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
macro_rules! tags { ($(#[$m:meta])* $n:ident { $($v:ident),* $(,)? }) => {
    $(#[$m])* #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")] pub enum $n { $($v),* }
}; }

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
dto!(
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
dto!(
    pub struct RevealRequest {
        fields: Vec<String>,
        reason: Option<String>,
        version: Option<u32>,
    }
);
dto!(
    pub struct Revealed {
        version: u32,
        values: BTreeMap<String, String>,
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

dto!(
    pub struct Me {
        id: Id,
        display: String,
        method: AuthMethod,
        roles: Vec<SystemRole>,
        groups: Vec<String>,
        csrf: String,
        expires_at: TimeMs,
        step_up_until: Option<TimeMs>,
    }
);
dto!(
    pub struct AuthMethods {
        saml: bool,
        ldap: bool,
        local: bool,
        sso_label: String,
    }
);
dto!(
    pub struct PasswordSignIn {
        username: String,
        password: String,
    }
);
dto!(
    pub struct TotpAnswer {
        ticket: String,
        code: String,
    }
);
dto!(
    /// Answer of a first factor: the caller must continue with TOTP or enrolment.
    pub struct NextFactor {
        ticket: String,
        enrolled: bool,
    }
);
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
dto!(
    /// Shown exactly once, at creation.
    pub struct MachineCredentials {
        role_id: String,
        secret_id: String,
        access_key_id: String,
        secret_access_key: String,
    }
);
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
        idp_cert_expiry: Vec<TimeMs>,
    }
);
dto!(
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
    pub struct Dashboard {
        secrets: u64,
        machines: u64,
        reveals_24h: u64,
        denied_24h: u64,
        rotations_due: u64,
        rotations_failed: u64,
        expiring: u64,
        approvals_waiting: u64,
        warnings: Vec<Warning>,
        recent: Vec<AuditRecord>,
    }
);
