//! Services whose passwords the vault may change, checked credentials and their readers (docs/services.md).
use crate::*;

/// Header of POST /secrets with the ticket of POST /credentials/check. The new secret is then saved as checked and belongs to
/// the service of the check. The ticket is good once, for the same person and the same values.
pub const CHECK_TICKET_HEADER: &str = "x-check-ticket";

tags!(
    /// Rotation is possible in the state `Ready` only. The server decides, not the page.
    ServiceState {
        Draft,
        Reachable,
        Prepared,
        Ready,
        NeedsCheck
    }
);
tags!(
    /// Who changes a password: each account its own, or one rotation account for all.
    PasswordWay {
        Own,
        RotationAccount
    }
);
tags!(
    /// "Not tested" is never shown as ok.
    CheckState {
        Ok,
        Warning,
        Failed,
        NotTested,
        NotNeeded
    }
);
tags!(TrustKind {
    Certificate,
    HostKey
});
tags!(ServiceReportKind { Check, Trial });

dto!(
    #[derive(Eq)]
    pub struct ServiceInstance {
        host: String,
        /// None with a named instance of SQL Server.
        port: Option<u16>,
        #[serde(default)]
        named_instance: Option<String>,
    }
);
dto!(
    /// POST /services, PUT /services/{id}. A change of the address, the instances, the way or the version sets the state back.
    pub struct ServiceInput {
        name: String,
        driver: RotationDriver,
        /// As the administrator chose it, for example "2022". The guide depends on it; the check finds the real one.
        version: String,
        way: PasswordWay,
        instances: Vec<ServiceInstance>,
        #[serde(default)]
        options: BTreeMap<String, String>,
        /// The secret with the login that sets the passwords of other accounts. The vault never changes it for this.
        admin_secret: Id,
        /// The secret with a login that is only there for the trial: its password changes.
        trial_secret: Id,
        /// Needed for PUT: the revision that was read. Another one: 409.
        #[serde(default)]
        revision: Option<u64>,
    }
);
dto!(
    /// What an administrator confirmed for one instance.
    pub struct ServiceTrust {
        instance: String,
        kind: TrustKind,
        /// SHA-256 as hex. None: every certificate of the CA that was given.
        fingerprint: Option<String>,
        ca_subject: Option<String>,
        not_after: Option<TimeMs>,
        confirmed_by: String,
        confirmed_at: TimeMs,
    }
);
dto!(
    /// GET /services (everybody sees id, name, driver and state to choose from), GET /services/{id} (administrators).
    pub struct ServiceItem {
        id: Id,
        name: String,
        driver: RotationDriver,
        state: ServiceState,
    }
);
dto!(
    pub struct Service {
        id: Id,
        revision: u64,
        name: String,
        driver: RotationDriver,
        version: String,
        way: PasswordWay,
        instances: Vec<ServiceInstance>,
        options: BTreeMap<String, String>,
        state: ServiceState,
        state_since: TimeMs,
        /// Why it needs a check: address, instances, trust, rotation_account, version.
        state_reason: Option<String>,
        trust: Vec<ServiceTrust>,
        admin_secret: Id,
        trial_secret: Id,
        last_check: Option<TimeMs>,
        last_trial: Option<TimeMs>,
        /// Secrets that use it. DELETE is refused while there are any.
        credentials: u32,
        /// Secrets whose rotation waits because the state is not `Ready`.
        waiting: u32,
    }
);
dto!(
    /// Answer of POST /services/{id}/probe, one per instance. Nothing is trusted yet.
    pub struct ServiceProbe {
        instance: String,
        reachable: bool,
        kind: Option<TrustKind>,
        fingerprint: Option<String>,
        subject: Option<String>,
        issuer: Option<String>,
        not_before: Option<TimeMs>,
        not_after: Option<TimeMs>,
        /// The chain leads to a CA that the vault already knows.
        known_ca: bool,
        /// The fingerprint is not the one that was confirmed before.
        changed: bool,
        problem: Option<String>,
    }
);
dto!(
    /// POST /services/{id}/trust: the fingerprint that the administrator saw in the probe, or a CA. Exactly one of the two.
    pub struct ServiceTrustInput {
        instance: String,
        #[serde(default)]
        fingerprint: Option<String>,
        #[serde(default)]
        ca_pem: Option<String>,
    }
);
dto!(
    pub struct GuideRight {
        right: String,
        why: String,
    }
);
dto!(
    /// A script never holds a password, only a verifier where the system takes one.
    pub struct GuideScript {
        file_name: String,
        /// For the colours: sql, powershell, bash.
        language: String,
        text: String,
        sha256: String,
        /// Removes what the others made.
        undo: bool,
    }
);
dto!(
    pub struct GuideStep {
        title: String,
        text: String,
        rights: Vec<GuideRight>,
        scripts: Vec<GuideScript>,
    }
);
dto!(
    /// GET /services/{id}/guide
    pub struct ServiceGuide {
        steps: Vec<GuideStep>,
    }
);
dto!(
    pub struct CheckLine {
        code: String,
        state: CheckState,
        message: String,
    }
);
dto!(
    pub struct InstanceReport {
        instance: String,
        server_version: Option<String>,
        duration_ms: u64,
        lines: Vec<CheckLine>,
    }
);
dto!(
    /// Answer of POST /services/{id}/check and /trial, and one entry of GET /services/{id}/reports (newest first).
    pub struct ServiceReport {
        id: Id,
        kind: ServiceReportKind,
        passed: bool,
        /// State of the service after it.
        state: ServiceState,
        by: String,
        started_at: TimeMs,
        finished_at: TimeMs,
        instances: Vec<InstanceReport>,
    }
);

secret_dto!(
    /// POST /credentials/check. One real sign-in per instance with exactly these values.
    pub struct CredentialCheckRequest {
        service_id: Id,
        /// Folder or name where the secret will be: the caller needs `write` there.
        secret_name: String,
        account: String,
        password: String,
        /// Database, form of the connection string and the like.
        #[serde(default)]
        options: BTreeMap<String, String>,
    }
);
shown!(CredentialCheckRequest, service_id, secret_name);
dto!(
    /// None means "not known", never "no".
    pub struct CredentialInstance {
        instance: String,
        signed_in: bool,
        exists: Option<bool>,
        enabled: Option<bool>,
        locked: Option<bool>,
        privileged: Option<bool>,
        open_sessions: Option<u32>,
        /// MySQL: the same user name for several hosts.
        hosts: Vec<String>,
        /// Why the sign-in failed, in plain words.
        problem: Option<String>,
    }
);
secret_dto!(
    pub struct CredentialCheck {
        valid: bool,
        /// Only when valid. See `CHECK_TICKET_HEADER`.
        ticket: Option<String>,
        ticket_expires_at: Option<TimeMs>,
        checked_at: TimeMs,
        instances: Vec<CredentialInstance>,
        /// The account belongs to another secret already. The name only if the caller may see it, else empty.
        held_by: Option<String>,
        /// On the list of accounts that must never be changed: no rotation.
        denied: bool,
    }
);
shown!(CredentialCheck, valid, held_by, denied);
dto!(
    /// POST /secrets/{id}/service: attaches a stored secret with its stored value, answers `CredentialCheck` without a ticket.
    /// `service_id` None: store only, rotation ends.
    pub struct AttachService {
        service_id: Option<Id>,
        #[serde(default)]
        options: BTreeMap<String, String>,
    }
);
dto!(
    pub struct SecretServiceInfo {
        service_id: Id,
        service_name: String,
        state: ServiceState,
        account: String,
        /// None: saved as "not checked", without rotation.
        checked_at: Option<TimeMs>,
    }
);
dto!(
    /// GET /secrets/{id}/rotation. PUT takes `RotationConfig`, whose `target_id` is the id of the service.
    pub struct RotationView {
        service: Option<SecretServiceInfo>,
        config: Option<RotationConfig>,
        summary: Option<RotationSummary>,
        /// Why rotation cannot be switched on or does not run: no_service, not_ready, not_checked, denied.
        refused: Option<String>,
        /// The last run stands still until somebody has repaired its cause and starts it again: why. None: it was
        /// good, somebody has begun, or the vault goes on alone.
        #[serde(default)]
        waiting: Option<String>,
        /// Newest first; empty for a person without the right to rotate.
        #[serde(default)]
        history: Vec<RotationEvent>,
    }
);
dto!(
    /// POST /secrets/{id}/rotate: rotate now, or go on with a run that stands still.
    pub struct RotateRequest {
        /// An administrator has a new password set although the servers refuse the stored one.
        #[serde(default)]
        repair: bool,
    }
);
dto!(
    /// Something that happened to the rotation of a secret, as the audit log keeps it.
    pub struct RotationEvent {
        time: TimeMs,
        action: String,
        outcome: Outcome,
        by: String,
        /// Reason code of a failure.
        problem: Option<String>,
    }
);
dto!(
    /// An application that may read the secret.
    pub struct Consumer {
        machine_id: Id,
        name: String,
        enabled: bool,
        /// Folder of the grant that allows it.
        through: String,
        /// The minute of the last read. None: never, or longer ago than the vault keeps it.
        last_read: Option<TimeMs>,
        version: Option<u32>,
    }
);
dto!(
    /// GET /secrets/{id}/consumers
    pub struct SecretConsumers {
        current_version: u32,
        consumers: Vec<Consumer>,
    }
);
