//! Details of a password rotation, made by sv-rotate.
use crate::*;

tags!(RotationInstanceState {
    /// Not touched in this run.
    Waiting,
    /// A change was sent and no answer is known: both values may be live.
    Unknown,
    /// The new password is set and not yet proven by a login.
    Set,
    /// The new password was proven by a login.
    Tested,
    /// The old password was set again after another instance failed.
    PutBack,
    /// The target refused the change: the old password is live.
    Refused
});
dto!(
    pub struct RotationInstance {
        /// "host:port".
        instance: String,
        state: RotationInstanceState,
        message: Option<String>,
        updated_at: TimeMs,
    }
);
dto!(
    pub struct RotationProblem {
        severity: Severity,
        /// The rotation does not start while this problem exists.
        blocking: bool,
        code: String,
        message: String,
    }
);
dto!(
    /// Read-only check of one instance before a rotation. None means "not known", never "no".
    pub struct RotationPrecheck {
        instance: String,
        reachable: bool,
        /// Protocol and cipher, for example "TLSv1_2 TLS13_AES_256_GCM_SHA384".
        encryption: Option<String>,
        server_version: Option<String>,
        right_present: Option<bool>,
        account_exists: Option<bool>,
        account_enabled: Option<bool>,
        privileged: Option<bool>,
        policy_checked: Option<bool>,
        open_sessions: Option<u32>,
        problems: Vec<RotationProblem>,
    }
);
dto!(
    /// An account found on a target, offered for management.
    pub struct DiscoveredAccount {
        instance: String,
        name: String,
        disabled: bool,
        locked: Option<bool>,
        policy_checked: Option<bool>,
        expiration_checked: Option<bool>,
        password_changed_at: Option<TimeMs>,
        privileged: Option<bool>,
        /// Made by the server itself, for example "##MS_PolicyEventProcessingLogin##".
        system: bool,
    }
);
/// Never changed by the vault, whatever the settings say.
pub const NEVER_ROTATED: [&str; 1] = ["sa"];
/// Nor any account whose name starts like this.
pub const NEVER_ROTATED_START: &str = "smile";

dto!(
    /// Installation-wide rotation settings: GET and PUT /rotation/denied.
    pub struct RotationSettings {
        /// Accounts an administrator added to `NEVER_ROTATED`.
        denied_accounts: Vec<String>,
    }
);
