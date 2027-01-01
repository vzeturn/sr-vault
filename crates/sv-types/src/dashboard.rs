//! What the first page shows.
use super::*;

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
        /// None: never checked, or not for the caller.
        #[serde(default)]
        chain_check: Option<ChainCheck>,
        recent: Vec<AuditRecord>,
        /// Over the secrets that the caller may list.
        #[serde(default)]
        rotation: RotationCounts,
    }
);
