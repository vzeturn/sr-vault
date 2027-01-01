//! Evidence of the controls: checks of the chain, drills of the restore, separation of duties, retention.
use crate::TimeMs;
use serde::{Deserialize, Serialize};

dto!(
    /// The last check of the whole audit chain.
    pub struct ChainCheck {
        time: TimeMs,
        ok: bool,
        checked: u64,
        first_bad_seq: Option<u64>,
        /// It was compared with a copy outside the vault. Results kept before this field say no.
        #[serde(default)]
        compared: bool,
    }
);
dto!(
    /// GET /audit/check. `stale`: never checked, or not within the last 48 hours.
    pub struct ChainCheckState {
        last: Option<ChainCheck>,
        stale: bool,
    }
);
dto!(
    /// How long audit records are kept online.
    pub struct Retention {
        days: u32,
    }
);
dto!(
    pub struct DrillSettings {
        /// 0: off.
        every_days: u32,
    }
);
dto!(
    /// One drill of the restore. Numbers only.
    pub struct DrillRecord {
        time: TimeMs,
        who: String,
        backup_id: String,
        backup_time: TimeMs,
        ok: bool,
        /// Why it failed; empty when it did not.
        why: String,
        secrets: u64,
        versions: u64,
        grants: u64,
        accounts: u64,
        audit_records: u64,
        duration_ms: u64,
    }
);
dto!(
    /// GET /drills. The newest first.
    pub struct Drills {
        records: Vec<DrillRecord>,
        every_days: u32,
        overdue: bool,
    }
);

dto!(
    /// Rights of one person that should not be in one hand.
    pub struct SeparationLine {
        person_id: String,
        person: String,
        /// owner_auditor, admin_reads, services_approver, own_requests or one_owner.
        rule: String,
        /// Folders or the name of a secret. Never a value.
        detail: String,
        /// None: the audit no longer says.
        since: Option<TimeMs>,
        /// Every right of the line was kept by an access review. None: not all were.
        kept_at: Option<TimeMs>,
    }
);
dto!(
    /// GET /separation
    pub struct Separation {
        as_of: TimeMs,
        lines: Vec<SeparationLine>,
    }
);
dto!(
    /// POST /evidence. Both times belong to the period.
    pub struct EvidenceRequest {
        from: TimeMs,
        to: TimeMs,
    }
);
