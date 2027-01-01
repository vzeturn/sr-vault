//! What the vault tells about rotation, deleted secrets that are still asked for, and unusual reading.
use crate::*;

tags!(NoticeKind {
    DeletedRead,
    NewAddress,
    ManySecrets
});

dto!(
    /// Something that somebody should look at. Never holds a value.
    pub struct Notice {
        id: String,
        kind: NoticeKind,
        /// The person or machine that read, or tried to; one notice per caller and secret for a deleted one.
        who_id: String,
        who: String,
        who_kind: ActorKind,
        address: Option<String>,
        /// Only for a deleted secret.
        secret_id: Option<Id>,
        secret_name: Option<String>,
        /// Reads that were asked for; for many secrets, how many different ones when it was noticed.
        count: u64,
        first_at: TimeMs,
        last_at: TimeMs,
        seen_by: Option<String>,
        seen_at: Option<TimeMs>,
        note: Option<String>,
    }
);
dto!(
    pub struct NoticeSeen {
        note: String,
    }
);
dto!(
    /// Secrets that the caller may list, by how their value is changed. `overdue` is part of `automatic`.
    #[derive(Default)]
    pub struct RotationCounts {
        automatic: u64,
        manual: u64,
        overdue: u64,
        failed: u64,
    }
);
dto!(
    /// Who may read the numbers for a monitoring system.
    pub struct MetricsSettings {
        enabled: bool,
        /// Addresses or networks, at most 8.
        networks: Vec<String>,
        /// A token was made. The token itself is shown only when it is made.
        #[serde(default)]
        has_token: bool,
    }
);
secret_dto!(
    /// The new token, shown once.
    pub struct MetricsToken {
        token: String,
    }
);
shown!(MetricsToken);
