//! What the environment allows and what follows from it (docs/readiness.md).
use crate::*;

tags!(ReadinessArea {
    Machine,
    Network,
    Time,
    Microsoft,
    Directory,
    Certificate,
    LogTarget,
    Backup,
    RotationServices,
    People
});
tags!(
    /// Never mixed: a browser speaks for its own network only, and never decides about security.
    ReadinessOrigin {
        Installer,
        Vault,
        Browser
    }
);
tags!(ReadinessRunState {
    Running,
    Finished,
    Stopped
});

dto!(
    pub struct ReadinessResult {
        /// Stable name of the check, for example "directory.ldaps".
        code: String,
        area: ReadinessArea,
        origin: ReadinessOrigin,
        /// Browser results: whose browser.
        reported_by: Option<String>,
        state: CheckState,
        /// Must be repaired before going live.
        blocking: bool,
        /// What was tested, with the address.
        tested: String,
        /// What it means.
        message: String,
        repair: Option<String>,
        command: Option<String>,
        checked_at: TimeMs,
        /// The state was another one before this time.
        changed_at: Option<TimeMs>,
        before: Option<CheckState>,
    }
);
dto!(
    pub struct Recommendation {
        id: String,
        area: ReadinessArea,
        title: String,
        /// Names the facts.
        reason: String,
        /// Codes of the results it follows from.
        facts: Vec<String>,
        /// What happens to somebody who chooses otherwise.
        consequence: Option<String>,
        /// The settings are like this already.
        in_use: bool,
        /// POST /readiness/apply can fill in settings.
        can_apply: bool,
    }
);
dto!(
    /// GET /readiness
    pub struct Readiness {
        results: Vec<ReadinessResult>,
        recommendations: Vec<Recommendation>,
        /// No blocking point is open or untested.
        may_go_live: bool,
        /// The run that is under way.
        run: Option<Id>,
        /// The addresses that a run may contact, "host:port", as the settings name them.
        entered: Vec<String>,
    }
);
dto!(
    /// POST /readiness/run. Answers `ReadinessRun`; one run at a time (409 with the running one).
    pub struct ReadinessRunRequest {
        /// Codes of the checks. Empty: all that need no target of their own.
        checks: Vec<String>,
        /// Addresses that the administrator saw and allowed, "host:port".
        #[serde(default)]
        targets: Vec<String>,
    }
);
dto!(
    /// GET /readiness/runs/{id}
    pub struct ReadinessRun {
        id: Id,
        state: ReadinessRunState,
        started_at: TimeMs,
        finished_at: Option<TimeMs>,
        done: u32,
        total: u32,
        /// Those that are finished.
        results: Vec<ReadinessResult>,
    }
);
dto!(
    pub struct BrowserResult {
        code: String,
        state: CheckState,
        /// Milliseconds, for example the difference of the clocks.
        measured: Option<i64>,
    }
);
dto!(
    /// POST /readiness/browser
    pub struct BrowserReport {
        results: Vec<BrowserResult>,
    }
);
dto!(
    /// POST /readiness/apply
    pub struct ReadinessApply {
        recommendation: String,
    }
);
dto!(
    /// Filled-in settings to look at. Nothing is saved: that is the usual PUT with its checks and approvals.
    pub struct ReadinessDraft {
        /// For example "/settings/sso".
        path: String,
        fields: BTreeMap<String, String>,
    }
);
