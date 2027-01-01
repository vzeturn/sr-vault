//! A request for a right for a limited time. A second person decides, and the right ends by itself.
use crate::{Capability, Id, TimeMs};
use serde::{Deserialize, Serialize};

pub const MAX_ACCESS_HOURS: u32 = 720;

tags!(AccessState {
    Open,
    Approved,
    Refused,
    Withdrawn,
    Expired
});

/// POST /access-requests. An unknown field is refused: nobody asks for a system role.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRequestInput {
    pub folder: String,
    pub capabilities: Vec<Capability>,
    pub hours: u32,
    pub reason: String,
    /// The number of the change ticket. Empty: none.
    #[serde(default)]
    pub ticket: String,
}
/// POST /access-requests/{id}/decide. `hours` may only be shorter than asked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessDecision {
    pub approve: bool,
    #[serde(default)]
    pub hours: Option<u32>,
    #[serde(default)]
    pub note: String,
}
dto!(
    pub struct AccessRequest {
        id: Id,
        requester_id: Id,
        requester: String,
        folder: String,
        capabilities: Vec<Capability>,
        hours: u32,
        reason: String,
        ticket: String,
        requested_at: TimeMs,
        state: AccessState,
        decided_by: Option<String>,
        decided_at: Option<TimeMs>,
        note: String,
        /// The grant that the approval made, and when it ends.
        grant_id: Option<Id>,
        ends_at: Option<TimeMs>,
    }
);
dto!(
    /// GET and PUT /settings/access-requests
    pub struct AccessRequestSettings {
        ticket_required: bool,
    }
);
