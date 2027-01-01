//! The changes of the settings: what was before and after, and what waits for a second person. No secret is in here:
//! a secret field is only "none", "set" or "changed".
use crate::{Id, TimeMs};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

dto!(
    /// GET /config-changes. Each field of `before` and `after` is its value as JSON text.
    pub struct ConfigChange {
        id: Id,
        what: String,
        who_id: Id,
        who: String,
        approved_by: Option<String>,
        at: TimeMs,
        before: BTreeMap<String, String>,
        after: BTreeMap<String, String>,
        ticket: String,
        reason: String,
    }
);
/// POST /config-changes/waiting/{id}/decide
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigDecision {
    pub approve: bool,
}
dto!(
    /// GET and PUT /settings/second-person
    pub struct SecondPerson {
        required: bool,
    }
);
