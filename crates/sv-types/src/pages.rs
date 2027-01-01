//! The rules for machines on one secret, and who has a right on it.
use crate::{Capability, SubjectKind, SystemRole, TimeMs};
use serde::{Deserialize, Serialize};

/// One test of a statement. `kind` is "network", "label", "tag" or "date".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCondition {
    pub kind: String,
    /// The key of a tag, or how a date is compared.
    pub key: Option<String>,
    pub not: bool,
    /// The values are patterns with `*` and `?`.
    pub like: bool,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleStatement {
    pub deny: bool,
    pub everybody: bool,
    /// The statement is for every machine that is not named.
    pub except: bool,
    pub machines: Vec<String>,
    pub actions: Vec<String>,
    pub conditions: Vec<RuleCondition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rules {
    pub policy: Option<String>,
    pub statements: Vec<RuleStatement>,
    /// False: the stored text cannot be read, and then every machine is refused.
    pub readable: bool,
    /// The names of all machines, for the form.
    pub machines: Vec<String>,
    /// The revision of the secret that was read. A change names it.
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesInput {
    pub policy: String,
    /// The revision that the writer has read. Needed to save, not to check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<u64>,
}

/// Why a text would be refused, and where.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleFinding {
    pub message: String,
    /// Counted from 1.
    pub statement: Option<u32>,
    pub line: Option<u32>,
    pub column: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCheck {
    pub findings: Vec<RuleFinding>,
    /// What the text says, when nothing is found.
    pub statements: Vec<RuleStatement>,
}

/// One grant that gives a holder something on the secret.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ground {
    pub folder: String,
    pub subject_kind: SubjectKind,
    pub subject_display: String,
    pub capabilities: Vec<Capability>,
    pub system_role: Option<SystemRole>,
    pub expires_at: Option<TimeMs>,
}

/// An operation that the rules for machines keep from a machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Taken {
    /// Name of the AWS operation.
    pub action: String,
    /// False: only under the conditions of the rules.
    pub always: bool,
}

/// A person, a machine or a group with a right on the secret.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Holder {
    pub kind: SubjectKind,
    pub subject: String,
    pub display: String,
    pub capabilities: Vec<Capability>,
    pub grants: Vec<Ground>,
    pub taken: Vec<Taken>,
    /// The groups of this account are not known, so a grant to a group may reach it too.
    pub groups_unknown: bool,
    /// A machine that is switched off cannot sign in.
    pub off: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WhoMay {
    pub name: String,
    pub rows: Vec<Holder>,
}
