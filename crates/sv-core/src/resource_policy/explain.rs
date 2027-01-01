//! The same policy for a person: what each statement says, and where a text is wrong.
use super::{ACTIONS, Condition, DateOp, Json, Key, Policy, statement};
use sv_types::{RuleCondition, RuleFinding, RuleStatement, TimeMs};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// The refusals that name only the part of the text.
const PARTS: [&str; 7] = [
    "the policy",
    "a statement",
    "Condition",
    "a condition",
    "Principal",
    "Action",
    "Resource",
];

impl Policy {
    /// What the statements say, in their order.
    pub fn statements(&self) -> Vec<RuleStatement> {
        let action = |a: &String| {
            let known = ACTIONS.iter().find(|k| k.eq_ignore_ascii_case(a));
            known.map_or_else(|| a.clone(), |k| (*k).to_owned())
        };
        self.0
            .iter()
            .map(|s| RuleStatement {
                deny: s.deny,
                everybody: s.everybody,
                except: s.except,
                machines: s.machines.iter().filter(|m| *m != "*").cloned().collect(),
                actions: s.actions.iter().map(action).collect(),
                conditions: s.conditions.iter().map(condition).collect(),
            })
            .collect()
    }

    /// Nothing when the text is accepted.
    pub fn finding(text: &str) -> Option<RuleFinding> {
        let why = Self::parse(text).err()?;
        // The reader of a text is also told what is wrong with a part, not only its name.
        let message = if PARTS.contains(&why) {
            format!("{why} is empty or of the wrong form")
        } else {
            why.to_owned()
        };
        let mut found = RuleFinding {
            message,
            statement: None,
            line: None,
            column: None,
        };
        if text.len() > super::MAX_POLICY {
            return Some(found);
        }
        match serde_json::from_str::<Json>(text) {
            Err(e) => {
                found.line = u32::try_from(e.line()).ok();
                found.column = u32::try_from(e.column()).ok();
            }
            Ok(Json::Object(root)) => {
                let wrong = match root.get("Statement") {
                    Some(Json::List(l)) => l.iter().position(|s| statement(s).is_err()),
                    Some(one) => statement(one).is_err().then_some(0),
                    None => None,
                };
                found.statement = wrong.and_then(|at| u32::try_from(at + 1).ok());
            }
            Ok(_) => {}
        }
        Some(found)
    }
}

fn condition(c: &Condition) -> RuleCondition {
    let (kind, key, not, like, values) = match c {
        Condition::Ip { not, nets } => {
            let nets = nets.iter().map(|(a, bits)| format!("{a}/{bits}"));
            ("network", None, *not, false, nets.collect())
        }
        Condition::Text {
            key,
            not,
            like,
            values,
        } => {
            let (kind, key) = match key {
                Key::Stage => ("label", None),
                Key::Tag(tag) => ("tag", Some(tag.clone())),
            };
            (kind, key, *not, *like, values.clone())
        }
        Condition::Date { op, values } => {
            let (how, not) = match op {
                DateOp::Is => ("at", false),
                DateOp::IsNot => ("at", true),
                DateOp::Before => ("before", false),
                DateOp::UpTo => ("until", false),
                DateOp::After => ("after", false),
                DateOp::From => ("from", false),
            };
            let values = values.iter().map(|v| date(*v)).collect();
            ("date", Some(how.to_owned()), not, false, values)
        }
    };
    RuleCondition {
        kind: kind.to_owned(),
        key,
        not,
        like,
        values,
    }
}

fn date(ms: TimeMs) -> String {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_default()
}
