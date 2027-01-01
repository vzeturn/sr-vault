//! The usual rules for machines, written as statements of a resource policy. The console makes the text; whether
//! it is accepted is decided by the vault, which checks it like any other text.
use serde_json::{Value, json};

/// The common cases of a rule. Each of them only refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleForm {
    /// Every other machine is refused, also one that is made later.
    OnlyMachines(Vec<String>),
    OnlyNetworks(Vec<String>),
    OnlyLabel(String),
    NotTag(String, String),
}

/// The text with the rule added. None: the rule says nothing, or the old text cannot be read and stays as it is.
pub fn add_rule(old: Option<&str>, rule: &RuleForm) -> Option<String> {
    let added = statement(rule)?;
    let mut policy = match old {
        None => json!({ "Version": "2012-10-17", "Statement": [] }),
        Some(text) => serde_json::from_str::<Value>(text).ok()?,
    };
    let root = policy.as_object_mut()?;
    let mut statements = match root.remove("Statement") {
        Some(Value::Array(list)) => list,
        Some(one @ Value::Object(_)) => vec![one],
        _ => return None,
    };
    statements.push(added);
    root.insert("Statement".into(), Value::Array(statements));
    serde_json::to_string_pretty(&policy).ok()
}

fn statement(rule: &RuleForm) -> Option<Value> {
    let said = |list: &[&String]| {
        (!list.is_empty() && list.iter().all(|v| !v.trim().is_empty())).then_some(())
    };
    let (who, condition) = match rule {
        RuleForm::OnlyMachines(names) => {
            said(&names.iter().collect::<Vec<_>>())?;
            let users: Vec<String> = names
                .iter()
                .map(|n| format!("arn:aws:iam::000000000000:user/{n}"))
                .collect();
            (("NotPrincipal", json!({ "AWS": users })), None)
        }
        RuleForm::OnlyNetworks(nets) => {
            said(&nets.iter().collect::<Vec<_>>())?;
            let condition = json!({ "NotIpAddress": { "aws:SourceIp": nets } });
            (("Principal", json!("*")), Some(condition))
        }
        RuleForm::OnlyLabel(label) => {
            said(&[label])?;
            let condition = json!({ "StringNotEquals": { "secretsmanager:VersionStage": label } });
            (("Principal", json!("*")), Some(condition))
        }
        RuleForm::NotTag(key, value) => {
            said(&[key, value])?;
            let mut keys = serde_json::Map::new();
            keys.insert(format!("secretsmanager:ResourceTag/{key}"), json!(value));
            (
                ("Principal", json!("*")),
                Some(json!({ "StringEquals": keys })),
            )
        }
    };
    let mut all = serde_json::Map::new();
    all.insert("Effect".into(), json!("Deny"));
    all.insert(who.0.into(), who.1);
    all.insert("Action".into(), json!("secretsmanager:GetSecretValue"));
    all.insert("Resource".into(), json!("*"));
    if let Some(condition) = condition {
        all.insert("Condition".into(), condition);
    }
    Some(Value::Object(all))
}
