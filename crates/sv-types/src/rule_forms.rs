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

/// Why a form writes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAdded {
    /// The rule says nothing, or the old text cannot be read and stays as it is.
    Unfit,
    /// A rule for another label is there: two of them would refuse every version.
    Twice,
}

/// The text with the rule added. A form of a kind that is there already does not add a second statement, because
/// the two together would refuse what each of them lets through: names of machines and networks join the one
/// that is there.
pub fn add_rule(old: Option<&str>, rule: &RuleForm) -> Result<String, NotAdded> {
    let added = statement(rule).ok_or(NotAdded::Unfit)?;
    let (mut policy, mut statements) = old_statements(old).ok_or(NotAdded::Unfit)?;
    let joined = join(&mut statements, &added, rule)?;
    if !joined {
        statements.push(added);
    }
    let root = policy.as_object_mut().ok_or(NotAdded::Unfit)?;
    root.insert("Statement".into(), Value::Array(statements));
    serde_json::to_string_pretty(&policy).map_err(|_| NotAdded::Unfit)
}

fn old_statements(old: Option<&str>) -> Option<(Value, Vec<Value>)> {
    let mut policy = match old {
        None => json!({ "Version": "2012-10-17", "Statement": [] }),
        Some(text) => serde_json::from_str::<Value>(text).ok()?,
    };
    let root = policy.as_object_mut()?;
    let statements = match root.remove("Statement") {
        Some(Value::Array(list)) => list,
        Some(one @ Value::Object(_)) => vec![one],
        _ => return None,
    };
    Some((policy, statements))
}

/// True: the names of the form are now in the statements of its kind that were there.
fn join(statements: &mut [Value], added: &Value, rule: &RuleForm) -> Result<bool, NotAdded> {
    let path: &[&str] = match rule {
        RuleForm::OnlyMachines(_) => &["NotPrincipal", "AWS"],
        RuleForm::OnlyNetworks(_) => &["Condition", "NotIpAddress", "aws:SourceIp"],
        RuleForm::OnlyLabel(_) => &[
            "Condition",
            "StringNotEquals",
            "secretsmanager:VersionStage",
        ],
        // Two of these refuse two tags; neither takes back what the other lets through.
        RuleForm::NotTag(..) => return Ok(false),
    };
    let new = list_at(added, path);
    let mut found = false;
    for statement in statements {
        if !same_kind(statement, added, path) {
            continue;
        }
        found = true;
        let mut names = list_at(statement, path);
        if matches!(rule, RuleForm::OnlyLabel(_)) {
            if names != new {
                return Err(NotAdded::Twice);
            }
            continue;
        }
        let more: Vec<_> = new.iter().filter(|n| !names.contains(n)).cloned().collect();
        names.extend(more);
        if let Some(at) = at_mut(statement, path) {
            *at = Value::Array(names);
        }
    }
    Ok(found)
}

/// The two differ in the names only (and in the `Sid`). One text may be written as a list of one.
fn same_kind(old: &Value, added: &Value, path: &[&str]) -> bool {
    let plain = |value: &Value| {
        let mut value = value.clone();
        if let Some(names) = at_mut(&mut value, path) {
            *names = Value::Null;
        } else {
            return None;
        }
        let all = value.as_object_mut()?;
        all.remove("Sid");
        for key in ["Action", "Resource"] {
            if let Some(one) = all.get_mut(key)
                && let Some([only]) = one.as_array().map(Vec::as_slice)
            {
                *one = only.clone();
            }
        }
        if all.get("Principal") == Some(&json!({ "AWS": "*" })) {
            all.insert("Principal".into(), json!("*"));
        }
        Some(value)
    };
    plain(old).is_some_and(|old| Some(old) == plain(added))
}

fn at_mut<'a>(value: &'a mut Value, path: &[&str]) -> Option<&'a mut Value> {
    path.iter()
        .try_fold(value, |value, key| value.get_mut(*key))
}

fn list_at(statement: &Value, path: &[&str]) -> Vec<Value> {
    match path
        .iter()
        .try_fold(statement, |value, key| value.get(*key))
    {
        Some(Value::Array(list)) => list.clone(),
        Some(one) => vec![one.clone()],
        None => Vec::new(),
    }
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
