//! Resource policies of secrets. A policy only takes rights away: the grants of the vault stay the limit. Who is a
//! manager of the secret writes and reads it, because it names other machines.
use super::model::{self, arn, find, input};
use super::{AwsFail, Call, Done, ok};
use crate::state::App;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use sv_core::resource_policy::Policy;
use sv_core::{AuditEvent, Secret};
use sv_types::{Capability, Outcome};

/// One policy per secret, with the name of the default policy of AWS.
const DEFAULT: &str = "default";
const MALFORMED: &str = "MalformedPolicyDocumentException";
const UNKNOWN_MACHINE: &str = "A principal of the policy is not a machine of this vault.";
const WRONG_RESOURCE: &str = "A resource of the policy is not this secret.";
const PUBLIC: &str = "The policy gives access to everybody.";
const LOCK_OUT: &str = "The policy would keep its writer from changing it.";

/// The secret, for somebody who manages it.
fn managed(app: &App, call: &Call, secret_id: &str) -> Result<Secret, AwsFail> {
    let s = find(app, call, secret_id)?;
    if s.meta.allowed.contains(&Capability::Manage) {
        return Ok(s);
    }
    let event = AuditEvent::new("secret.policy", Outcome::Denied)
        .target(&s.meta.id, Some(&s.meta.name))
        .detail("why", "no_capability");
    app.refused(&call.ctx, event);
    Err(AwsFail::new("AccessDeniedException", "Not allowed."))
}

fn parse(text: &str) -> Result<Policy, AwsFail> {
    Policy::parse(text).map_err(|why| AwsFail::new(MALFORMED, why))
}

/// The id of every machine that the policy names, or nothing when a name is not a machine: a name with a slip
/// would protect nothing.
fn known_machines(app: &App, policy: &Policy) -> Result<Option<BTreeMap<String, String>>, AwsFail> {
    let mut named = policy.machines().peekable();
    if named.peek().is_none() {
        return Ok(Some(BTreeMap::new()));
    }
    let all = app
        .auth()?
        .machines
        .list()
        .map_err(crate::error::Fail::from)?;
    let pin = |n: &str| {
        let machine = all.iter().find(|m| m.name == n)?;
        Some((n.to_owned(), machine.id.to_string()))
    };
    Ok(named.map(pin).collect())
}

/// The end of the ARN that the resource of a policy is compared with.
fn resource(call: &Call, s: &Secret) -> String {
    let whole = arn(call, &s.meta.name, &s.meta.id);
    whole
        .split_once(":secret:")
        .map_or_else(String::new, |(_, end)| end.to_owned())
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Held<'a> {
    #[serde(rename = "ARN")]
    arn: String,
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_name: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_policy: Option<&'a str>,
}
fn held<'a>(
    call: &Call,
    s: &'a Secret,
    policy_name: Option<&'static str>,
    policy: Option<&'a str>,
) -> Done {
    ok(&Held {
        arn: arn(call, &s.meta.name, &s.meta.id),
        name: &s.meta.name,
        policy_name,
        resource_policy: policy,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Put {
    secret_id: String,
    resource_policy: String,
    block_public_policy: Option<bool>,
    policy_name: Option<String>,
}

fn other_name(policy_name: Option<&str>) -> bool {
    policy_name.is_some_and(|n| n != DEFAULT)
}

const NO_SUCH_POLICY: AwsFail = AwsFail::new("ResourceNotFoundException", "No such policy.");

pub fn put(app: &Arc<App>, call: &Call) -> Done {
    let i: Put = input(call)?;
    if other_name(i.policy_name.as_deref()) {
        return Err(AwsFail::parameter(
            "Only the default policy can be attached.",
        ));
    }
    let policy = parse(&i.resource_policy)?;
    let s = managed(app, call, &i.secret_id)?;
    if !policy.fits(&resource(call, &s)) {
        return Err(AwsFail::new(MALFORMED, WRONG_RESOURCE));
    }
    if i.block_public_policy == Some(true) && policy.public() {
        return Err(AwsFail::new("PublicPolicyException", PUBLIC));
    }
    let Some(machines) = known_machines(app, &policy)? else {
        return Err(AwsFail::new(MALFORMED, UNKNOWN_MACHINE));
    };
    app.vault
        .set_resource_policy(&call.ctx, &s.meta.id, Some(i.resource_policy), machines)?;
    held(call, &s, Some(DEFAULT), None)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Which {
    secret_id: String,
    policy_name: Option<String>,
}

pub fn get(app: &Arc<App>, call: &Call) -> Done {
    let i: Which = input(call)?;
    let s = managed(app, call, &i.secret_id)?;
    if other_name(i.policy_name.as_deref()) {
        return Err(NO_SUCH_POLICY);
    }
    let policy = app.vault.aws_meta(&call.ctx, &s.meta.id)?.policy;
    held(
        call,
        &s,
        policy.as_ref().map(|_| DEFAULT),
        policy.as_deref(),
    )
}

pub fn delete(app: &Arc<App>, call: &Call) -> Done {
    let i: Which = input(call)?;
    let s = find(app, call, &i.secret_id)?;
    if other_name(i.policy_name.as_deref()) {
        return Err(AwsFail::parameter(
            "Only the default policy can be deleted.",
        ));
    }
    app.vault
        .set_resource_policy(&call.ctx, &s.meta.id, None, BTreeMap::new())?;
    held(call, &s, Some(DEFAULT), None)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Validate {
    secret_id: Option<String>,
    resource_policy: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Finding {
    check_name: &'static str,
    error_message: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Verdict {
    policy_validation_passed: bool,
    validation_errors: Vec<Finding>,
}

/// What PutResourcePolicy would say, without storing anything. Names of machines are checked for a manager of the
/// secret only: else this would tell anybody which machines there are.
pub fn validate(app: &Arc<App>, call: &Call) -> Done {
    let i: Validate = input(call)?;
    let policy = parse(&i.resource_policy)?;
    let mut found = Vec::new();
    let mut find_one = |check_name, error_message| {
        found.push(Finding {
            check_name,
            error_message,
        });
    };
    if policy.public() {
        find_one("BlockPublicPolicy", PUBLIC);
    }
    if let Some(id) = &i.secret_id {
        let s = managed(app, call, id)?;
        if !policy.fits(&resource(call, &s)) {
            find_one("Resource", WRONG_RESOURCE);
        }
        if known_machines(app, &policy)?.is_none() {
            find_one("Principal", UNKNOWN_MACHINE);
        }
    }
    let me = &call.ctx.actor.display;
    if ["PutResourcePolicy", "DeleteResourcePolicy"]
        .iter()
        .any(|a| policy.could_deny(me, a))
    {
        find_one("LockOut", LOCK_OUT);
    }
    ok(&Verdict {
        policy_validation_passed: found.is_empty(),
        validation_errors: found,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct List {
    secret_id: String,
    max_results: Option<u32>,
    next_token: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Named {
    policy_name: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Names {
    resource_policies: Vec<Named>,
}

pub fn list(app: &Arc<App>, call: &Call) -> Done {
    let i: List = input(call)?;
    if i.max_results.is_some_and(|m| !(1..=100).contains(&m)) {
        return Err(AwsFail::parameter("MaxResults must be 1 to 100."));
    }
    if i.next_token.is_some() {
        return Err(model::BAD_TOKEN);
    }
    let s = managed(app, call, &i.secret_id)?;
    let policy = app.vault.aws_meta(&call.ctx, &s.meta.id)?.policy;
    let named = policy.map(|_| Named {
        policy_name: DEFAULT,
    });
    ok(&Names {
        resource_policies: named.into_iter().collect(),
    })
}
