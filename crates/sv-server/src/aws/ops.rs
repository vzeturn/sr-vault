//! The operations on one secret.
use super::lifecycle;
use super::model::{self, Hidden, Shown, Tag, arn, find, input, seconds};
use super::{AwsFail, Call, Done, ok};
use crate::state::App;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use sv_core::{NewVersion, Opened, SecretRef, VersionRecord, VersionSelector};
use sv_types::{SecretInput, SecretKind, SecretMeta, Sensitivity};

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct Get {
    pub secret_id: String,
    pub version_id: Option<String>,
    pub version_stage: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Value<'a> {
    #[serde(rename = "ARN")]
    arn: String,
    name: &'a str,
    version_id: &'a str,
    #[serde(flatten)]
    value: Shown<'a>,
    version_stages: &'a [String],
    created_date: f64,
}
impl<'a> Value<'a> {
    pub fn new(call: &Call, o: &'a Opened) -> Self {
        Self {
            arn: arn(call, &o.name, &o.secret_id),
            name: &o.name,
            version_id: &o.version.token,
            value: Shown::new(&o.values),
            version_stages: &o.version.stages,
            created_date: seconds(o.version.created_at),
        }
    }
}

/// Opens one value; sv-core writes the record first.
pub fn open(app: &App, call: &Call, i: &Get) -> Result<Opened, AwsFail> {
    let mut on = model::target(app, call, &i.secret_id)?;
    // GetSecretValue itself is asked by sv-core, with the stages of the version that is read.
    if call.action != "GetSecretValue" {
        model::find_for(app, call, &i.secret_id, &["AWSCURRENT".to_owned()])?;
    }
    let version = match (&i.version_id, &i.version_stage) {
        (None, None) => VersionSelector::Current,
        (None, Some(s)) => VersionSelector::Stage(s.clone()),
        (Some(id), None) => VersionSelector::Token(id.clone()),
        (Some(id), Some(stage)) => {
            // Both must name the same version, before anything is opened.
            let s = app.vault.get_secret(&call.ctx, &on)?.meta;
            let all = app.vault.versions(&call.ctx, &s.id)?;
            let same = |v: &VersionRecord| v.token == *id && v.stages.contains(stage);
            on = SecretRef::Id(s.id);
            match all.iter().find(|v| same(v)) {
                Some(v) => VersionSelector::Number(v.version),
                None => {
                    return Err(AwsFail::request(
                        "VersionId and VersionStage name different versions.",
                    ));
                }
            }
        }
    };
    Ok(app.vault.read_for_app(&call.ctx, &on, &version)?)
}

pub fn get(app: &Arc<App>, call: &Call) -> Done {
    let found = open(app, call, &input(call)?)?;
    ok(&Value::new(call, &found))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct OnlyId {
    pub secret_id: String,
}

/// Labels of every version that has one.
type Stages = BTreeMap<String, Vec<String>>;

/// A secret without its value, for DescribeSecret and ListSecrets.
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Entry {
    #[serde(skip_serializing_if = "Option::is_none")]
    last_accessed_date: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rotation_rules: Option<lifecycle::Rules>,
    #[serde(rename = "ARN")]
    arn: String,
    name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    description: String,
    rotation_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_rotated_date: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_rotation_date: Option<f64>,
    last_changed_date: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    deleted_date: Option<f64>,
    tags: Vec<Tag>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version_ids_to_stages: Option<Stages>,
    /// The other name of the same list.
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_versions_to_stages: Option<Stages>,
    created_date: f64,
}
impl Entry {
    pub fn new(app: &App, call: &Call, s: &SecretMeta, in_list: bool) -> Result<Self, AwsFail> {
        let all = app.vault.versions(&call.ctx, &s.id)?;
        let labelled = all.into_iter().filter(|v| !v.stages.is_empty());
        let stages: Stages = labelled.map(|v| (v.token, v.stages)).collect();
        let (described, listed) = match in_list {
            true => (None, Some(stages)),
            false => (Some(stages), None),
        };
        let r = s.rotation.as_ref();
        let aws = app.vault.aws_meta(&call.ctx, &s.id)?;
        Ok(Self {
            last_accessed_date: aws.last_accessed.map(seconds),
            rotation_rules: r
                .and_then(|r| r.rules.clone())
                .map(lifecycle::Rules::from)
                .or(aws.rotation.map(lifecycle::Rules::from)),
            arn: arn(call, &s.name, &s.id),
            name: s.name.clone(),
            description: s.description.clone(),
            rotation_enabled: r.is_some_and(|r| !r.paused),
            last_rotated_date: r.and_then(|r| r.last_success).map(seconds),
            next_rotation_date: r.and_then(|r| r.next_run).map(seconds),
            last_changed_date: seconds(s.updated_at),
            deleted_date: s.deleted_at.map(seconds),
            tags: model::tag_list(s),
            version_ids_to_stages: described,
            secret_versions_to_stages: listed,
            created_date: seconds(s.created_at),
        })
    }
}

pub fn describe(app: &Arc<App>, call: &Call) -> Done {
    let i: OnlyId = input(call)?;
    let s = find(app, call, &i.secret_id)?.meta;
    ok(&Entry::new(app, call, &s, false)?)
}

/// The answer of every change.
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Changed<'a> {
    #[serde(rename = "ARN")]
    arn: String,
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version_stages: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deletion_date: Option<f64>,
}
impl<'a> Changed<'a> {
    pub fn new(call: &Call, s: &'a SecretMeta) -> Self {
        Self {
            arn: arn(call, &s.name, &s.id),
            name: &s.name,
            version_id: None,
            version_stages: None,
            deletion_date: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Create {
    name: String,
    client_request_token: Option<String>,
    description: Option<String>,
    secret_string: Option<Hidden>,
    secret_binary: Option<Hidden>,
    #[serde(default)]
    tags: Vec<Tag>,
    kms_key_id: Option<String>,
}

/// AWS says something else when the name belongs to a secret that waits for its removal.
fn taken(app: &App, call: &Call, name: String, e: sv_core::Error) -> AwsFail {
    let of = |name| app.vault.get_secret(&call.ctx, &SecretRef::Name(name));
    if e == sv_core::Error::Conflict("the name is taken")
        && of(name).is_ok_and(|s| s.meta.deleted_at.is_some())
    {
        return AwsFail::request("A secret with this name is scheduled for deletion.");
    }
    e.into()
}

pub fn create(app: &Arc<App>, call: &Call) -> Done {
    let i: Create = input(call)?;
    model::version_id(i.client_request_token.as_deref())?;
    model::kms_key(call, i.kms_key_id.as_deref())?;
    let values = model::values(i.secret_string, i.secret_binary)?;
    let has = |f: &str| values.as_ref().is_some_and(|v| v.get(f).is_some());
    let kind = match has("username") && has("password") {
        true => SecretKind::Login,
        false => SecretKind::KeyValue,
    };
    let new = SecretInput {
        name: i.name,
        kind,
        sensitivity: Sensitivity::Normal,
        description: i.description.unwrap_or_default(),
        tags: model::tags(i.tags)?,
        expires_at: None,
        require_reason: false,
        require_approval: false,
        values: None,
    };
    let name = new.name.clone();
    let made = app
        .vault
        .create_secret_exact(&call.ctx, new, values, i.client_request_token);
    let s = made.map_err(|e| taken(app, call, name, e))?.meta;
    let all = app.vault.versions(&call.ctx, &s.id)?;
    let mut out = Changed::new(call, &s);
    out.version_id = all.first().map(|v| v.token.as_str());
    ok(&out)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Put {
    secret_id: String,
    client_request_token: Option<String>,
    secret_string: Option<Hidden>,
    secret_binary: Option<Hidden>,
    #[serde(default)]
    version_stages: Vec<String>,
    /// For rotation by another account at AWS. There is no such account here.
    rotation_token: Option<String>,
}

pub fn put(app: &Arc<App>, call: &Call) -> Done {
    let i: Put = input(call)?;
    model::version_id(i.client_request_token.as_deref())?;
    if i.rotation_token
        .is_some_and(|t| !(36..=256).contains(&t.len()))
    {
        return Err(AwsFail::parameter(
            "RotationToken must have 36 to 256 characters.",
        ));
    }
    let values = model::values(i.secret_string, i.secret_binary)?
        .ok_or(AwsFail::parameter("Give SecretString or SecretBinary."))?;
    let s = find(app, call, &i.secret_id)?.meta;
    let new = NewVersion {
        values,
        stages: i.version_stages,
        token: i.client_request_token,
    };
    let made = app.vault.put_version(&call.ctx, &s.id, new, None)?;
    let mut out = Changed::new(call, &s);
    out.version_id = Some(&made.token);
    out.version_stages = Some(&made.stages);
    ok(&out)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Update {
    secret_id: String,
    client_request_token: Option<String>,
    description: Option<String>,
    secret_string: Option<Hidden>,
    secret_binary: Option<Hidden>,
    kms_key_id: Option<String>,
}

/// Two steps with a record each. An SDK that has to repeat the request does both again, with the same result.
pub fn update(app: &Arc<App>, call: &Call) -> Done {
    let i: Update = input(call)?;
    model::version_id(i.client_request_token.as_deref())?;
    model::kms_key(call, i.kms_key_id.as_deref())?;
    let values = model::values(i.secret_string, i.secret_binary)?;
    let old = find(app, call, &i.secret_id)?;
    let s = old.meta;
    // Also without any change the right is checked and a record is written.
    if i.description.is_some() || values.is_none() {
        let mut new = unchanged(&s);
        if let Some(d) = i.description {
            new.description = d;
        }
        app.vault
            .update_secret(&call.ctx, &s.id, new, Some(old.revision))?;
    }
    let made = values
        .map(|values| {
            let new = NewVersion {
                values,
                stages: Vec::new(),
                token: i.client_request_token,
            };
            app.vault.put_version(&call.ctx, &s.id, new, None)
        })
        .transpose()?;
    let mut out = Changed::new(call, &s);
    out.version_id = made.as_ref().map(|v| v.token.as_str());
    ok(&out)
}

/// The metadata as it is, for an edit of one part of it. The values stay.
pub fn unchanged(s: &SecretMeta) -> SecretInput {
    SecretInput {
        name: s.name.clone(),
        kind: s.kind,
        sensitivity: s.sensitivity,
        description: s.description.clone(),
        tags: s.tags.clone(),
        expires_at: s.expires_at,
        require_reason: s.require_reason,
        require_approval: s.require_approval,
        values: None,
    }
}
