//! Labels on a secret and on its versions: tags and version stages.
use super::model::{self, Tag, find, find_for, input};
use super::ops::{self, Changed};
use super::{AwsFail, Call, Done, ok};
use crate::state::App;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use sv_core::StageChange;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Stage {
    secret_id: String,
    version_stage: String,
    move_to_version_id: Option<String>,
    remove_from_version_id: Option<String>,
}

/// UpdateSecretVersionStage. The label moves only from where the caller says it is.
pub fn stage(app: &Arc<App>, call: &Call) -> Done {
    const MISSING: AwsFail = AwsFail::new(
        "ResourceNotFoundException",
        "Secrets Manager can't find the specified secret version.",
    );
    let i: Stage = input(call)?;
    if !(1..=256).contains(&i.version_stage.len()) {
        return Err(AwsFail::parameter(
            "VersionStage must have 1 to 256 characters.",
        ));
    }
    for id in [&i.move_to_version_id, &i.remove_from_version_id] {
        model::version_id(id.as_deref())?;
    }
    let stages = std::slice::from_ref(&i.version_stage);
    let s = find_for(app, call, &i.secret_id, stages)?;
    let all = app.vault.versions(&call.ctx, &s.meta.id)?;
    let holder = all.iter().find(|v| v.stages.contains(&i.version_stage));
    let number = |token: &String| {
        all.iter()
            .find(|v| v.token == *token)
            .map(|v| v.version)
            .ok_or(MISSING)
    };
    let to = i.move_to_version_id.as_ref().map(number).transpose()?;
    let from = i.remove_from_version_id.as_ref().map(number).transpose()?;
    let held = holder.map(|v| v.version);
    if from.is_some() && from != held {
        return Err(AwsFail::parameter(
            "RemoveFromVersionId does not have this label.",
        ));
    }
    match (to, from) {
        (None, None) => {
            return Err(AwsFail::parameter(
                "Give MoveToVersionId or RemoveFromVersionId.",
            ));
        }
        (None, Some(_)) if i.version_stage == "AWSCURRENT" => {
            return Err(AwsFail::parameter("AWSCURRENT can only be moved."));
        }
        (Some(to), None) if held.is_some_and(|h| h != to) => {
            return Err(AwsFail::parameter(
                "The label is on another version: name it in RemoveFromVersionId.",
            ));
        }
        _ => {}
    }
    let change = StageChange {
        stage: i.version_stage.clone(),
        to,
    };
    // The revision of the first look: of two requests at once one is refused.
    app.vault
        .change_stages(&call.ctx, &s.meta.id, &[change], Some(s.revision))?;
    ok(&Changed::new(call, &s.meta))
}

/// An answer without members.
fn nothing() -> Done {
    ok(&BTreeMap::<&str, &str>::new())
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct TagResource {
    secret_id: String,
    tags: Vec<Tag>,
}

pub fn tag(app: &Arc<App>, call: &Call) -> Done {
    let i: TagResource = input(call)?;
    if i.tags.is_empty() {
        return Err(AwsFail::parameter("Give at least one tag."));
    }
    let added = model::tags(i.tags)?;
    retag(app, call, &i.secret_id, |tags| tags.extend(added))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct UntagResource {
    secret_id: String,
    tag_keys: Vec<String>,
}

pub fn untag(app: &Arc<App>, call: &Call) -> Done {
    let i: UntagResource = input(call)?;
    if i.tag_keys.is_empty() || i.tag_keys.iter().any(|k| k.starts_with("aws:")) {
        return Err(AwsFail::parameter(
            "Give tag keys that do not start with aws:.",
        ));
    }
    retag(app, call, &i.secret_id, |tags| {
        tags.retain(|k, _| !i.tag_keys.contains(k));
    })
}

fn retag(
    app: &App,
    call: &Call,
    secret_id: &str,
    change: impl FnOnce(&mut BTreeMap<String, String>),
) -> Done {
    let s = find(app, call, secret_id)?;
    let mut new = ops::unchanged(&s.meta);
    change(&mut new.tags);
    app.vault
        .update_secret(&call.ctx, &s.meta.id, new, Some(s.revision))?;
    nothing()
}
