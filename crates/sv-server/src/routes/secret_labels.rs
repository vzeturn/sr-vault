//! Labels on the versions of a secret, and the filter of the list by tag and by description.
use super::secrets::{demand, meta, tagged};
use super::{Access, Route, secret_rules};
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::state::App;
use axum::response::Response;
use serde::Deserialize;
use std::sync::Arc;
use sv_types::{Capability, SecretMeta};

const CHECKED: Access = Access::Person("sv-core checks the grants of the person");
const ACTION: &str = "secret.change_stages";

pub static ROUTES: &[Route] = &[
    Route::post(
        "/api/v1/secrets/{id}/versions/{version}/current",
        CHECKED,
        ACTION,
        current,
    ),
    Route::post(
        "/api/v1/secrets/{id}/versions/{version}/labels",
        CHECKED,
        ACTION,
        label,
    )
    .json(super::SMALL),
];

/// "tag" is a key, or "key=value". Every word of "words" is in the description. Case does not count.
pub(super) fn narrow(req: &Req, items: &mut Vec<SecretMeta>) {
    let lower = |name| req.query(name).map(|t| t.to_lowercase());
    if let Some(tag) = lower("tag") {
        let (key, value) = match tag.split_once('=') {
            Some((k, v)) => (k.trim(), Some(v.trim())),
            None => (tag.trim(), None),
        };
        items.retain(|s| {
            s.tags.iter().any(|(k, v)| {
                k.to_lowercase() == key && value.is_none_or(|want| v.to_lowercase() == want)
            })
        });
    }
    if let Some(words) = lower("words") {
        items.retain(|s| {
            let text = s.description.to_lowercase();
            words.split_whitespace().all(|w| text.contains(w))
        });
    }
}

fn version(req: &Req) -> Result<u32, Fail> {
    req.param("version").parse().map_err(|_| Fail::invalid())
}

fn change(app: &App, req: &Req, on: &SecretMeta, stage: &str, put: bool) -> Result<Response, Fail> {
    // Without the revision that the screen showed, a person would change what they have not seen.
    let seen = req.expected()?.ok_or_else(Fail::invalid)?;
    let s = app
        .vault
        .console_stage(&req.ctx, &on.id, version(req)?, stage, put, Some(seen))
        .map_err(secret_rules::changed)?;
    tagged(ok(&s.meta)?, &s.revision.to_string())
}

/// The programs get this version from now on, so the second factor is asked every time.
fn current(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let old = meta(app, req)?;
    demand(app, req, &old, Capability::Write, ACTION)?;
    req.need_step_up(app, ACTION, &old)?;
    change(app, req, &old, sv_core::STAGE_CURRENT, true)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Label {
    label: String,
    on: bool,
}

fn label(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: Label = req.json()?;
    // AWSCURRENT has a route of its own.
    if input.label.to_ascii_uppercase().starts_with("AWS") {
        return Err(Fail::invalid());
    }
    let old = meta(app, req)?;
    demand(app, req, &old, Capability::Write, ACTION)?;
    change(app, req, &old, &input.label, input.on)
}
