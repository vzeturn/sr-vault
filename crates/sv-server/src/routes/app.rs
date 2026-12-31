//! The one call that an application needs: its secret, by name.
use super::secrets::{fields, tagged};
use super::{Access, Route};
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::limits::Pool;
use crate::state::App;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use std::sync::Arc;
use sv_core::{SecretRef, SecretValues, VersionSelector};
use sv_types::Capability;

pub static ROUTES: &[Route] = &[Route::get(
    "/api/v1/app/secrets/{*name}",
    Access::Machine("sv-core checks the grants of the machine"),
    read,
)
.pool(Pool::Machine)
.record("secret.use")];

/// Like `sv_types::AppSecret`.
#[derive(Serialize)]
struct Shown<'a> {
    name: &'a str,
    version: u32,
    #[serde(serialize_with = "fields")]
    values: &'a SecretValues,
}

/// "?stage=" asks for another label than the current one. With If-None-Match and the ETag of the last answer an
/// application can ask often: as long as nothing changed no value is opened, and nothing is recorded.
fn read(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let target = SecretRef::Name(req.param("name").to_owned());
    let stage = req.query("stage");
    if let Some(seen) = req.header("if-none-match") {
        let s = app.vault.get_secret(&req.ctx, &target)?.meta;
        if s.allowed.contains(&Capability::Use) && s.deleted_at.is_none() {
            let wanted = stage.as_deref().unwrap_or("AWSCURRENT");
            let all = app.vault.versions(&req.ctx, &s.id)?;
            let now = all.iter().find(|v| v.stages.iter().any(|l| l == wanted));
            let tag = now.map(|v| (format!("{}-{}", s.id, v.version), &v.stages));
            if let Some((tag, stages)) = tag
                && seen.split(',').any(|t| {
                    let t = t.trim();
                    t.strip_prefix("W/").unwrap_or(t).trim_matches('"') == tag
                })
            {
                // A resource policy refuses this answer too.
                let action = "GetSecretValue";
                app.vault.check_policy(&req.ctx, &s.id, action, stages)?;
                return tagged(StatusCode::NOT_MODIFIED.into_response(), &tag);
            }
        }
    }
    let version = stage.map_or(VersionSelector::Current, VersionSelector::Stage);
    let found = app.vault.read_for_app(&req.ctx, &target, &version)?;
    let res = ok(&Shown {
        name: &found.name,
        version: found.version.version,
        values: &found.values,
    })?;
    tagged(
        res,
        &format!("{}-{}", found.secret_id, found.version.version),
    )
}
