//! The regular check of the directory. The work is in [`crate::directory_check`].
use super::{Access, Route};
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::state::App;
use crate::{config_changes, directory_check, setup};
use axum::response::Response;
use std::sync::Arc;
use sv_types::SystemRole;
use sv_types::outside::GroupSettings;

const KEEPERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Admin]);
const READERS: Access = Access::Roles(&[
    SystemRole::Owner,
    SystemRole::Admin,
    SystemRole::Operator,
    SystemRole::Auditor,
]);
const OWNER: Access = Access::Roles(&[SystemRole::Owner]);

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/directory-check", READERS, |app, _| {
        ok(&directory_check::status(app)?)
    }),
    Route::put(
        "/api/v1/directory-check",
        OWNER,
        "settings.directory_check",
        put,
    )
    .step_up(),
    Route::post("/api/v1/directory-check", KEEPERS, "directory.check", now)
        .slow()
        .step_up(),
];

fn put(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let new: GroupSettings = req.json()?;
    let held = directory_check::save(app, &req.ctx, new, |c| config_changes::prepare(app, req, c))?;
    if let Some(held) = held {
        return Ok(held);
    }
    ok(&directory_check::status(app)?)
}

fn now(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    ok(&setup::wait(directory_check::check(app))?)
}
