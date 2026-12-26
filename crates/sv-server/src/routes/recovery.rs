//! What a recovery has switched off: the owner looks at it and confirms or removes it, many rows with one call.
use super::{Access, NORMAL, Route};
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::recovery::{self, Decision, MOST_IDS};
use crate::state::App;
use axum::response::Response;
use std::sync::Arc;
use sv_types::SystemRole;
use sv_types::recovery::{OffIds, OffList};

const OWNER: Access = Access::Roles(&[SystemRole::Owner]);

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/recovery/unproven", OWNER, list),
    Route::post(
        "/api/v1/recovery/confirm",
        OWNER,
        "recovery.confirm",
        confirm,
    )
    .json(NORMAL)
    .step_up(),
    Route::post("/api/v1/recovery/remove", OWNER, "recovery.remove", remove)
        .json(NORMAL)
        .step_up(),
];

fn list(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    ok(&OffList {
        items: recovery::list(app, &req.ctx)?,
        most_ids: MOST_IDS as u32,
    })
}

fn confirm(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    decide(app, req, Decision::Confirm)
}

fn remove(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    decide(app, req, Decision::Remove)
}

fn decide(app: &App, req: &Req, decision: Decision) -> Result<Response, Fail> {
    let OffIds { ids } = req.json()?;
    ok(&recovery::decide(app, &req.ctx, &ids, decision)?)
}
