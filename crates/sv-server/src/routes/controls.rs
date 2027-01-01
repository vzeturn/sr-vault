//! Evidence of the controls: the chain check, the drills and how long audit records are kept. The work is in
//! [`crate::controls`], [`crate::drill`] and [`crate::retention`].
use super::settings::save;
use super::system::share_set;
use super::{Access, Route};
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::state::App;
use crate::{controls, drill, retention, separation};
use axum::response::Response;
use std::sync::Arc;
use sv_types::{DrillSettings, Retention, SystemRole};

const READERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Auditor]);
const OWNER: Access = Access::Roles(&[SystemRole::Owner]);

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/audit/check", READERS, |app, _| {
        ok(&controls::state(app))
    }),
    Route::get("/api/v1/separation", READERS, |app, req| {
        ok(&separation::table(app, &req.ctx)?)
    }),
    Route::get("/api/v1/drills", READERS, |app, _| ok(&drill::list(app)?)),
    Route::post("/api/v1/drills", OWNER, "backup.restore_share", start)
        .slow()
        .step_up(),
    Route::put(
        "/api/v1/settings/drill",
        OWNER,
        super::settings::CHANGE,
        put_drill,
    )
    .step_up(),
    Route::get("/api/v1/settings/audit", READERS, |app, _| {
        ok(&retention::kept(app)?)
    }),
    Route::put(
        "/api/v1/settings/audit",
        OWNER,
        super::settings::CHANGE,
        put_retention,
    )
    .step_up(),
];

/// The shares follow at `/api/v1/restore/shares`, as for a restore.
fn start(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let (set, _) = share_set(req)?;
    let set = set.session_id.as_deref().unwrap_or_default();
    ok(&drill::start(app, &req.ctx, set)?)
}

fn put_drill(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let new: DrillSettings = req.json()?;
    if !drill::EVERY.contains(&new.every_days) {
        return Err(Fail::invalid_because(
            "A drill every 30, 90 or 180 days, or off.",
        ));
    }
    let _one = app.changes();
    if let Some(held) = save(app, req, drill::SETTING, &drill::schedule(app)?, &new)? {
        return Ok(held);
    }
    ok(&new)
}

fn put_retention(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let new: Retention = req.json()?;
    if !(retention::MIN_DAYS..=retention::MAX_DAYS).contains(&new.days) {
        return Err(Fail::invalid_because(
            "Audit records are kept online for 400 to 3650 days.",
        ));
    }
    let _one = app.changes();
    if let Some(held) = save(app, req, retention::SETTING, &retention::kept(app)?, &new)? {
        return Ok(held);
    }
    ok(&new)
}
