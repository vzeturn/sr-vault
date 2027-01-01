//! Backups and the restore (docs/tests/sv-server.md, K). The work is in [`crate::backup`],
//! [`crate::schedule`] and [`crate::restore`].
use super::settings::{CHANGE, save};
use super::system::{share_set, with_set};
use super::{Access, Route, SMALL};
use crate::backup;
use crate::dispatch::{Req, disk, ok};
use crate::error::Fail;
use crate::limits::Pool;
use crate::restore::{self, Origin, RESTORE, REVIEWED};
use crate::settings::BACKUP;
use crate::state::App;
use crate::temp::Kind;
use crate::wipe::FileBody;
use crate::{identity, schedule, setup};
use axum::body::Body;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;
use sv_core::AuditEvent;
use sv_types::{Outcome, SystemRole, admin::BackupSettings, admin::RestoreShareRequest};

const MAKERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Admin, SystemRole::Operator]);
const KEEPERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Admin]);
const READERS: Access = Access::Roles(&[
    SystemRole::Owner,
    SystemRole::Admin,
    SystemRole::Operator,
    SystemRole::Auditor,
]);
const OWNER: Access = Access::Roles(&[SystemRole::Owner]);
const MAX: u64 = 64 << 30;
/// Carries the setup code of a new machine, because the body is the file.
pub const CODE_HEADER: &str = "x-setup-code";

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/backups", READERS, list),
    Route::post("/api/v1/backup", MAKERS, "backup.finished", create)
        .slow()
        .step_up(),
    Route::get("/api/v1/backups/{id}/file", KEEPERS, file)
        .record("backup.download")
        .slow()
        .step_up(),
    Route::get("/api/v1/settings/backup", READERS, |app, _| {
        ok(&schedule::settings(app)?)
    }),
    Route::put("/api/v1/settings/backup", KEEPERS, CHANGE, put_settings).step_up(),
    Route::get(
        "/api/v1/restore",
        Access::Open("says how many shares this browser gave, never which"),
        state,
    )
    .in_setup()
    .pool(Pool::Open)
    .while_sealed(),
    Route::post("/api/v1/restore", OWNER, RESTORE, over)
        .restore(MAX)
        .step_up(),
    Route::delete("/api/v1/restore", OWNER, "backup.restore_cancel", cancel).step_up(),
    Route::post("/api/v1/restore/reviewed", OWNER, REVIEWED, reviewed).step_up(),
    Route::post(
        "/api/v1/restore/new",
        Access::Open("asks for the setup code before it takes the file"),
        RESTORE,
        fresh,
    )
    .in_setup()
    .pool(Pool::SignIn)
    .restore(MAX)
    .before(setup_code)
    .while_sealed(),
    Route::post(
        "/api/v1/restore/shares",
        Access::Open("asks for the shares of the backup"),
        "backup.restore_share",
        share,
    )
    .in_setup()
    .pool(Pool::SignIn)
    .json(SMALL)
    .slow()
    .while_sealed(),
];

fn list(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    ok(&backup::list(app).map_err(disk)?)
}

fn create(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    ok(&backup::create(app, &req.ctx, None)?)
}

fn put_settings(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let new: BackupSettings = req.json()?;
    schedule::check(&new)?;
    let _one = app.changes();
    if let Some(held) = save(app, req, BACKUP, &schedule::settings(app)?, &new)? {
        return Ok(held);
    }
    // With other settings it is worth another try.
    app.backups.set_failed(None);
    ok(&new)
}

fn file(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let id = req.param("id");
    let file = backup::open(app, id)?;
    let size = file.metadata().map_err(disk)?.len();
    let (who, place) = (req.id(), req.place.clone());
    let file = app.temp.lend(Kind::Backup, who, file, place)?;
    let event = AuditEvent::new("backup.download", Outcome::Success).target(id, None);
    app.vault.record(&req.ctx, event)?;
    let head = [
        (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
        (header::CONTENT_LENGTH, size.to_string()),
        (
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"sr-vault-{id}.svbak\""),
        ),
    ];
    Ok((head, Body::new(FileBody::new(file))).into_response())
}

fn state(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let (ctx, _) = share_set(req)?;
    ok(&restore::how_far(app, set_of(&ctx)))
}

fn set_of(ctx: &sv_core::Context) -> &str {
    ctx.session_id.as_deref().unwrap_or_default()
}

/// Over a vault in use. It goes on until enough shares of the backup are there.
fn over(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let (set, _) = share_set(req)?;
    let owner = Origin::Owner(Box::new(req.ctx.clone()));
    ok(&restore::take(
        app,
        &req.ctx,
        owner,
        set_of(&set),
        req.file()?,
    )?)
}

fn cancel(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    restore::cancel(app, &req.ctx)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// An owner looked through what a restore brought back.
fn reviewed(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    restore::reviewed(app, &req.ctx)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn setup_code(app: &App, req: &Req) -> Result<(), Fail> {
    if app.vault.status().shares_confirmed {
        return Err(restore::SET_UP);
    }
    let given = req.header(CODE_HEADER).unwrap_or_default();
    if !setup::code_is_right(&app.config.data_dir, given)? {
        app.denials
            .add(app.limiter.caller(req.ip), RESTORE, "bad_setup_code");
        return Err(Fail::bad_setup_code());
    }
    Ok(())
}

/// On a machine without a vault. The setup may have ended while the file came, so it is asked again.
fn fresh(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    setup_code(app, req)?;
    let (set, _) = share_set(req)?;
    let ctx = identity::system_for("setup", &req.ctx);
    ok(&restore::take(
        app,
        &ctx,
        Origin::Setup,
        set_of(&set),
        req.file()?,
    )?)
}

fn share(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: RestoreShareRequest = req.json()?;
    let (ctx, set) = share_set(req)?;
    let id = set_of(&ctx).to_owned();
    let source = app.limiter.caller(req.ip);
    let drill = input.drill;
    let given = restore::give(app, &ctx, source.address(), &id, &input.share, drill);
    let given = given.inspect_err(|f| {
        if f.code == "bad_share" {
            app.denials.add(source, "backup.restore_share", "bad_share");
        }
    })?;
    with_set(ok(&given)?, &set)
}
