//! Backups and the restore (docs/tests/sv-server.md, K). The work is in [`crate::backup`].
use super::system::{share_set, with_set};
use super::{Access, Route, SMALL};
use crate::backup::{self, RESTORE};
use crate::dispatch::{Req, disk, ok};
use crate::error::Fail;
use crate::limits::Pool;
use crate::state::App;
use crate::wipe::FileBody;
use crate::{identity, setup};
use axum::body::Body;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;
use sv_core::AuditEvent;
use sv_types::{Outcome, SystemRole, UnsealRequest};

const MAKERS: Access = Access::Roles(&[
    SystemRole::Owner,
    SystemRole::Admin,
    SystemRole::Operator,
]);
const READERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Admin]);
const OWNER: Access = Access::Roles(&[SystemRole::Owner]);
const MAX: u64 = 64 << 30;
/// Carries the setup code of a new machine, because the body is the file.
pub const CODE_HEADER: &str = "x-setup-code";

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/backups", MAKERS, list),
    Route::post("/api/v1/backup", MAKERS, "backup.finished", create).slow(),
    Route::get("/api/v1/backups/{id}/file", READERS, file)
        .record("backup.download")
        .slow(),
    Route::get(
        "/api/v1/restore",
        Access::Open("says how many shares this browser gave, never which"),
        state,
    )
    .pool(Pool::Open)
    .while_sealed(),
    Route::post("/api/v1/restore", OWNER, RESTORE, over)
        .upload(MAX)
        .step_up(),
    Route::delete("/api/v1/restore", OWNER, "backup.restore_cancel", cancel).step_up(),
    Route::post(
        "/api/v1/restore/new",
        Access::Open("asks for the setup code before it takes the file"),
        RESTORE,
        fresh,
    )
    .pool(Pool::SignIn)
    .upload(MAX)
    .before(setup_code)
    .while_sealed(),
    Route::post(
        "/api/v1/restore/shares",
        Access::Open("asks for the shares of the backup"),
        "backup.restore_share",
        share,
    )
    .pool(Pool::SignIn)
    .json(SMALL)
    .slow()
    .while_sealed(),
];

fn list(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    ok(&backup::list(app).map_err(disk)?)
}

fn create(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    ok(&backup::create(app, &req.ctx)?)
}

fn file(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let id = req.param("id");
    let file = backup::open(app, id)?;
    let size = file.metadata().map_err(disk)?.len();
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
    ok(&backup::restore_state(app, set_of(&ctx)))
}

fn set_of(ctx: &sv_core::Context) -> &str {
    ctx.session_id.as_deref().unwrap_or_default()
}

/// Over a vault in use. It goes on until enough shares of the backup are there.
fn over(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let (set, _) = share_set(req)?;
    ok(&backup::take(app, &req.ctx, set_of(&set), req.file()?)?)
}

fn cancel(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    backup::cancel(app, &req.ctx)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn setup_code(app: &App, req: &Req) -> Result<(), Fail> {
    if app.vault.status().shares_confirmed {
        return Err(Fail::conflict_because(
            "The vault is set up. Its owner can restore a backup.",
        ));
    }
    let given = req.header(CODE_HEADER).unwrap_or_default();
    if !setup::code_is_right(&app.config.data_dir, given)? {
        app.denials.add(req.ip, RESTORE, "bad_setup_code");
        return Err(Fail::bad_setup_code());
    }
    Ok(())
}

/// On a machine without a vault. The setup may have ended while the file came, so it is asked again.
fn fresh(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    setup_code(app, req)?;
    let (set, _) = share_set(req)?;
    let ctx = identity::system_for("setup", &req.ctx);
    ok(&backup::take(app, &ctx, set_of(&set), req.file()?)?)
}

fn share(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: UnsealRequest = req.json()?;
    let (ctx, set) = share_set(req)?;
    let id = set_of(&ctx).to_owned();
    let given = backup::give(app, &ctx, &id, &input.share);
    let given = given.inspect_err(|f| {
        if f.code == "bad_share" {
            app.denials.add(req.ip, "backup.restore_share", "bad_share");
        }
    })?;
    with_set(ok(&given)?, &set)
}
