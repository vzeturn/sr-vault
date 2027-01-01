//! Rotation of one secret, the service it is bound to, and who reads it.
use super::SMALL;
use super::secrets::{demand, meta};
use crate::dispatch::{Req, done, ok};
use crate::error::Fail;
use crate::routes::{Access, Route};
use crate::services::{link, work};
use crate::state::App;
use axum::response::Response;
use std::sync::Arc;
use sv_core::{AuditEvent, AuditFilter, Context};
use sv_types::*;

const CHECKED: Access = Access::Person("sv-core checks the grants of the person");

pub static ROUTES: &[Route] = &[
    Route::post(
        "/api/v1/secrets/{id}/service",
        CHECKED,
        "secret.service",
        bind,
    )
    .json(SMALL)
    .slow(),
    Route::get("/api/v1/secrets/{id}/rotation", CHECKED, read),
    Route::put("/api/v1/secrets/{id}/rotation", CHECKED, "rotation.on", on).json(SMALL),
    Route::delete(
        "/api/v1/secrets/{id}/rotation",
        CHECKED,
        "rotation.off",
        off,
    ),
    Route::post(
        "/api/v1/secrets/{id}/rotate",
        CHECKED,
        "rotation.request",
        now,
    )
    .json(SMALL),
    Route::get("/api/v1/secrets/{id}/consumers", CHECKED, consumers),
];

fn read(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    ok(&link::view(app, &meta(app, req)?)?)
}
/// Binding and unbinding decide where the stored password goes and whether it is changed: the right to rotate.
fn bind(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: AttachService = req.json()?;
    let on = meta(app, req)?;
    demand(app, req, &on, Capability::Rotate, "secret.service")?;
    if input.service_id.is_none() {
        link::detach(app, &req.ctx, &on)?;
        return done();
    }
    ok(&link::attach(app, &req.ctx, &on, &input, None)?)
}
fn on(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let mut config: RotationConfig = req.json()?;
    config.paused = false;
    let on = meta(app, req)?;
    demand(app, req, &on, Capability::Rotate, "rotation.on")?;
    ok(&link::switch_on(app, &req.ctx, &on, config)?)
}
fn off(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let on = meta(app, req)?;
    demand(app, req, &on, Capability::Rotate, "rotation.off")?;
    link::switch_off(app, &req.ctx, &on)?;
    done()
}
fn now(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: Option<RotateRequest> = req.json()?;
    let on = meta(app, req)?;
    demand(app, req, &on, Capability::Rotate, "rotation.request")?;
    let repair = input.is_some_and(|i| i.repair);
    // It cuts off everybody who still signs in with a password that the vault does not know.
    if repair && !manages(app, req)? {
        let event = AuditEvent::new("rotation.request", Outcome::Denied);
        let event = event.target(&on.id, Some(&on.name)).detail("way", "repair");
        app.refused(&req.ctx, event);
        return Err(Fail::forbidden());
    }
    if repair {
        req.need_step_up(app, "rotation.request", &on)?;
    }
    work::start_as(app, &req.ctx, &on.id, repair)?;
    done()
}

fn manages(app: &App, req: &Req) -> Result<bool, Fail> {
    let roles = app.vault.roles(&req.ctx.actor)?;
    Ok(roles.contains(&SystemRole::Owner) || roles.contains(&SystemRole::Admin))
}

/// Machines that a grant lets use this secret, and when each read it last.
fn consumers(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let on = meta(app, req)?;
    demand(app, req, &on, Capability::Rotate, "secret.consumers")?;
    let system = Context::system("rotation");
    let grants = app.vault.list_grants(&system)?;
    let machines = app.auth()?.machines.list().map_err(|_| Fail::internal())?;
    let filter = AuditFilter {
        target_id: Some(on.id.clone()),
        outcome: Some(Outcome::Success),
        ..AuditFilter::default()
    };
    let read = app.vault.audit_query(&system, &filter, None, 1000)?.items;
    let now = app.now();
    let mut out = Vec::new();
    for m in machines {
        let through = grants.iter().find(|g| {
            let folder = g.folder.trim_matches('/');
            let inside = folder.is_empty()
                || on
                    .name
                    .strip_prefix(folder)
                    .is_some_and(|rest| rest.starts_with('/'));
            g.subject_kind == SubjectKind::Machine
                && g.subject == m.id
                && inside
                && g.capabilities.contains(&Capability::Use)
                && g.expires_at.is_none_or(|at| at > now)
        });
        let Some(through) = through else { continue };
        let last = read
            .iter()
            .filter(|r| r.actor_id == m.id)
            .max_by_key(|r| r.time);
        out.push(Consumer {
            machine_id: m.id,
            name: m.name,
            enabled: m.enabled,
            through: through.folder.clone(),
            last_read: last.map(|r| r.time),
            version: last
                .and_then(|r| r.details.get("version"))
                .and_then(|v| v.parse().ok()),
        });
    }
    ok(&SecretConsumers {
        current_version: on.current_version,
        consumers: out,
    })
}
