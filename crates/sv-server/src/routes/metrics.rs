//! The numbers for a monitoring system, and who may read them.
use super::{Access, Route};
use crate::config_changes::{self, Change, Step};
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::metrics::{self, Refused};
use crate::state::App;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;
use sv_core::AuditEvent;
use sv_types::watch::{MetricsSettings, MetricsToken};
use sv_types::{Outcome, SystemRole};

const OWNER: &[SystemRole] = &[SystemRole::Owner];
const READ: &[SystemRole] = &[SystemRole::Owner, SystemRole::Auditor];
const SETTINGS: &str = "/api/v1/settings/metrics";

pub static ROUTES: &[Route] = &[
    Route::get(
        "/api/v1/metrics",
        Access::Open("a token and the address of the connection are checked; off by default"),
        scrape,
    )
    .while_sealed(),
    Route::get(SETTINGS, Access::Roles(READ), read),
    Route::put(SETTINGS, Access::Roles(OWNER), "metrics.settings", write).step_up(),
    Route::post(
        "/api/v1/settings/metrics/token",
        Access::Roles(OWNER),
        "metrics.token",
        token,
    )
    .step_up(),
];

fn scrape(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let has_query = req.uri.query().is_some();
    match metrics::admit(app, req.peer, has_query, req.header("authorization")) {
        Ok(()) => Ok((
            [
                (
                    header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8",
                ),
                (header::CACHE_CONTROL, "no-store"),
            ],
            metrics::render(app),
        )
            .into_response()),
        Err(Refused::Nothing) => Ok(StatusCode::NOT_FOUND.into_response()),
        Err(Refused::Token) => {
            let who = app.limiter.caller(req.peer);
            app.denials.add(who, "http.refused", "metrics_token");
            Ok((
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Bearer")],
            )
                .into_response())
        }
    }
}

fn read(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    ok(&metrics::settings(app))
}

fn write(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: MetricsSettings = req.json()?;
    let on = if input.enabled { "on" } else { "off" };
    let event = AuditEvent::new("metrics.settings", Outcome::Success)
        .detail("enabled", on)
        .detail("networks", input.networks.len().to_string());
    let record = |old: &metrics::Set, new: &metrics::Set| {
        let change = Change {
            what: "metrics",
            old,
            new,
            secrets: &[],
            refs: &[],
            file: None,
        };
        match config_changes::prepare(app, req, change)? {
            Step::Held(answer) => Ok(Some(answer)),
            Step::Write(write) => {
                let event = write.mark(event);
                app.vault.kv_write(&req.ctx, write.ops, vec![event])?;
                Ok(None)
            }
        }
    };
    let _one = app.changes();
    if let Some(held) = metrics::change(app, &input, record)? {
        return Ok(held);
    }
    ok(&metrics::settings(app))
}

fn token(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let event = AuditEvent::new("metrics.token", Outcome::Success);
    let record = || {
        app.vault.record(&req.ctx, event)?;
        Ok(())
    };
    let token = metrics::new_token(app, record)?;
    ok(&MetricsToken { token })
}
