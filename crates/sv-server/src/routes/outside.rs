//! The server outside the machine (docs/outside-copies.md). The work is in [`crate::outside`].
use super::{Access, Route};
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::state::App;
use crate::{config_changes, outbound, outside, setup};
use axum::response::Response;
use std::sync::Arc;
use sv_core::AuditEvent;
use sv_rotate::sftp::{self, Place};
use sv_types::outside::{
    OutsideAddress, OutsideHostKey, OutsidePublicKey, OutsidePut, OutsideTest,
};
use sv_types::{Outcome, SystemRole};

const READERS: Access = Access::Roles(&[
    SystemRole::Owner,
    SystemRole::Admin,
    SystemRole::Operator,
    SystemRole::Auditor,
]);
const OWNER: Access = Access::Roles(&[SystemRole::Owner]);
const SETTINGS: &str = "settings.outside";
const HOST_KEY: &str = "outside.host_key";
const KEY: &str = "settings.outside_key";
const TEST: &str = "outside.test";

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/outside", READERS, |app, _| {
        ok(&outside::view(app)?)
    }),
    Route::put("/api/v1/outside", OWNER, SETTINGS, put).step_up(),
    Route::post("/api/v1/outside/host-key", OWNER, HOST_KEY, host_key)
        .slow()
        .step_up(),
    Route::post("/api/v1/outside/key", OWNER, KEY, key).step_up(),
    Route::post("/api/v1/outside/test", OWNER, TEST, test)
        .slow()
        .step_up(),
];

fn put(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let new: OutsidePut = req.json()?;
    let held = outside::save(app, &req.ctx, &new, |c| {
        config_changes::prepare(app, req, c)
    })?;
    if let Some(held) = held {
        return Ok(held);
    }
    ok(&outside::view(app)?)
}

/// What the server shows, for a person to compare. Nothing is sent to it but the greeting.
fn host_key(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let at: OutsideAddress = req.json()?;
    outside::check_address(&at.host, at.port)?;
    outbound::for_test(app, vec![(at.host.clone(), at.port)]);
    let shown = setup::wait(async {
        let place = Place {
            host: outside::reach(&at.host, at.port).await?,
            port: at.port,
            user: String::new(),
            directory: String::new(),
            host_key: String::new(),
            local: false,
        };
        sftp::host_key(&place, outside::STEP)
            .await
            .map_err(|e| sftp::Failed {
                step: "host key",
                why: e.to_string(),
            })
    });
    let event = AuditEvent::new(HOST_KEY, Outcome::Success).target(&at.host, None);
    app.vault.record(&req.ctx, event)?;
    let shown = shown.map_err(|e| Fail::invalid_text(format!("{}: {}", e.step, e.why)))?;
    ok(&OutsideHostKey {
        host_key: shown.fingerprint,
    })
}

fn key(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    ok(&OutsidePublicKey {
        public_key: outside::make_key(app, &req.ctx)?,
    })
}

fn test(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let done = setup::wait(outside::test(app))?;
    let (ok_, checked, message) = match done {
        Ok(read_back) => (true, read_back, String::new()),
        Err(e) => (false, false, format!("{}: {}", e.step, e.why)),
    };
    let outcome = if ok_ { "works" } else { "does not work" };
    let event = AuditEvent::new(TEST, Outcome::Success).detail("result", outcome);
    app.vault.record(&req.ctx, event)?;
    ok(&OutsideTest {
        ok: ok_,
        checked,
        message,
    })
}
