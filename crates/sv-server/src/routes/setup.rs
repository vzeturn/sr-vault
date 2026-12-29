//! The setup of the first owner. No sign-in guards these routes but the setup code of the console, and all of them are
//! refused when the setup is finished.
use super::{Access, Pool, Route, SMALL};
use crate::dispatch::{Req, done, ok};
use crate::error::Fail;
use crate::first_owner;
use crate::state::App;
use axum::response::Response;
use std::sync::Arc;
use sv_types::SystemRole;
use sv_types::admin::{SetupClockRequest, SetupCodeRequest, SetupOwnerRequest};

const CODE: Access = Access::Open("asks for the setup code");

const fn step(path: &'static str, action: &'static str, run: super::Handler) -> Route {
    Route::post(path, CODE, action, run)
        .pool(Pool::SignIn)
        .json(SMALL)
        .while_sealed()
        .in_setup()
}

pub static ROUTES: &[Route] = &[
    Route::get(
        "/api/v1/setup/progress",
        Access::Open("names the steps of the setup, nothing of the vault"),
        progress,
    )
    .pool(Pool::Open)
    .while_sealed()
    .in_setup(),
    step("/api/v1/setup/owner", "setup.owner", owner),
    step("/api/v1/setup/clock", "setup.clock", clock),
    step("/api/v1/setup/again", "setup.again", again),
    step("/api/v1/setup/restart", "setup.restart", restart),
    Route::post(
        "/api/v1/setup/finish",
        Access::Roles(&[SystemRole::Owner]),
        "setup.finish",
        finish,
    )
    .step_up()
    .in_setup(),
];

fn progress(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    ok(&first_owner::progress(app)?)
}

fn owner(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: SetupOwnerRequest = req.json()?;
    first_owner::owner(app, req, &input)?;
    done()
}

fn clock(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: SetupClockRequest = req.json()?;
    first_owner::clock(app, req, &input.setup_code, input.time)?;
    done()
}

fn again(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: SetupCodeRequest = req.json()?;
    first_owner::again(app, req, &input.setup_code)?;
    done()
}

fn restart(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: SetupCodeRequest = req.json()?;
    first_owner::restart(app, req, &input.setup_code)?;
    done()
}

fn finish(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    first_owner::finish(app, req)?;
    done()
}
