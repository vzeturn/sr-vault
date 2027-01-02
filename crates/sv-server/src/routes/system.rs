//! Life cycle: health, status, first setup, unseal and seal.
use super::{Access, Route, SMALL};
use crate::dispatch::{self, Req, cookie, ok, set_cookie};
use crate::error::Fail;
use crate::limits::Pool;
use crate::setup;
use crate::state::App;
use axum::response::Response;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use sv_auth::Secret;
use sv_auth::crypto::{random_token, sha256_hex};
use sv_core::{Context, SealStatus};
use sv_types::{AutoUnsealChange, InitRequest, ShareCheck, Status, SystemRole, UnsealRequest};

pub static ROUTES: &[Route] = &[
    Route::get(
        "/api/v1/health",
        Access::Open("says only that the process answers"),
        health,
    )
    .in_setup()
    .pool(Pool::Open)
    .while_sealed(),
    Route::get(
        "/api/v1/status",
        Access::Open("the browser needs it before the sign-in"),
        status,
    )
    .in_setup()
    .pool(Pool::Open)
    .while_sealed(),
    Route::post(
        "/api/v1/init",
        Access::Open("asks for the setup code"),
        "vault.init",
        init,
    )
    .in_setup()
    .pool(Pool::SignIn)
    .json(SMALL)
    .while_sealed(),
    Route::get(
        "/api/v1/init/confirm",
        Access::Open("says how many shares came back, never which"),
        confirm_state,
    )
    .in_setup()
    .pool(Pool::Open),
    Route::post(
        "/api/v1/init/confirm",
        Access::Open("asks for the new shares"),
        "vault.confirm_share",
        confirm,
    )
    .in_setup()
    .pool(Pool::SignIn)
    .json(SMALL),
    Route::post(
        "/api/v1/unseal",
        Access::Open("asks for the shares"),
        "vault.unseal",
        unseal,
    )
    .in_setup()
    .pool(Pool::SignIn)
    .json(SMALL)
    .while_sealed(),
    Route::post(
        "/api/v1/seal",
        Access::Roles(&[SystemRole::Owner, SystemRole::Admin]),
        "vault.seal",
        seal,
    )
    .pool(Pool::Seal),
    Route::put(
        "/api/v1/settings/auto-unseal",
        Access::Roles(&[SystemRole::Owner]),
        "vault.auto_unseal",
        auto_unseal,
    )
    .json(SMALL)
    .slow()
    .step_up(),
];

fn health(_: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    ok(&serde_json::json!({ "ok": true }))
}

pub(crate) fn state_of(app: &App, s: &SealStatus) -> Status {
    Status {
        initialised: s.initialised,
        sealed: s.sealed,
        version: env!("CARGO_PKG_VERSION").into(),
        shares_needed: s.shares_needed,
        shares_given: s.shares_given,
        auto_unseal: s.auto_unseal,
        auto_unseal_possible: app.hooks.auto_unseal.is_some(),
        time: app.now(),
        recovery: s.recovery.clone(),
        setup_open: app.setup_is_open(),
        session: false,
    }
}

fn check_of(s: &SealStatus) -> ShareCheck {
    ShareCheck {
        needed: s.shares_needed,
        given: s.shares_given,
        done: s.shares_confirmed && !s.new_shares_waiting,
    }
}

/// Shares are collected per browser, so a forged share of a stranger spoils only the stranger's own set. The cookie
/// is random; the audit gets its hash.
const SET: &str = "__Host-sv-shares";

pub(super) fn share_set(req: &Req) -> Result<(Context, Secret), Fail> {
    let old = cookie(&req.headers, SET).filter(|c| {
        c.expose().len() == 43
            && c.expose()
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'"')
    });
    let value = match old {
        Some(v) => v,
        None => random_token()?,
    };
    let mut ctx = req.ctx.clone();
    let print = sha256_hex(value.expose().as_bytes());
    ctx.session_id = Some(format!("shares-{}", &print[..32]));
    Ok((ctx, value))
}

pub(super) fn with_set(mut res: Response, set: &Secret) -> Result<Response, Fail> {
    let text = format!(
        "{SET}={}; Path=/; Max-Age=900; Secure; HttpOnly; SameSite=Strict",
        set.expose()
    );
    set_cookie(&mut res, &Secret::new(text))?;
    Ok(res)
}

fn status(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    ok(&Status {
        session: dispatch::cookie(&req.headers, dispatch::COOKIE).is_some(),
        ..state_of(app, &app.vault.status())
    })
}

/// After a restore this process holds the old vault for its last moments. What is written into it would be lost.
fn not_replaced(app: &App) -> Result<(), Fail> {
    match app.backups.replaced() {
        true => Err(Fail::restarting()),
        false => Ok(()),
    }
}

fn init(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: InitRequest = req.json()?;
    not_replaced(app)?;
    ok(&setup::init(app, &req.ctx, req.ip, &input)?)
}

fn confirm_state(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    ok(&check_of(&app.vault.status()))
}

/// Second half of the setup: the new shares come back one by one, which proves that somebody has them.
fn confirm(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: UnsealRequest = req.json()?;
    let (ctx, set) = share_set(req)?;
    let _life = app.life();
    not_replaced(app)?;
    let before = app.vault.status();
    // New shares of a vault in use are for its owner to confirm, not for a stranger with a share.
    if before.shares_confirmed || before.new_shares_waiting {
        return Err(Fail::conflict_because("The shares are confirmed already."));
    }
    let system = Context {
        actor: sv_core::Actor::system("setup"),
        ..ctx
    };
    let auto = app
        .hooks
        .auto_unseal
        .as_deref()
        .filter(|_| before.auto_unseal);
    let after = app.vault.confirm_share(&system, &input.share, auto)?;
    setup::follow(app);
    with_set(ok(&check_of(&after))?, &set)
}

fn unseal(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: UnsealRequest = req.json()?;
    let life = app.life();
    not_replaced(app)?;
    let before = app.vault.status();
    if !before.initialised {
        return Err(Fail::not_initialised());
    }
    if !before.sealed {
        return ok(&state_of(app, &before));
    }
    let (ctx, set) = share_set(req)?;
    let after = app.vault.unseal_share(&ctx, &input.share)?;
    app.sync_auth(&life);
    // The start of a sealed server closed every way.
    if !after.sealed {
        crate::outbound::refresh(app);
    }
    with_set(ok(&state_of(app, &after))?, &set)
}

/// The vault opens by itself after a restart, or needs its shares again (docs/adr/0009).
fn auto_unseal(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: AutoUnsealChange = req.json()?;
    let _life = app.life();
    not_replaced(app)?;
    match (input.on, &app.hooks.auto_unseal) {
        (true, None) => return Err(Fail::invalid_because(setup::NO_TPM)),
        (true, Some(auto)) => app.vault.enable_auto_unseal(&req.ctx, auto.as_ref())?,
        // Also where the TPM is gone.
        (false, _) => app.vault.disable_auto_unseal(&req.ctx)?,
    }
    ok(&state_of(app, &app.vault.status()))
}

fn seal(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let life = app.life();
    // Counted refusals still have to find the chain open.
    app.denials.flush(&app.vault);
    // First: a disk that fails below ends the process.
    if let Err(error) = std::fs::write(crate::temp::sealed_by_hand(&app.config), []) {
        tracing::error!(%error, "a restart of the server alone can open the vault again");
    }
    app.sessions_over.store(true, Ordering::SeqCst);
    let ways = crate::outbound::close_checks(app);
    let done = app.vault.seal(&req.ctx);
    drop(ways);
    // A disk that hangs does not hold up the answer: the keys are gone.
    let dir = app.config.data_dir.clone();
    let (written, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if let Err(error) = setup::end_sessions(&dir) {
            tracing::error!(%error, "after a restart of the machine the sessions from before can be good again");
        }
        let _ = written.send(());
    });
    let _ = wait.recv_timeout(Duration::from_secs(2));
    app.sync_auth(&life);
    done?;
    ok(&state_of(app, &app.vault.status()))
}
