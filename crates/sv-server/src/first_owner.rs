//! What the first owner may do while the vault is set up (ADR 0006): make the owner anew, set the clock, start again, restart
//! the machine, set up the second factor again, and finish. The setup code of the console is the guard of all of it.
//!
//! Every step takes the turn of the accounts first and `life` after it, writes the phase before what follows from it, and can
//! be repeated after a stop at any write.
use crate::dispatch::Req;
use crate::error::Fail;
use crate::machine;
use crate::phase::{self, Phase, State};
use crate::state::{App, Auth, LifeGuard};
use crate::{identity, restore, setup};
use std::net::IpAddr;
use sv_auth::signin::EnrolStart;
use sv_auth::{AuthError, Secret};
use sv_core::{AuditEvent, Context};
use sv_types::admin::{SetupOwnerRequest, SetupProgress, SetupStep};
use sv_types::{Outcome, TimeMs};

pub const OVER: Fail = Fail::conflict_because("The setup is finished.");
/// Less than this is the ordinary work of a time server.
const BEHIND_MS: i64 = 60_000;
pub const NO_MACHINE: Fail = Fail::conflict_because(
    "The server cannot do this on this machine. Do it on the machine itself.",
);

/// GET /setup/progress. Open to everybody, so it says nothing about what is in the vault.
pub fn progress(app: &App) -> Result<SetupProgress, Fail> {
    let machine = app.hooks.machine.is_some();
    let answer = |done, next| SetupProgress {
        open: true,
        done,
        next,
        can_restart: machine,
        can_set_clock: machine,
    };
    let s = app.vault.status();
    if !app.setup_is_open() {
        return Ok(SetupProgress {
            open: false,
            done: Vec::new(),
            next: None,
            can_restart: false,
            can_set_clock: false,
        });
    }
    if !s.shares_confirmed {
        return Ok(answer(Vec::new(), Some(SetupStep::Shares)));
    }
    if s.sealed {
        return Ok(answer(vec![SetupStep::Shares], Some(SetupStep::Reopened)));
    }
    let (phase, _) = phase::row(&app.vault)?.unwrap_or_default();
    let (done, next) = phase.steps(app.setup.opening().as_deref());
    Ok(answer(done, next))
}

/// Both turns, for as long as the step lasts.
struct Turn<'a> {
    life: LifeGuard<'a>,
    _accounts: LifeGuard<'a>,
}

fn turn(app: &App) -> Result<Turn<'_>, Fail> {
    let accounts = app.accounts();
    let life = app.life();
    if app.backups.replaced() {
        return Err(Fail::restarting());
    }
    Ok(Turn {
        life,
        _accounts: accounts,
    })
}

fn with_code<'a>(
    app: &'a App,
    ip: IpAddr,
    given: &str,
    action: &'static str,
) -> Result<Turn<'a>, Fail> {
    let turn = turn(app)?;
    if !app.setup_is_open() || phase::read(&app.vault) == State::Closed {
        return Err(OVER);
    }
    check_code(app, ip, given, action)?;
    Ok(turn)
}

fn check_code(app: &App, ip: IpAddr, given: &str, action: &'static str) -> Result<(), Fail> {
    if setup::code_is_right(&app.config.data_dir, given)? {
        return Ok(());
    }
    app.denials
        .add(app.limiter.caller(ip), action, "bad_setup_code");
    Err(Fail::bad_setup_code())
}

fn system(ctx: &Context) -> Context {
    identity::system_for("setup", ctx)
}

/// POST /setup/owner. The owner before, with the second factor and all sessions, is gone after it.
pub fn owner(app: &App, req: &Req, input: &SetupOwnerRequest) -> Result<(), Fail> {
    let turn = with_code(app, req.ip, &input.setup_code, "setup.owner")?;
    let s = app.vault.status();
    if !s.initialised {
        return Err(Fail::not_initialised());
    }
    if s.sealed {
        return Err(Fail::sealed());
    }
    let password = || Secret::new(input.owner_password.clone());
    setup::try_owner(&app.hooks, &input.owner_username, password())?;
    let system = system(&req.ctx);
    let auth = app.auth()?;
    if clock_is_behind(app) {
        clock_moved(app, &system, app.vault.now())?;
    }
    phase::change(&app.vault, &system, "owner_anew", |p| {
        *p = Phase {
            open: true,
            ..Phase::default()
        };
    })?;
    for old in auth.local.list()? {
        crate::routes::remove_account(app, &auth, &system, &old)?;
    }
    // While the setup is open there is at most one, and it is that of the owner.
    let right = app.vault.list_grants(&system)?.pop();
    let right = right.map_or_else(String::new, |g| g.id);
    setup::make_owner(
        app,
        &auth,
        &system,
        &input.owner_username,
        password(),
        right,
    )?;
    // Waiting times after wrong passwords, tickets and sessions of the owner before end with it.
    drop(auth);
    app.renew_auth(&turn.life);
    Ok(())
}

/// POST /setup/clock.
pub fn clock(app: &App, req: &Req, code: &str, time: TimeMs) -> Result<(), Fail> {
    let turn = with_code(app, req.ip, code, "setup.clock")?;
    let s = app.vault.status();
    if s.shares_confirmed && s.sealed {
        // The vault keeps the latest time it has seen, and it can be told only while it is open.
        return Err(Fail::sealed());
    }
    if !machine::possible(time) {
        return Err(Fail::invalid_because("This time cannot be right."));
    }
    let machine = app.hooks.machine.as_deref().ok_or(NO_MACHINE)?;
    let from = app.now();
    machine.set_clock(time)?;
    tracing::info!(from, to = time, "the clock of the machine was set");
    if !s.initialised || s.sealed {
        return Ok(());
    }
    clock_moved(app, &system(&req.ctx), from)?;
    // The ends of tickets and sessions were reckoned with the other clock.
    app.renew_auth(&turn.life);
    Ok(())
}

/// Tells the vault and the second factor of the owner that the time of the machine begins again.
fn clock_moved(app: &App, system: &Context, from: TimeMs) -> Result<(), Fail> {
    let event = AuditEvent::new("setup.clock", Outcome::Success)
        .detail("from", from)
        .detail("to", app.now());
    app.vault.clock_was_set(system, event)?;
    if let Some((Phase { owner: Some(o), .. }, _)) = phase::row(&app.vault)? {
        app.auth()?.sign_in.clock_was_set(&o)?;
    }
    Ok(())
}

/// The vault keeps the latest time it has seen. A machine that ran ahead and was put right, by its firmware or by a time
/// server, would end every ticket and session at once, and the first owner would never get in.
fn clock_is_behind(app: &App) -> bool {
    app.vault.now() - app.now() > BEHIND_MS
}

/// Before the second factor of the owner, whose password has been right. Call with the turn in hand.
pub fn follow_the_clock(app: &App, auth: &Auth, ctx: &Context, ticket: &str) -> Result<(), Fail> {
    if !app.setup_is_open() || !clock_is_behind(app) {
        return Ok(());
    }
    let owner = phase::row(&app.vault)?.and_then(|(p, _)| p.owner);
    match auth.sign_in.ticket_of(ticket) {
        Ok(who) if owner.as_ref() == Some(&who) => clock_moved(app, &system(ctx), app.vault.now()),
        _ => Ok(()),
    }
}

/// POST /setup/restart.
pub fn restart(app: &App, req: &Req, code: &str) -> Result<(), Fail> {
    let _turn = with_code(app, req.ip, code, "setup.restart")?;
    let machine = app.hooks.machine.as_deref().ok_or(NO_MACHINE)?;
    let s = app.vault.status();
    if s.initialised && !s.sealed {
        let event = AuditEvent::new("setup.restart", Outcome::Success);
        app.vault.record(&system(&req.ctx), event)?;
    }
    Ok(machine.restart()?)
}

/// POST /setup/again. The next start puts the vault aside and makes an empty one, see `setup::put_in_place`.
pub fn again(app: &App, req: &Req, code: &str) -> Result<(), Fail> {
    let turn = with_code(app, req.ip, code, "setup.again")?;
    let s = app.vault.status();
    if s.initialised && !s.sealed {
        let event = AuditEvent::new("setup.again", Outcome::Success);
        app.vault.record(&system(&req.ctx), event)?;
    }
    setup::start_again(&app.config.data_dir)?;
    restore::replaced(app, &req.ctx, &turn.life);
    Ok(())
}

/// POST /setup/finish, with a session of the owner and a fresh second factor.
pub fn finish(app: &App, req: &Req) -> Result<(), Fail> {
    let _turn = turn(app)?;
    let State::Open(open) = phase::read(&app.vault) else {
        // Before the shares are confirmed nobody has a session either.
        return Err(match app.setup_is_open() {
            true => Fail::setup_step(phase::name(SetupStep::Shares)),
            false => OVER,
        });
    };
    if open.owner.as_deref() != Some(req.ctx.actor.id.as_str()) {
        return Err(Fail::forbidden());
    }
    if let (_, Some(step)) = open.steps(app.setup.opening().as_deref()) {
        return Err(Fail::setup_step(phase::name(step)));
    }
    end(app, &req.ctx)
}

/// Ends the setup, whatever is done of it: `finish` has the rules. Call with both turns in hand.
pub fn end(app: &App, ctx: &Context) -> Result<(), Fail> {
    let revision = phase::row(&app.vault)?.map_or(0, |(_, revision)| revision);
    // The code goes first: after a stop here the next opening makes a new one, and none is left when the setup is over.
    let done = setup::forget_code(&app.config.data_dir)
        .map_err(setup::broken)
        .and_then(|()| {
            let ops = vec![phase::op(&phase::closed(), revision)?];
            let events = vec![
                phase::event("finished"),
                AuditEvent::new("setup.finish", Outcome::Success),
            ];
            app.vault.kv_write(ctx, ops, events)?;
            Ok(())
        });
    setup::follow(app);
    done
}

/// The turn of the accounts, while the vault is set up. Take it before `App::auth`.
#[must_use]
pub fn turn_of_owner(app: &App) -> Option<LifeGuard<'_>> {
    app.setup_is_open().then(|| app.accounts())
}

/// The setup code sets up the second factor of the first owner, as often as it takes. Call with the turn in hand.
pub fn enrol(
    app: &App,
    auth: &Auth,
    req: &Req,
    ticket: &str,
    code: &str,
) -> Result<Result<EnrolStart, AuthError>, Fail> {
    check_code(app, req.ip, code, "auth.enrol")?;
    // Only a ticket for the right password counts. The code alone gives nothing.
    let who = match auth.sign_in.ticket_of(ticket) {
        Ok(who) => who,
        Err(e) => return Ok(Err(e)),
    };
    let owner = phase::row(&app.vault)?.and_then(|(p, _)| p.owner);
    if owner.as_deref() != Some(who.as_str()) {
        return Err(Fail::bad_setup_code());
    }
    follow_the_clock(app, auth, &req.ctx, ticket)?;
    phase::change(
        &app.vault,
        &system(&req.ctx),
        "factor_anew",
        Phase::factor_gone,
    )?;
    Ok(auth.sign_in.enrol_proven(ticket))
}

/// Notes that the owner has signed in with the second factor. `enrolled`: it was set up in the same step.
pub fn signed_in(app: &App, ctx: &Context, identity: &str, enrolled: bool) -> Result<(), Fail> {
    if !app.setup_is_open() {
        return Ok(());
    }
    let Some(opening) = app.setup.opening() else {
        return Ok(());
    };
    let is_owner = |p: &Phase| p.open && p.owner.as_deref() == Some(identity);
    if !phase::row(&app.vault)?.is_some_and(|(p, _)| is_owner(&p)) {
        return Ok(());
    }
    phase::change(&app.vault, &system(ctx), "signed_in", |p| {
        if enrolled || p.factor_in.is_none() {
            p.factor_in = Some(opening);
            p.signed_in = false;
        } else if p.factor_in.as_deref() != Some(opening.as_str()) {
            p.signed_in = true;
        }
    })?;
    Ok(())
}
