//! The two rules of sign-in that only an owner changes, with a fresh second factor.
use super::auth::redirect;
use super::settings::READERS;
use super::{Access, Route, SMALL};
use crate::back::HOME;
use crate::config_changes::{self, Change, Step};
use crate::dispatch::{self, Req, ok, set_cookie};
use crate::error::Fail;
use crate::limits::Pool;
use crate::people;
use crate::settings::{self as stored, SIGN_IN};
use crate::sign_in_rules::{self as rules, Stored};
use crate::state::App;
use axum::response::Response;
use std::sync::Arc;
use sv_auth::Secret;
use sv_auth::signin::FirstFactor;
use sv_core::AuditEvent;
use sv_types::{NextFactor, Outcome, SignInRules, SignInRulesState, SystemRole};

const OWNER: Access = Access::Roles(&[SystemRole::Owner]);
const ACTION: &str = "settings.sign_in";
/// Carries the ticket over the redirect of the SAML answer to the page that asks for the code.
const FACTOR_COOKIE: &str = "__Host-sv-factor";
const FACTOR_SECONDS: u32 = 300;

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/settings/sign-in", READERS, |app, _| {
        ok(&SignInRulesState {
            rules: rules::load(&app.vault)?.rules,
            missing: rules::missing(app)?,
        })
    }),
    Route::put("/api/v1/settings/sign-in", OWNER, ACTION, put).step_up(),
    // Stores nothing: the record is that of the SAML answer that made the ticket.
    Route::post(
        "/api/v1/auth/saml/factor",
        Access::Open("hands the page the ticket of its own SAML sign-in"),
        "auth.saml",
        factor,
    )
    .pool(Pool::SignIn)
    .json(SMALL),
];

fn put(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let new: SignInRules = req.json()?;
    rules::check(&new)?;
    let _one = app.changes();
    // The account that is the way back must not go in this moment.
    let _accounts = app.accounts();
    let old = rules::load(&app.vault)?;
    // A damaged record has no time: switching it on again is checked like the first time.
    let switching = new.only_provider && !(old.rules.only_provider && old.since > 0);
    let missing = rules::missing(app)?;
    if switching && !missing.is_empty() {
        return Err(Fail::conflict_because(
            if missing.iter().any(|m| m == "no_provider") {
                "Switch on the sign-in at Microsoft or SAML first, and let an administrator or an owner sign in through \
                 it once."
            } else {
                "An administrator or an owner has to sign in through the identity provider once before this can be \
                 switched on."
            },
        ));
    }
    let since = match (new.only_provider, switching) {
        (false, _) => 0,
        (true, true) => app.now(),
        (true, false) => old.since,
    };
    let saved = Stored { rules: new, since };
    let text = |r: &SignInRules| serde_json::to_string(r).map_err(|_| Fail::internal());
    let event = AuditEvent::new(ACTION, Outcome::Success)
        .target(SIGN_IN, None)
        .detail("before", text(&old.rules)?)
        .detail("after", text(&saved.rules)?);
    let change = Change {
        what: "sign_in",
        old: &old.rules,
        new: &saved.rules,
        secrets: &[],
        refs: &[],
        file: None,
    };
    let write = match config_changes::prepare(app, req, change)? {
        Step::Held(held) => return Ok(held),
        Step::Write(write) => write,
    };
    let event = write.mark(event);
    let mut ops = vec![stored::op(SIGN_IN, &saved)?];
    ops.extend(write.ops);
    app.vault.kv_write(&req.ctx, ops, vec![event])?;
    // The session that switches it on stays, also when it began with a password.
    // The rules apply also where this fails: then that session ends with the others.
    let kept = match switching {
        true => {
            let (_, token) = req.session()?;
            let sessions = app.auth()?;
            sessions.sign_in.sessions().keep(token.expose(), since)
        }
        false => Ok(()),
    };
    app.reload_auth()?;
    kept?;
    ok(&SignInRulesState {
        rules: saved.rules,
        missing,
    })
}

/// Records a sign-in at the identity provider that has shown one factor; the code of the vault's app is next.
pub(super) fn note_first(
    app: &App,
    req: &Req,
    first: &FirstFactor,
    event: AuditEvent,
) -> Result<(), Fail> {
    let who = &first.principal;
    let next = if first.enrolled { "code" } else { "enrolment" };
    let event = event.target(&who.id, Some(&who.login)).detail("next", next);
    app.vault.kv_write(
        &req.ctx,
        Vec::from_iter(people::met(app, who)?),
        vec![event],
    )?;
    Ok(())
}

fn factor_cookie(value: &str, seconds: u32) -> Secret {
    Secret::new(format!(
        "{FACTOR_COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={seconds}"
    ))
}

/// The SAML answer is a form post of the identity provider: the ticket waits in a cookie that only the own page sends.
pub(super) fn ask_after_saml(first: &FirstFactor) -> Result<Response, Fail> {
    let value = zeroize::Zeroizing::new(format!(
        "{}.{}",
        u8::from(first.enrolled),
        first.ticket.expose()
    ));
    let mut res = redirect(&format!("{HOME}?factor=saml"))?;
    set_cookie(&mut res, &factor_cookie(&value, FACTOR_SECONDS))?;
    Ok(res)
}

/// Gives the ticket to the page once. The ticket itself works once too, and its wrong codes are counted.
fn factor(_: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let kept = dispatch::cookie(&req.headers, FACTOR_COOKIE);
    let (enrolled, ticket) = kept
        .as_ref()
        .and_then(|c| c.expose().split_once('.'))
        .filter(|(e, t)| matches!(*e, "0" | "1") && !t.is_empty())
        .ok_or_else(Fail::invalid)?;
    let mut res = ok(&NextFactor {
        ticket: ticket.to_owned(),
        enrolled: enrolled == "1",
    })?;
    set_cookie(&mut res, &factor_cookie("", 0))?;
    Ok(res)
}
