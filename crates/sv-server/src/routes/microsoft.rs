//! Sign-in at Microsoft: the settings with their test, the way of a person, the first link to the directory account, links
//! that wait for an administrator, and the signing keys (docs/adr/0001-oidc-existing-app-registration.md).
//!
//! The vault never talks to Microsoft. The browser does, and posts nothing here but the ID token.
use super::auth::{Typed, describe, opened, redirect, refuse, refuse_known};
use super::settings::{CHANGE, READERS, SETTERS, TEST, save};
use super::{Access, Route, SMALL, sign_in};
use crate::authstore::{Change, audited_or};
use crate::back::is_own_page;
use crate::config_changes;
use crate::dispatch::{self, Req, ok, page, set_cookie};
use crate::error::Fail;
use crate::limits::Pool;
use crate::microsoft::{self, Trial};
use crate::people;
use crate::settings::MICROSOFT;
use crate::setup::wait;
use crate::sign_in_rules;
use crate::state::{App, Auth};
use axum::response::Response;
use serde_json::{Value, json};
use std::sync::Arc;
use sv_auth::oidc::{AccountChoice, BROWSER_COOKIE, KeyState, OidcExchange, SigningKey, explain};
use sv_auth::session::{LinkResult, Session};
use sv_auth::signin::{OidcOutcome, OidcRefused};
use sv_auth::store::Table;
use sv_auth::{AuthError, Principal, Refusal, Secret};
use sv_core::AuditEvent;
use sv_types::{
    MicrosoftFinish, MicrosoftKeyDecision, MicrosoftKeyInfo, MicrosoftKeyState, MicrosoftLink,
    MicrosoftLinkDecision, MicrosoftLinkFactor, MicrosoftLinkInfo, MicrosoftLinkRequest,
    MicrosoftRedeem, MicrosoftRedeemRequest, MicrosoftSettings, MicrosoftSignIn, MicrosoftStart,
    MicrosoftStatus, MicrosoftTestResult, NextFactor, Outcome, SystemRole,
};

/// As much as `sv-auth` reads of a key list.
const KEY_LIST: usize = 256 * 1024;
/// `sv-auth` takes tokens up to 32 KiB.
const TOKEN: usize = 48 * 1024;
const REDEEM: &str = "auth.microsoft_redeem";
const FIRST: &str = "auth.microsoft";
const LINK: &str = "auth.microsoft_link";
const CONFIRM: &str = "auth.microsoft_link_decision";
const REPORT: &str = "auth.microsoft_key_report";
const DECIDE: &str = "auth.microsoft_key_decision";
const TEST_START: &str = "settings.test_start";
const TEST_REDEEM: &str = "settings.test_redeem";

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/settings/microsoft", READERS, |app, _| {
        ok(&status(app, microsoft::load(app)?)?)
    }),
    Route::put("/api/v1/settings/microsoft", SETTERS, CHANGE, put).step_up(),
    Route::post(
        "/api/v1/settings/microsoft/test/start",
        SETTERS,
        TEST_START,
        test_start,
    )
    .step_up(),
    Route::post(
        "/api/v1/settings/microsoft/test/redeem",
        SETTERS,
        TEST_REDEEM,
        test_redeem,
    )
    .json(SMALL),
    Route::post(
        "/api/v1/settings/microsoft/test/finish",
        SETTERS,
        TEST,
        test_finish,
    )
    .json(TOKEN),
    Route::get(
        "/api/v1/auth/microsoft/start",
        Access::Open("sends the browser to Microsoft"),
        start,
    )
    .pool(Pool::SignIn)
    .no_record("opens nothing; what comes back is recorded"),
    Route::post(
        "/api/v1/auth/microsoft/redeem",
        Access::Open("carries the state of a sign-in and the cookie of its browser"),
        REDEEM,
        redeem,
    )
    .pool(Pool::SignIn)
    .json(SMALL),
    Route::post(
        "/api/v1/auth/microsoft/finish",
        Access::Open("carries the signed token of Microsoft"),
        FIRST,
        finish,
    )
    .pool(Pool::SignIn)
    .json(TOKEN)
    .before(|app, _| {
        let auth = app.auth()?;
        auth.not_off(MICROSOFT)?;
        if auth.methods.microsoft {
            Ok(())
        } else {
            Err(Fail::not_configured())
        }
    }),
    Route::post(
        "/api/v1/auth/microsoft/link",
        Access::Open("carries the ticket of a Microsoft sign-in, a name and a password"),
        LINK,
        link_account,
    )
    .pool(Pool::SignIn)
    .json(SMALL),
    Route::get("/api/v1/auth/microsoft/links", SETTERS, links),
    Route::post(
        "/api/v1/auth/microsoft/links",
        SETTERS,
        CONFIRM,
        decide_link,
    )
    .json(SMALL)
    .step_up(),
    Route::get("/api/v1/auth/microsoft/keys", SETTERS, keys),
    Route::post("/api/v1/auth/microsoft/keys", SETTERS, REPORT, report_keys)
        .json(KEY_LIST)
        .background(),
    Route::post(
        "/api/v1/auth/microsoft/keys/{kid}",
        SETTERS,
        DECIDE,
        decide_key,
    )
    .json(SMALL)
    .step_up(),
];

// ----- Settings and test

fn status(app: &App, settings: MicrosoftSettings) -> Result<MicrosoftStatus, Fail> {
    let tried = microsoft::with_address_of_now(app, &settings);
    Ok(MicrosoftStatus {
        test_valid_until: microsoft::test_valid_until(app, &tried)?,
        next_redirect_uri: (tried.redirect_uri != settings.redirect_uri)
            .then_some(tried.redirect_uri),
        way_back: microsoft::way_back(app, &*app.auth()?)?,
        settings,
    })
}

fn put(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let mut new: MicrosoftSettings = req.json()?;
    new.label = new.label.trim().to_owned();
    if new.label.chars().count() > 60 {
        return Err(Fail::invalid_because(
            "The label has at most 60 characters.",
        ));
    }
    if new.fetch_keys {
        return Err(Fail::invalid_because(
            "This version does not fetch the signing keys itself. The browsers of the administrators report them.",
        ));
    }
    microsoft::tidy(&mut new)?;
    let _one = app.changes();
    // The account that is the way back must not go in this moment.
    let _accounts = app.accounts();
    let old = microsoft::load(app)?;
    // Whoever holds the registration can have tokens made for any account of its tenant, so it is chosen by an owner.
    if (&new.tenant_id, &new.client_id) != (&old.tenant_id, &old.client_id) {
        match config_changes::asked_by(app, req)? {
            // The owner who chose it is the one who asked; the second person can be an administrator.
            Some(id) if people::certain_roles(app, &id)?.contains(&SystemRole::Owner) => {}
            Some(_) => return Err(Fail::conflict_because(config_changes::NOT_ANY_MORE)),
            None => people::owner(app, &req.ctx, CHANGE)?,
        }
    }
    if !new.enabled
        && old.enabled
        && !app.auth()?.methods.saml
        && sign_in_rules::only_provider(app)?
    {
        return Err(Fail::conflict_because(sign_in_rules::LAST_PROVIDER));
    }
    microsoft::choose_address(app, &old, &mut new)?;
    if new.enabled {
        microsoft::may_be_on(app, &*app.auth()?, &old, &new)?;
    }
    if let Some(held) = save(app, req, MICROSOFT, &old, &new)? {
        return Ok(held);
    }
    app.reload_auth()?;
    ok(&status(app, new)?)
}

fn trial(auth: &Auth) -> Result<&Trial, Fail> {
    let trial = auth.trial.as_ref();
    trial.ok_or(Fail::conflict_because(
        "Save the tenant id and the client id first.",
    ))
}

/// The test belongs to one session of one administrator. The mark travels as the page to go to, which only the vault
/// can read.
fn mark(session: &Session) -> String {
    format!("/{}", session.session_id)
}

fn browser_of(req: &Req) -> Option<Secret> {
    dispatch::cookie(&req.headers, BROWSER_COOKIE)
}

fn test_start(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let mut auth = app.auth()?;
    if auth.trial.as_ref().is_some_and(|t| !t.is_of_now(app)) {
        // The address of the vault has changed since. The page shows the new one, so the test has to try it.
        let _one = app.changes();
        app.reload_auth()?;
        auth = app.auth()?;
    }
    let (session, _) = req.session()?;
    let browser = browser_of(req);
    let browser = browser.as_ref().map(Secret::expose);
    // The administrator chooses the account: the one that is signed in already can be the wrong one.
    let begun = trial(&auth)?
        .service
        .start(req.ip, browser, Some(&mark(session)), AccountChoice::Ask)
        .map_err(|e| refuse(app, req, TEST_START, None, e))?;
    let event = AuditEvent::new(TEST_START, Outcome::Success).target(MICROSOFT, None);
    app.vault.record(&req.ctx, event)?;
    let mut res = ok(&MicrosoftStart {
        url: begun.redirect_url.expose().to_owned(),
    })?;
    set_cookie(&mut res, &begun.set_cookie())?;
    Ok(res)
}

fn redeemed(
    app: &App,
    req: &Req,
    action: &'static str,
    found: Result<OidcExchange, AuthError>,
) -> Result<Response, Fail> {
    let found = found.map_err(|e| refuse(app, req, action, None, e))?;
    app.vault
        .record(&req.ctx, AuditEvent::new(action, Outcome::Success))?;
    ok(&MicrosoftRedeem {
        token_url: found.token_url,
        client_id: found.client_id,
        redirect_uri: found.redirect_uri,
        code_verifier: found.code_verifier.expose().to_owned(),
    })
}

fn test_redeem(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let mut input: MicrosoftRedeemRequest = req.json()?;
    let state = Secret::new(std::mem::take(&mut input.state));
    let browser = browser_of(req);
    let browser = browser.as_ref().map_or("", Secret::expose);
    let auth = app.auth()?;
    let found = trial(&auth)?.service.exchange(state.expose(), browser);
    redeemed(app, req, TEST_REDEEM, found)
}

/// The end of the test. It opens no session, links nobody and notes no person; only the result is kept.
fn test_finish(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let answer = Answer::read(req)?;
    let browser = browser_of(req);
    let browser = browser.as_ref().map_or("", Secret::expose);
    let auth = app.auth()?;
    let trial = trial(&auth)?;
    let (session, _) = req.session()?;
    let found = match &answer.error {
        Some((error, text)) => {
            Err(trial
                .service
                .failed(answer.state.expose(), browser, error, text))
        }
        None => trial
            .service
            .finish(answer.state.expose(), answer.id_token.expose(), browser),
    };
    let found = found.and_then(|done| {
        if done.return_path == mark(session) {
            Ok(done.principal)
        } else {
            Err(Refusal::OidcBrowserMismatch.into())
        }
    });
    let event = AuditEvent::new(TEST, Outcome::Success).target(MICROSOFT, None);
    let result = match found {
        Ok(who) => {
            let event = event.detail("result", "works").detail("account", &who.id);
            let proof = trial.passed(app.now())?;
            app.vault.kv_write(&req.ctx, vec![proof], vec![event])?;
            MicrosoftTestResult {
                ok: true,
                message: "The sign-in works. Nobody was signed in and nothing was linked.".into(),
                code: None,
                account: Some(name_of(&who)),
            }
        }
        Err(AuthError::Refused(why)) => {
            let reason = why.code();
            let event = event
                .detail("result", "does not work")
                .detail("why", reason);
            app.vault.record(&req.ctx, event)?;
            MicrosoftTestResult {
                ok: false,
                message: explain(why).map_or_else(
                    || {
                        format!(
                            "The answer of Microsoft did not pass: {}.",
                            reason.replace('_', " ")
                        )
                    },
                    str::to_owned,
                ),
                code: Some(reason.to_owned()),
                account: None,
            }
        }
        Err(other) => return Err(refuse(app, req, TEST, None, other)),
    };
    ok(&result)
}

// ----- Signing in

/// What the page brings back from Microsoft: the token, or an error.
struct Answer {
    state: Secret,
    id_token: Secret,
    error: Option<(String, String)>,
}

impl Answer {
    fn read(req: &Req) -> Result<Self, Fail> {
        let mut a: MicrosoftFinish = req.json()?;
        let error = a.error.take().filter(|e| !e.is_empty());
        Ok(Self {
            state: Secret::new(std::mem::take(&mut a.state)),
            id_token: Secret::new(std::mem::take(&mut a.id_token)),
            error: error.map(|e| (e, a.error_description.take().unwrap_or_default())),
        })
    }
}

/// The name that a person knows their Microsoft account by.
fn name_of(who: &Principal) -> String {
    let name = who.microsoft.as_ref().and_then(|m| m.name.clone());
    name.unwrap_or_else(|| who.display.clone())
}

fn start(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let auth = app.auth()?;
    auth.not_off(MICROSOFT)?;
    let browser = browser_of(req);
    let browser = browser.as_ref().map(Secret::expose);
    let to = req.query("return").filter(|p| is_own_page(p));
    let account = match req.query("account").as_deref() {
        Some("ask") => AccountChoice::Ask,
        _ => AccountChoice::SignedIn,
    };
    let begun = auth
        .sign_in
        .oidc_start(req.ip, browser, to.as_deref(), account)?;
    let mut res = redirect(begun.redirect_url.expose())?;
    set_cookie(&mut res, &begun.set_cookie())?;
    Ok(res)
}

fn redeem(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let mut input: MicrosoftRedeemRequest = req.json()?;
    let state = Secret::new(std::mem::take(&mut input.state));
    let browser = browser_of(req);
    let browser = browser.as_ref().map_or("", Secret::expose);
    let auth = app.auth()?;
    auth.not_off(MICROSOFT)?;
    let found = auth.sign_in.oidc_exchange(state.expose(), browser);
    redeemed(app, req, REDEEM, found)
}

fn finish(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let answer = Answer::read(req)?;
    let browser = browser_of(req);
    let browser = browser.as_ref().map_or("", Secret::expose);
    let auth = app.auth()?;
    auth.not_off(MICROSOFT)?;
    let (sign_in, state) = (&auth.sign_in, answer.state.expose());
    let outcome = match &answer.error {
        Some((error, text)) => Err(sign_in.oidc_failed(state, browser, error, text).into()),
        None => wait(sign_in.oidc_finish(state, answer.id_token.expose(), browser)),
    };
    let outcome = outcome.map_err(|r| refused(app, req, FIRST, None, r))?;
    match outcome {
        OidcOutcome::SignedIn {
            session,
            return_path,
        } => {
            let event = AuditEvent::new("auth.sign_in", Outcome::Success);
            opened(app, &auth, req, &session, event, |s| {
                ok(&MicrosoftSignIn {
                    me: Some(describe(app, s, session.wrong_codes)?),
                    link_ticket: None,
                    return_to: return_path.clone(),
                    microsoft_name: None,
                    factor: None,
                })
            })
        }
        OidcOutcome::FactorNeeded { first, return_path } => {
            sign_in::note_first(app, req, &first, AuditEvent::new(FIRST, Outcome::Success))?;
            ok(&MicrosoftSignIn {
                me: None,
                link_ticket: None,
                return_to: return_path,
                microsoft_name: None,
                factor: Some(NextFactor {
                    ticket: first.ticket.expose().to_owned(),
                    enrolled: first.enrolled,
                }),
            })
        }
        OidcOutcome::LinkNeeded {
            ticket,
            set_cookie: cookie,
            principal,
            return_path,
        } => {
            // Nobody is noted among the known people yet: a Microsoft account alone is nobody here.
            let name = name_of(&principal);
            let event = AuditEvent::new(FIRST, Outcome::Success)
                .target(&principal.id, Some(&name))
                .detail("next", "link");
            app.vault.record(&req.ctx, event)?;
            let mut res = ok(&MicrosoftSignIn {
                me: None,
                link_ticket: Some(ticket.expose().to_owned()),
                return_to: return_path,
                microsoft_name: Some(name),
                factor: None,
            })?;
            set_cookie(&mut res, &cookie)?;
            Ok(res)
        }
    }
}

fn refused(app: &App, req: &Req, action: &'static str, name: Option<&str>, r: OidcRefused) -> Fail {
    refuse_known(app, req, action, name, r.identity.as_deref(), r.error)
}

// ----- The first link to a directory account

fn link_account(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let mut input: MicrosoftLinkRequest = req.json()?;
    let ticket = Secret::new(std::mem::take(&mut input.ticket));
    let username = std::mem::take(&mut input.username);
    let password = Secret::new(std::mem::take(&mut input.password));
    let browser = browser_of(req);
    let browser = browser.as_ref().map_or("", Secret::expose);
    let auth = app.auth()?;
    auth.not_off(MICROSOFT)?;
    let first = auth
        .sign_in
        .oidc_link(ticket.expose(), browser, &username, &password, req.ip);
    let first = wait(first).map_err(|r| refused(app, req, LINK, Some(&username), r))?;
    let link = first.link.as_ref().ok_or_else(Fail::internal)?;
    let who = &first.principal;
    let event = AuditEvent::new(LINK, Outcome::Success)
        .target(&who.id, Some(&who.login))
        .detail("microsoft", &link.microsoft.id)
        .detail("next", if first.enrolled { "code" } else { "enrolment" });
    app.vault.kv_write(
        &req.ctx,
        Vec::from_iter(people::seen(app, who)?),
        vec![event],
    )?;
    ok(&MicrosoftLinkFactor {
        ticket: first.ticket.expose().to_owned(),
        enrolled: first.enrolled,
        microsoft: name_of(&link.microsoft),
        directory: who.login.clone(),
        needs_administrator: link.needs_administrator,
    })
}

/// For the answer to the code that ends a link.
pub(super) fn link(l: &LinkResult) -> MicrosoftLink {
    match l {
        LinkResult::Made => MicrosoftLink {
            made: true,
            waits_until: None,
        },
        LinkResult::Waiting { ends_at } => MicrosoftLink {
            made: false,
            waits_until: Some(*ends_at),
        },
    }
}

fn links(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let auth = app.auth()?;
    if auth.trial.is_none() {
        return page(Vec::<MicrosoftLinkInfo>::new());
    }
    let (_, token) = req.session()?;
    let all = auth.sign_in.oidc_link_requests(token.expose())?;
    let shown = all.into_iter().map(|l| MicrosoftLinkInfo {
        microsoft: l.microsoft,
        microsoft_name: l.microsoft_name,
        microsoft_display: l.microsoft_display,
        account: l.account,
        account_login: l.account_login,
        account_mail: l.account_mail,
        account_display: l.account_display,
        requested_at: l.requested_at,
        ends_at: l.ends_at,
    });
    page(shown.collect())
}

/// One administrator confirms or refuses exactly the pair that was on the screen. `sv-auth` makes sure that it is
/// somebody else than the person of the link. A link gives the rights of one account to the other, so only an owner
/// confirms one that touches an owner. Refusing opens nothing.
fn decide_link(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let mut d: MicrosoftLinkDecision = req.json()?;
    if d.accept {
        people::guard(app, &req.ctx, &[&d.microsoft, &d.account], CONFIRM)?;
    }
    let typed = Typed::new(d.code.take().unwrap_or_default(), d.next_code.take());
    let auth = app.auth()?;
    let (_, token) = req.session()?;
    let (token, sign_in) = (token.expose(), &auth.sign_in);
    let event = AuditEvent::new(CONFIRM, Outcome::Success)
        .target(&d.microsoft, None)
        .detail("account", &d.account)
        .detail("accept", d.accept);
    let to = if d.accept {
        Change::Put(Table::PersonLink)
    } else {
        Change::Delete(Table::LinkRequest)
    };
    let refused = |e| refuse(app, req, CONFIRM, None, e);
    audited_or(app, &req.ctx, to, event, refused, || {
        if d.accept {
            let (microsoft, account) = (&d.microsoft, &d.account);
            return wait(sign_in.oidc_confirm_link(
                token,
                typed.codes(),
                microsoft,
                account,
                req.ip,
            ));
        }
        if sign_in.oidc_refuse_link(token, &d.microsoft, &d.account)? {
            Ok(())
        } else {
            Err(AuthError::from(Refusal::LinkRequestUnknown))
        }
    })?;
    links(app, req)
}

// ----- Signing keys

fn shown(app: &App, k: SigningKey) -> Result<MicrosoftKeyInfo, Fail> {
    let names = |ids: &[String]| -> Result<Vec<String>, Fail> {
        ids.iter()
            .map(|id| Ok(people::get(&app.vault, id)?.map_or_else(|| id.clone(), |p| p.login)))
            .collect()
    };
    let (by, reported_by) = (names(&k.by)?, names(&k.reported_by)?);
    let accepted = k.state == KeyState::Accepted;
    // It would be accepted by now, if one of them were an owner and another key were accepted already.
    let needs_owner = k.state == KeyState::Reported && reported_by.len() >= 2;
    Ok(MicrosoftKeyInfo {
        kid: k.kid,
        fingerprint: k.fingerprint,
        state: match k.state {
            KeyState::Reported => MicrosoftKeyState::Reported,
            KeyState::Accepted if reported_by.is_empty() => MicrosoftKeyState::Accepted,
            KeyState::Accepted => MicrosoftKeyState::Leaving,
            KeyState::Removed => MicrosoftKeyState::Removed,
        },
        reported_by,
        needs_owner,
        first_seen: k.since,
        last_seen: k.since,
        accepted_at: accepted.then_some(k.since),
        accepted_by: if accepted { by } else { Vec::new() },
    })
}

fn keys(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let auth = app.auth()?;
    if auth.trial.is_none() {
        return page(Vec::<MicrosoftKeyInfo>::new());
    }
    let (_, token) = req.session()?;
    let all = auth.sign_in.oidc_keys(token.expose())?;
    let all: Result<Vec<_>, _> = all.into_iter().map(|k| shown(app, k)).collect();
    page(all?)
}

/// The list that the browser of an administrator read at Microsoft. A report alone makes no key trusted, nor do two
/// without an owner; the keys in the answer say so with `needs_owner`.
///
/// With `quiet=1` a page reports by itself, once a day. The answer is empty then, because reading the keys counts as use
/// of the session.
fn report_keys(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let mut list: Value = req.json()?;
    let entries = list.get_mut("keys").and_then(Value::as_array_mut);
    for entry in entries.ok_or_else(Fail::invalid)? {
        // The page may leave out the kind, which is always the same. Everything else that is given is checked.
        if let Some(entry) = entry.as_object_mut() {
            entry.entry("kty").or_insert_with(|| json!("RSA"));
        }
    }
    let list = serde_json::to_string(&list).map_err(|_| Fail::internal())?;
    let auth = app.auth()?;
    // A key can be gone while its sessions are not: the end of an earlier report failed.
    auth.sign_in.close_unbacked_sessions()?;
    let (_, token) = req.session()?;
    let done = wait(auth.sign_in.oidc_report_keys(token.expose(), &list));
    let done = done.map_err(|e| match e.refusal() {
        Some(Refusal::InvalidInput) => {
            refuse(app, req, REPORT, None, e);
            Fail::invalid_because(
                "This is not a list of signing keys of Microsoft for this tenant.",
            )
        }
        _ => refuse(app, req, REPORT, None, e),
    })?;
    let event = AuditEvent::new(REPORT, Outcome::Success)
        .detail("reported", done.reported.len())
        .detail("accepted", done.accepted.len())
        .detail("waiting_for_owner", done.waiting.len())
        .detail("removed", done.removed.len());
    app.vault.record(&req.ctx, event)?;
    if req.query("quiet").as_deref() == Some("1") {
        return dispatch::done();
    }
    keys(app, req)
}

/// Whoever brings a key in can sign in as anybody, also as an owner. So only an owner accepts one. An administrator may
/// take one away, which closes something and opens nothing.
fn decide_key(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let mut d: MicrosoftKeyDecision = req.json()?;
    if d.accept {
        people::owner(app, &req.ctx, DECIDE)?;
    }
    let typed = Typed::new(std::mem::take(&mut d.code), d.next_code.take());
    let auth = app.auth()?;
    let (_, token) = req.session()?;
    let (token, sign_in) = (token.expose(), &auth.sign_in);
    // The second try to remove a key does not find it, but its sessions can still be open.
    sign_in.close_unbacked_sessions()?;
    let known = sign_in.oidc_keys(token)?;
    let kid = req.param("kid");
    if !known
        .iter()
        .any(|k| k.kid == kid && k.fingerprint == d.fingerprint)
    {
        return Err(Fail::not_found());
    }
    let event = AuditEvent::new(DECIDE, Outcome::Success)
        .target(&d.fingerprint, Some(kid))
        .detail("accept", d.accept);
    let to = Change::Put(Table::OidcKeys);
    let refused = |e| refuse(app, req, DECIDE, None, e);
    audited_or(app, &req.ctx, to, event, refused, || {
        if d.accept {
            let asked = [d.fingerprint.clone()];
            let accepted = sign_in.oidc_accept_keys(token, typed.codes(), &asked, None, req.ip);
            wait(accepted).map(drop)
        } else {
            let removed = sign_in.oidc_remove_key(token, typed.codes(), &d.fingerprint, req.ip);
            removed.map(drop)
        }
    })?;
    keys(app, req)
}
