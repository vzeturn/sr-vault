//! Sign-in and sign-out of people and machines (SPEC sections 5 to 7).
//!
//! A sign-in succeeds only when its audit record is on the disk: without it the new session is closed again.
//! A refused one is recorded with the reason and a fingerprint of the typed name, because people type passwords
//! into the wrong field.
use super::{Access, Route, SMALL, microsoft, sign_in};
use crate::authstore::{Change, audited};
use crate::back::HOME;
use crate::dispatch::{self, COOKIE, CSRF_HEADER, Req, bucket, done, ok, set_cookie};
use crate::error::Fail;
use crate::identity::LOCAL;
use crate::limits::Pool;
use crate::opened::{close, or_closed};
use crate::setup::wait;
use crate::state::{App, Auth};
use crate::way_in::{is_owner, keep_a_way_in};
use crate::withdrawals::{settle, taking};
use crate::{first_owner, identity, people, settings};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;
use std::time::Instant;
use sv_auth::machine::MachineIdentity;
use sv_auth::saml::{BROWSER_COOKIE, SamlStart};
use sv_auth::session::{NewSession, Session, StepUpPurpose as Purpose};
use sv_auth::signin::{Realm, SamlOutcome};
use sv_auth::store::Table;
use sv_auth::totp::{Codes, ENROL_CODE_TTL_MS};
use sv_auth::{AuthError, Refusal, Secret};
use sv_core::{AuditEvent, Context};
use sv_types::{
    AuthMethod, EnrolCode, EnrolCodeRequest, MachineJwtSignIn, MachineSignIn, MachineToken, Me,
    NextFactor, Outcome, PasswordSignIn, SamlStepUpRequest, SamlStepUpStart, SignedIn,
    StepUpPurpose, StepUpRequest, SubjectKind, SystemRole, TotpAnswer, TotpEnrolRequest,
    TotpEnrolment,
};
use zeroize::Zeroizing;

/// Answers of an identity provider hold two signatures, certificates and up to 150 groups.
const SAML_ANSWER: usize = 256 * 1024;

pub static ROUTES: &[Route] = &[
    Route::get(
        "/api/v1/auth/methods",
        Access::Open("the sign-in page shows them"),
        methods,
    )
    .in_setup()
    .pool(Pool::Open),
    Route::get(
        "/api/v1/auth/saml/start",
        Access::Open("sends the browser to the identity provider"),
        saml_start,
    )
    .pool(Pool::SignIn)
    .no_record("opens nothing; the answer of the identity provider is recorded"),
    Route::post(
        "/api/v1/auth/saml/step-up",
        Access::Person("confirms the own session at the identity provider"),
        "auth.step_up_start",
        saml_step_up,
    )
    .pool(Pool::SignIn)
    .json(SMALL),
    Route::post(
        "/api/v1/auth/saml/acs",
        Access::Open("carries the signed answer of the identity provider"),
        "auth.sign_in",
        saml_finish,
    )
    .pool(Pool::SignIn)
    .form(SAML_ANSWER)
    .before(|app, _| match app.auth()?.saml {
        Some(_) => Ok(()),
        None => Err(Fail::not_configured()),
    }),
    Route::get(
        "/api/v1/auth/saml/metadata",
        Access::Roles(&[SystemRole::Owner, SystemRole::Admin]),
        saml_metadata,
    ),
    Route::post(
        "/api/v1/auth/ldap",
        Access::Open("carries name and password"),
        "auth.password",
        |app, req| password(app, req, Realm::Directory),
    )
    .pool(Pool::SignIn)
    .json(SMALL),
    Route::post(
        "/api/v1/auth/local",
        Access::Open("carries name and password"),
        "auth.password",
        |app, req| password(app, req, Realm::BreakGlass),
    )
    .in_setup()
    .pool(Pool::SignIn)
    .json(SMALL),
    Route::post(
        "/api/v1/auth/totp",
        Access::Open("carries the ticket of the first factor and a code"),
        "auth.sign_in",
        totp,
    )
    .in_setup()
    .pool(Pool::SignIn)
    .json(SMALL),
    Route::post(
        "/api/v1/auth/totp/enrol",
        Access::Open(
            "carries the ticket of the first factor and a code of an administrator, or a session",
        ),
        "auth.enrol",
        enrol,
    )
    .in_setup()
    .pool(Pool::SignIn)
    .json(SMALL),
    Route::post(
        "/api/v1/auth/step-up",
        Access::Person("confirms the own session"),
        "auth.step_up",
        step_up,
    )
    .in_setup()
    .json(SMALL),
    Route::post(
        "/api/v1/auth/logout",
        Access::Person("ends the own session"),
        "auth.sign_out",
        logout,
    )
    .in_setup(),
    Route::get(
        "/api/v1/auth/me",
        Access::Person("shows the own session"),
        me,
    )
    .in_setup(),
    Route::post(
        "/api/v1/auth/enrol-codes",
        Access::Roles(&[SystemRole::Owner, SystemRole::Admin]),
        "auth.enrol_code",
        enrol_code,
    )
    .json(SMALL)
    .step_up(),
    Route::post(
        "/api/v1/auth/machine/jwt",
        Access::Open("carries a signed token of a machine"),
        "auth.machine",
        machine_token,
    )
    .pool(Pool::MachineSignIn)
    .json(SMALL),
    Route::post(
        "/api/v1/auth/machine",
        Access::Open("carries the credentials of a machine"),
        "auth.machine",
        machine,
    )
    .pool(Pool::MachineSignIn)
    .json(SMALL),
];

/// Records why a sign-in was refused and gives the answer, which says less.
pub(super) fn refuse(
    app: &App,
    req: &Req,
    action: &'static str,
    name: Option<&str>,
    e: AuthError,
) -> Fail {
    refuse_known(app, req, action, name, None, e)
}

/// `identity`: the account that was proved before the refusal.
pub(super) fn refuse_known(
    app: &App,
    req: &Req,
    action: &'static str,
    name: Option<&str>,
    identity: Option<&str>,
    e: AuthError,
) -> Fail {
    let why = e.audit_reason();
    let outcome = match e {
        // Guesses that nobody looked at are only counted: they can be many.
        AuthError::Throttled { .. } | AuthError::Overloaded => {
            let event = AuditEvent::new(action, Outcome::Denied).detail("why", why);
            app.denials.count(&req.ctx, event);
            return e.into();
        }
        AuthError::Refused(_) | AuthError::StepUpTooOld { .. } => Outcome::Denied,
        _ => Outcome::Failure,
    };
    let mut event = AuditEvent::new(action, outcome).detail("why", why);
    if let Some(identity) = identity {
        event = event.target(identity, None);
    }
    if let Some(print) = name.and_then(|n| app.vault.fingerprint(&n.trim().to_lowercase()).ok()) {
        event = event.detail("name_fingerprint", print);
    }
    app.refused(&req.ctx, event);
    e.into()
}

/// A route that is open to everybody and takes a session too checks by itself that its own page asks.
fn own_page(
    app: &App,
    req: &Req,
    ctx: &Context,
    session: &Session,
    action: &'static str,
) -> Result<(), Fail> {
    session.check_csrf(req.header(CSRF_HEADER)).map_err(|e| {
        let event = AuditEvent::new(action, Outcome::Denied).detail("why", "csrf");
        app.refused(ctx, event);
        e.into()
    })
}

/// People type codes with spaces, as the app shows them.
fn typed(code: String) -> Secret {
    let raw = Secret::new(code);
    Secret::new(raw.expose().split_whitespace().collect())
}

/// One code, or two that the app shows one after the other.
pub(super) struct Typed(Secret, Option<Secret>);
impl Typed {
    pub(super) fn new(code: String, next: Option<String>) -> Self {
        Self(typed(code), next.map(typed).filter(|c| !c.is_empty()))
    }
    pub(super) fn codes(&self) -> Codes<'_> {
        Codes {
            code: self.0.expose(),
            next: self.1.as_ref().map(Secret::expose),
        }
    }
}

const fn purpose_name(p: Purpose) -> &'static str {
    match p {
        Purpose::Critical => "critical",
        Purpose::Enrol => "enrol",
    }
}

pub(super) fn describe(app: &App, session: &Session, wrong_codes: u32) -> Result<Me, Fail> {
    let who = &session.principal;
    Ok(Me {
        id: who.id.clone(),
        display: who.display.clone(),
        method: who.method,
        roles: app.vault.roles(&identity::actor(who))?,
        groups: who.groups.clone(),
        csrf: session.csrf.expose().to_owned(),
        expires_at: session.expires_at,
        step_up_until: session.step_up_until,
        enrol_until: session.enrol_until,
        wrong_codes,
    })
}

/// The session cookie. SameSite=Lax, because the way back from the identity provider starts on another site.
fn session_cookie(token: &str, rest: &str) -> Secret {
    Secret::new(format!(
        "{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Lax{rest}"
    ))
}

/// Last step of every sign-in of a person: the record, the end of the session before, the cookie.
pub(super) fn opened(
    app: &App,
    auth: &Auth,
    req: &Req,
    new: &NewSession,
    event: AuditEvent,
    mut answer: impl FnMut(&Session) -> Result<Response, Fail>,
) -> Result<Response, Fail> {
    let who = &new.session.principal;
    let ctx = identity::signed_in(&req.ctx, &new.session);
    let mut event = event.target(&who.id, Some(&who.login));
    if new.wrong_codes > 0 {
        event = event.detail("wrong_codes", new.wrong_codes);
    }
    let sessions = auth.sign_in.sessions();
    let finish = || {
        app.vault
            .kv_write(&ctx, Vec::from_iter(people::seen(app, who)?), vec![event])?;
        app.limiter.known.add(req.ip, Instant::now());
        let mut res = answer(&new.session)?;
        set_cookie(&mut res, &session_cookie(new.token.expose(), ""))?;
        Ok(res)
    };
    let res = or_closed(sessions, new.token.expose(), finish)?;
    if let Some(before) = dispatch::cookie(&req.headers, COOKIE) {
        close(sessions, before.expose());
    }
    Ok(res)
}

fn methods(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    ok(&app.auth()?.methods)
}

pub(super) fn redirect(to: &str) -> Result<Response, Fail> {
    let mut to = HeaderValue::from_str(to).map_err(|_| Fail::internal())?;
    to.set_sensitive(true);
    let mut res = StatusCode::SEE_OTHER.into_response();
    res.headers_mut().insert(header::LOCATION, to);
    Ok(res)
}

/// Notes the page that the person asked for, under the state of this one way to the identity provider.
fn come_back(app: &App, begun: &SamlStart, page: Option<String>) {
    let url = begun.redirect_url.expose();
    let query = url.split_once('?').map_or("", |(_, q)| q);
    if let Some((_, state)) =
        form_urlencoded::parse(query.as_bytes()).find(|(k, _)| k == "RelayState")
    {
        app.returns.keep(&state, page, app.now());
    }
}

/// Only for a new sign-in: a link that a stranger sends must never confirm an open session, see [`saml_step_up`].
fn saml_start(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let auth = app.auth()?;
    auth.not_off(settings::SAML)?;
    let browser = dispatch::cookie(&req.headers, BROWSER_COOKIE);
    let browser = browser.as_ref().map(Secret::expose);
    if req.query("step_up").is_some() {
        return Err(Fail::invalid());
    }
    let begun = auth.sign_in.saml_start(req.ip, browser)?;
    come_back(app, &begun, req.query("return"));
    let mut res = redirect(begun.redirect_url.expose())?;
    set_cookie(&mut res, &begun.set_cookie())?;
    Ok(res)
}

/// Asks for a fresh confirmation of the open session. The page has shown its CSRF token; it goes to `url` then.
fn saml_step_up(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let mut input: SamlStepUpRequest = req.json()?;
    let return_to = std::mem::take(&mut input.return_to);
    let purpose = match input.purpose {
        StepUpPurpose::Critical => Purpose::Critical,
        StepUpPurpose::Enrol => Purpose::Enrol,
    };
    let auth = app.auth()?;
    auth.not_off(settings::SAML)?;
    let (_, token) = req.session()?;
    let browser = dispatch::cookie(&req.headers, BROWSER_COOKIE);
    let browser = browser.as_ref().map(Secret::expose);
    let begun = auth
        .sign_in
        .saml_step_up(token.expose(), purpose, req.ip, browser)?;
    come_back(app, &begun, return_to);
    let event = AuditEvent::new("auth.step_up_start", Outcome::Success)
        .detail("purpose", purpose_name(purpose));
    app.vault.record(&req.ctx, event)?;
    let mut res = ok(&SamlStepUpStart {
        url: begun.redirect_url.expose().to_owned(),
    })?;
    set_cookie(&mut res, &begun.set_cookie())?;
    Ok(res)
}

/// The form post of the identity provider. A person looks at the answer, so a refusal goes back to the page with the
/// public code of the reason (`/?refused=step_up_too_old`). The clock goes to the log: when it is wrong, confirmations
/// fail and nobody sees why.
fn saml_finish(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let field = |name: &str| {
        form_urlencoded::parse(&req.body)
            .find(|(k, _)| k == name)
            .map(|(_, v)| Zeroizing::new(v.into_owned()))
            .ok_or_else(Fail::invalid)
    };
    let (response, state) = (field("SAMLResponse")?, field("RelayState")?);
    let browser = dispatch::cookie(&req.headers, BROWSER_COOKIE);
    let browser = browser.as_ref().map_or("", Secret::expose);
    let auth = app.auth()?;
    auth.not_off(settings::SAML)?;
    let page = app.returns.take(&state, app.now());
    match auth.sign_in.saml_finish(&response, &state, browser) {
        Ok(SamlOutcome::SignedIn {
            session,
            signer,
            clock,
        }) => {
            tracing::info!(%clock, "sign-in at the identity provider");
            let event = AuditEvent::new("auth.sign_in", Outcome::Success).detail("signer", signer);
            opened(app, &auth, req, &session, event, |_| redirect(&page))
        }
        Ok(SamlOutcome::FactorNeeded {
            first,
            signer,
            clock,
        }) => {
            tracing::info!(%clock, "sign-in at the identity provider without a proved second factor");
            let event = AuditEvent::new("auth.saml", Outcome::Success).detail("signer", signer);
            sign_in::note_first(app, req, &first, event)?;
            sign_in::ask_after_saml(&first)
        }
        Ok(SamlOutcome::SteppedUp {
            session,
            purpose,
            signer,
            clock,
        }) => {
            tracing::info!(%clock, "confirmation at the identity provider");
            let ctx = identity::signed_in(&req.ctx, &session);
            let event = AuditEvent::new("auth.step_up", Outcome::Success)
                .detail("signer", signer)
                .detail("purpose", purpose_name(purpose));
            if let Err(e) = app.vault.record(&ctx, event) {
                // The token is not here (the browser sends no cookie along), so every session of the person ends.
                auth.sign_in.sessions().close_all(&session.principal.id)?;
                return Err(e.into());
            }
            redirect(&page)
        }
        Err(e) => {
            if let AuthError::StepUpTooOld { clock } = &e {
                tracing::warn!(%clock, "confirmation at the identity provider refused");
            }
            let action = match e.refusal() {
                Some(Refusal::StepUpTooOld | Refusal::StepUpMismatch) => "auth.step_up",
                _ => "auth.sign_in",
            };
            let code = e.refusal().map(|_| e.public_code());
            let fail = refuse(app, req, action, None, e);
            match code {
                Some(code) => redirect(&format!("{HOME}?refused={code}")),
                None => Err(fail),
            }
        }
    }
}

fn saml_metadata(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    let auth = app.auth()?;
    auth.not_off(settings::SAML)?;
    let saml = auth.saml.as_ref().ok_or_else(Fail::not_configured)?;
    let kind = [(header::CONTENT_TYPE, "application/samlmetadata+xml")];
    Ok((kind, saml.metadata_xml()?).into_response())
}

fn password(app: &Arc<App>, req: &Req, realm: Realm) -> Result<Response, Fail> {
    let mut input: PasswordSignIn = req.json()?;
    let username = std::mem::take(&mut input.username);
    let password = Secret::new(std::mem::take(&mut input.password));
    let auth = app.auth()?;
    if realm == Realm::Directory {
        auth.not_off(settings::LDAP)?;
    }
    let first = wait(auth.sign_in.password(realm, &username, &password, req.ip))
        .map_err(|e| refuse(app, req, "auth.password", Some(&username), e))?;
    let who = &first.principal;
    let event = AuditEvent::new("auth.password", Outcome::Success)
        .target(&who.id, Some(&who.login))
        .detail("next", if first.enrolled { "code" } else { "enrolment" });
    app.vault.kv_write(
        &req.ctx,
        Vec::from_iter(people::seen(app, who)?),
        vec![event],
    )?;
    ok(&NextFactor {
        ticket: first.ticket.expose().to_owned(),
        enrolled: first.enrolled,
    })
}

/// The code of an enrolled person, or the first code of an enrolment. The ticket knows which of the two it is for.
fn totp(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let mut input: TotpAnswer = req.json()?;
    let ticket = Secret::new(std::mem::take(&mut input.ticket));
    let typed = Typed::new(std::mem::take(&mut input.code), input.next_code.take());
    let _turn = first_owner::turn_of_owner(app);
    let auth = app.auth()?;
    let sign_in = &auth.sign_in;
    first_owner::follow_the_clock(app, &auth, &req.ctx, ticket.expose())?;
    let refused = |e| refuse(app, req, "auth.sign_in", None, e);
    let mut enrolled = false;
    let new = match sign_in.second_factor(ticket.expose(), typed.codes(), req.ip) {
        Err(AuthError::Refused(Refusal::TicketInvalid)) => {
            enrolled = true;
            let code = typed.codes().code;
            sign_in
                .enrol_confirm(ticket.expose(), code, req.ip)
                .map_err(|e| {
                    // A clock that is hours off would keep the first owner out. The try is refused all the same.
                    let wrong = matches!(e, AuthError::Refused(Refusal::BadTotp));
                    let refused = refused(e);
                    (wrong && app.setup_is_open())
                        .then(|| sign_in.enrolment_off_by(ticket.expose(), code).ok()?)
                        .flatten()
                        .map_or(refused, Fail::clock_differs)
                })?
        }
        // Whoever has only the password must not hear what is wrong with the digits (PA15).
        other => other.map_err(refused)?,
    };
    let mut event = AuditEvent::new("auth.sign_in", Outcome::Success);
    let link = new.link.as_ref().map(microsoft::link);
    if let Some(l) = &link {
        event = event.detail("link", if l.made { "made" } else { "waits" });
    }
    opened(app, &auth, req, &new, event, |s| {
        first_owner::signed_in(app, &req.ctx, &s.principal.id, enrolled)?;
        ok(&SignedIn {
            me: describe(app, s, new.wrong_codes)?,
            link: link.clone(),
        })
    })
}

fn enrol(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    const ACTION: &str = "auth.enrol";
    let mut input: TotpEnrolRequest = req.json()?;
    let ticket = Secret::new(std::mem::take(&mut input.ticket));
    let code = input
        .enrol_code
        .take()
        .map(|c| Secret::new(c.trim().to_owned()));
    let _turn = first_owner::turn_of_owner(app);
    let auth = app.auth()?;
    let (ctx, begun) = match code.filter(|c| !c.is_empty()) {
        // Signed in at Microsoft without a second factor so far: the session stands for the first factor.
        Some(code) if ticket.is_empty() => {
            let (session, token) = dispatch::person(app, req, true)?;
            let ctx = identity::signed_in(&req.ctx, &session);
            own_page(app, req, &ctx, &session, ACTION)?;
            let begun = auth
                .sign_in
                .oidc_enrol_begin(token.expose(), code.expose(), req.ip);
            (ctx, wait(begun))
        }
        Some(code) if app.setup_is_open() => {
            let begun = first_owner::enrol(app, &auth, req, ticket.expose(), code.expose())?;
            (req.ctx.clone(), begun)
        }
        Some(code) => {
            let sign_in = &auth.sign_in;
            let begun = sign_in.enrol_begin(ticket.expose(), code.expose(), req.ip);
            (req.ctx.clone(), begun)
        }
        None => {
            let (session, _) = dispatch::person(app, req, true)?;
            let ctx = identity::signed_in(&req.ctx, &session);
            own_page(app, req, &ctx, &session, ACTION)?;
            (ctx, auth.sign_in.enrol_from_session(&session))
        }
    };
    let begun = begun.map_err(|e| refuse(app, req, ACTION, None, e))?;
    app.vault
        .record(&ctx, AuditEvent::new(ACTION, Outcome::Success))?;
    ok(&TotpEnrolment {
        ticket: begun.ticket.expose().to_owned(),
        secret_base32: begun.enrolment.secret_base32.expose().to_owned(),
        otpauth_uri: begun.enrolment.uri.expose().to_owned(),
    })
}

fn step_up(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    const ACTION: &str = "auth.step_up";
    let mut input: StepUpRequest = req.json()?;
    let typed = Typed::new(std::mem::take(&mut input.code), input.next_code.take());
    let (_, token) = req.session()?;
    let auth = app.auth()?;
    let session = auth
        .sign_in
        .step_up_totp(token.expose(), typed.codes(), req.ip)
        .map_err(|e| refuse(app, req, ACTION, None, e))?;
    or_closed(auth.sign_in.sessions(), token.expose(), || {
        let event = AuditEvent::new(ACTION, Outcome::Success);
        Ok(app.vault.record(&req.ctx, event)?)
    })?;
    ok(&describe(app, &session, 0)?)
}

fn logout(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let (_, token) = req.session()?;
    // The session ends in any case; a storage that fails is reported after that.
    app.auth()?.sign_in.sessions().close(token.expose())?;
    app.vault
        .record(&req.ctx, AuditEvent::new("auth.sign_out", Outcome::Success))?;
    let mut res = done()?;
    set_cookie(&mut res, &session_cookie("", "; Max-Age=0"))?;
    Ok(res)
}

fn me(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    ok(&describe(app, req.session()?.0, 0)?)
}

/// A one-time code for the first enrolment. For somebody who is enrolled (lost phone) the old factor and every open
/// session end first.
fn enrol_code(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    const ACTION: &str = "auth.enrol_code";
    let input: EnrolCodeRequest = req.json()?;
    let _turn = app.accounts();
    settle(app)?;
    let who = people::find(&app.vault, &input.username)?;
    people::guard(app, &req.ctx, &[&who.id], ACTION)?;
    let auth = app.auth()?;
    let sign_in = &auth.sign_in;
    let factor = match who.method {
        AuthMethod::BreakGlass => who.id.clone(),
        _ => sign_in.people().person_of(&who.id)?,
    };
    let enrolled = sign_in.totp().is_enrolled(&factor)?;
    if let Some(id) = who.id.strip_prefix(LOCAL).filter(|_| enrolled)
        && is_owner(app, &req.ctx, id)?
    {
        keep_a_way_in(app, &auth, &req.ctx, id)?;
    }
    let event = AuditEvent::new(ACTION, Outcome::Success)
        .target(&who.id, Some(&who.login))
        .detail("replaces_factor", enrolled);
    let code = taking(app, SubjectKind::User, &[&who.id], || {
        if enrolled {
            // Taking a factor away counts by itself, also when the code after it fails.
            let reset = AuditEvent::new("auth.factor_reset", Outcome::Success)
                .target(&who.id, Some(&who.login));
            audited(app, &req.ctx, Change::Delete(Table::Totp), reset, || {
                sign_in.reset_factor(&who.id)
            })?;
        }
        audited(app, &req.ctx, Change::Put(Table::EnrolCode), event, || {
            sign_in.issue_enrol_code(&who.id)
        })
    })?;
    ok(&EnrolCode {
        code: code.expose().to_owned(),
        expires_at: app.now() + ENROL_CODE_TTL_MS,
    })
}

/// With a signed token of the platform the job runs on, and the name or the role id of the machine.
fn machine_token(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let auth = app.auth()?;
    let mut input: MachineJwtSignIn = req.json()?;
    let name = std::mem::take(&mut input.machine);
    let role_id = std::mem::take(&mut input.role_id);
    let token = Secret::new(std::mem::take(&mut input.token));
    let check = || {
        app.issuer_keys.sign_in(
            &auth.machines,
            app.hooks.clock.as_ref(),
            (&role_id, &name),
            token.expose(),
            req.ip,
        )
    };
    let found = app.machine_tries.run(&app.limiter.known, req.ip, check);
    let asked = if name.is_empty() { &role_id } else { &name };
    machine_session(app, req, &auth, Some(asked), found)
}

/// With role id and secret id, or with an empty body and a client certificate.
fn machine(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let auth = app.auth()?;
    let (name, found) = if req.body.is_empty() {
        let leaf = req.certificate.as_ref().ok_or_else(Fail::invalid)?;
        let check = || auth.machines.check_certificate(leaf, req.ip);
        (
            None,
            app.machine_tries.run(&app.limiter.known, req.ip, check),
        )
    } else {
        let mut input: MachineSignIn = req.json()?;
        let role_id = std::mem::take(&mut input.role_id);
        let secret_id = Secret::new(std::mem::take(&mut input.secret_id));
        let check = || auth.machines.check_secret(&role_id, &secret_id, req.ip);
        let found = app.machine_tries.run(&app.limiter.known, req.ip, check);
        (Some(role_id), found)
    };
    machine_session(app, req, &auth, name.as_deref(), found)
}

/// The session of a machine that proved itself, or the one answer for every refusal.
fn machine_session(
    app: &App,
    req: &Req,
    auth: &Auth,
    name: Option<&str>,
    found: Result<MachineIdentity, AuthError>,
) -> Result<Response, Fail> {
    const ACTION: &str = "auth.machine";
    let who = found.map_err(|e| refuse(app, req, ACTION, name, e))?;
    bucket(app, &who.principal, true)?;
    let sessions = auth.sign_in.sessions();
    let new = sessions.open_machine(&who)?;
    let ctx = identity::signed_in(&req.ctx, &new.session);
    or_closed(sessions, new.token.expose(), || {
        let event = AuditEvent::new(ACTION, Outcome::Success);
        Ok(app.vault.record(&ctx, event)?)
    })?;
    app.limiter.known.add(req.ip, Instant::now());
    let left = (new.session.expires_at - app.now()).max(0) / 1000;
    ok(&MachineToken {
        token: new.token.expose().to_owned(),
        expires_in: u32::try_from(left).unwrap_or(u32::MAX),
    })
}
