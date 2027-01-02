//! Settings of the sign-in and of the forwarding. Whoever can change where people sign in can become anybody, so only
//! owners do, with a fresh second factor.
use super::{Access, NORMAL, Route};
use crate::config_changes::{self, Change, Step};
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::settings::{self as stored, LDAP, SAML, SESSION, SSO, SYSLOG};
use crate::setup::wait;
use crate::sign_in_rules;
use crate::state::App;
use crate::{microsoft, outbound, syslog};
use axum::response::Response;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::Arc;
use sv_auth::ldap::{LdapDirectory, host_and_port};
use sv_auth::saml::SamlService;
use sv_auth::session::SessionPolicy;
use sv_auth::store::MemoryStore;
use sv_auth::{AuthError, Store};
use sv_core::AuditEvent;
use sv_readiness::Fault;
use sv_types::{
    LdapMode, LdapSettings, Outcome, SamlSettings, SessionSettings, SsoSettings, SyslogSettings,
    SystemRole, TestResult,
};
use zeroize::Zeroize as _;

pub(super) const READERS: Access =
    Access::Roles(&[SystemRole::Owner, SystemRole::Admin, SystemRole::Auditor]);
pub(super) const OWNER: Access = Access::Roles(&[SystemRole::Owner]);
pub(super) const SETTERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Admin]);
pub const CHANGE: &str = "settings.change";
pub(super) const TEST: &str = "settings.test";

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/settings/saml", READERS, |app, _| ok(&saml(app)?)),
    Route::put("/api/v1/settings/saml", OWNER, CHANGE, put_saml).step_up(),
    Route::post("/api/v1/settings/saml/test", OWNER, TEST, test_saml)
        .json(NORMAL)
        .step_up(),
    Route::get("/api/v1/settings/sso", READERS, |app, _| {
        ok(&stored::sso(&app.vault)?)
    }),
    Route::put("/api/v1/settings/sso", OWNER, CHANGE, put_sso).step_up(),
    Route::get("/api/v1/settings/ldap", READERS, |app, _| {
        let Hidden(s) = &mut ldap(app)?;
        wipe(s);
        ok(s)
    }),
    Route::put("/api/v1/settings/ldap", OWNER, CHANGE, put_ldap).step_up(),
    Route::post("/api/v1/settings/ldap/test", OWNER, TEST, test_ldap)
        .json(NORMAL)
        .step_up(),
    Route::get("/api/v1/settings/session", READERS, |app, _| {
        ok(&session(app)?)
    }),
    Route::put("/api/v1/settings/session", SETTERS, CHANGE, put_session).step_up(),
    Route::get("/api/v1/settings/syslog", READERS, |app, _| {
        ok(&syslog::settings_shown(app)?)
    }),
    Route::put("/api/v1/settings/syslog", OWNER, CHANGE, put_syslog).step_up(),
    Route::post("/api/v1/settings/syslog/test", OWNER, TEST, test_syslog)
        .json(NORMAL)
        .step_up(),
];

/// The settings of the directory with the password of its account, which goes when they go.
struct Hidden(LdapSettings);
fn wipe(s: &mut LdapSettings) {
    if let Some(mut p) = s.bind_password.take() {
        p.zeroize();
    }
}
impl Drop for Hidden {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Names of the fields that are different, for the audit. Never a value: one could be a password.
pub(super) fn changed<T: Serialize>(old: &T, new: &T) -> Result<String, Fail> {
    let fields = |v: &T| match serde_json::to_value(v) {
        Ok(Value::Object(o)) => Ok(o),
        _ => Err(Fail::internal()),
    };
    let (old, new) = (fields(old)?, fields(new)?);
    let names: BTreeSet<_> = old.keys().chain(new.keys()).collect();
    let names = names.into_iter().filter(|k| old.get(*k) != new.get(*k));
    Ok(names.map(String::as_str).collect::<Vec<_>>().join(", "))
}

pub(super) fn save<T: Serialize>(
    app: &App,
    req: &Req,
    name: &str,
    old: &T,
    new: &T,
) -> Result<Option<Response>, Fail> {
    let event = AuditEvent::new(CHANGE, Outcome::Success)
        .target(name, None)
        .detail("changed", changed(old, new)?);
    let secrets: &[&str] = if name == LDAP {
        &["bind_password"]
    } else {
        &[]
    };
    let change = Change {
        what: name,
        old,
        new,
        secrets,
        refs: &[],
        file: None,
    };
    let write = match config_changes::prepare(app, req, change)? {
        Step::Held(answer) => return Ok(Some(answer)),
        Step::Write(write) => write,
    };
    let event = write.mark(event);
    let mut ops = vec![stored::op(name, new)?];
    ops.extend(write.ops);
    app.vault.kv_write(&req.ctx, ops, vec![event])?;
    Ok(None)
}

fn tested(app: &App, req: &Req, name: &str, result: TestResult) -> Result<Response, Fail> {
    let outcome = if result.ok { "works" } else { "does not work" };
    // The test itself was done, so this is a success; what it found is in the details.
    let event = AuditEvent::new(TEST, Outcome::Success)
        .target(name, None)
        .detail("result", outcome);
    app.vault.record(&req.ctx, event)?;
    ok(&result)
}

/// What is wrong with a setting. These texts are written for administrators and hold no value of the setting.
fn why(e: AuthError) -> String {
    match e {
        AuthError::Config(text) => text,
        other => other.audit_reason().replace('_', " "),
    }
}

fn check(good: bool, why: &'static str) -> Result<(), Fail> {
    if good {
        Ok(())
    } else {
        Err(Fail::invalid_because(why))
    }
}

fn saml(app: &App) -> Result<SamlSettings, Fail> {
    if let Some(s) = stored::readable(&app.vault, SAML)? {
        return Ok(s);
    }
    let origin = app.tls.address.origin(&app.config);
    Ok(SamlSettings {
        enabled: false,
        label: String::new(),
        entity_id: format!("{origin}/"),
        acs_url: format!("{origin}/api/v1/auth/saml/acs"),
        idp_metadata_xml: String::new(),
        group_attribute: String::new(),
        object_guid_claim: String::new(),
        idp_cert_expiry: Vec::new(),
        step_up_tolerance_seconds: 60,
    })
}

/// Tries the settings without touching the ones in use. The ends of the certificates come from the metadata.
fn try_saml(app: &App, s: &mut SamlSettings) -> Result<(), Fail> {
    stored::check_saml(s)?;
    check(
        s.label.chars().count() <= 60,
        "The label has at most 60 characters.",
    )?;
    s.idp_cert_expiry.clear();
    let store: Arc<dyn Store> = Arc::new(MemoryStore::default());
    match SamlService::new(s, store, Arc::clone(&app.hooks.clock)) {
        Ok(made) => {
            s.idp_cert_expiry = made.certificates().iter().map(|c| c.not_after).collect();
            Ok(())
        }
        Err(e) => Err(Fail::invalid_text(why(e))),
    }
}

fn put_saml(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let mut new: SamlSettings = req.json()?;
    // Half filled in is fine as long as it is off, and is saved for later.
    if let Err(f) = try_saml(app, &mut new)
        && new.enabled
    {
        return Err(f);
    }
    stored::check_saml(&new)?;
    let _one = app.changes();
    if new.enabled && microsoft::is_on(app)? {
        return Err(Fail::conflict_because(
            "The sign-in at Microsoft is on. Only one of SAML and Microsoft can be on: switch Microsoft off first.",
        ));
    }
    let old = saml(app)?;
    if !new.enabled && old.enabled && !microsoft::is_on(app)? && sign_in_rules::only_provider(app)?
    {
        return Err(Fail::conflict_because(sign_in_rules::LAST_PROVIDER));
    }
    if let Some(held) = save(app, req, SAML, &old, &new)? {
        return Ok(held);
    }
    app.reload_auth()?;
    ok(&new)
}

fn test_saml(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let mut s: SamlSettings = req.json()?;
    let result = match try_saml(app, &mut s) {
        Ok(()) => TestResult {
            ok: true,
            message: format!(
                "The metadata is valid and holds {} certificate(s). The sign-in itself shows whether the identity provider \
                 knows this vault.",
                s.idp_cert_expiry.len()
            ),
        },
        Err(f) => TestResult {
            ok: false,
            message: f.message.into_owned(),
        },
    };
    tested(app, req, SAML, result)
}

fn put_sso(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let new: SsoSettings = req.json()?;
    let _one = app.changes();
    let old = stored::sso(&app.vault)?;
    if let Some(held) = save(app, req, SSO, &old, &new)? {
        return Ok(held);
    }
    app.reload_auth()?;
    ok(&new)
}

fn ldap(app: &App) -> Result<Hidden, Fail> {
    let found = stored::readable(&app.vault, LDAP)?;
    Ok(Hidden(found.unwrap_or_else(|| LdapSettings {
        mode: LdapMode::Off,
        urls: Vec::new(),
        start_tls: false,
        ca_pem: String::new(),
        bind_dn: String::new(),
        bind_password: None,
        base_dn: String::new(),
        user_filter: "(sAMAccountName={user})".into(),
        group_base_dn: String::new(),
    })))
}

/// The settings of the request, with the stored password when none is given. That one goes only to the servers it was
/// given for: with a new address it has to be typed again, or somebody could send it to a machine of their own.
fn given_ldap(req: &Req, old: &Hidden) -> Result<Hidden, Fail> {
    let mut new = Hidden(req.json()?);
    let (n, o) = (&mut new.0, &old.0);
    check(
        n.urls.len() <= sv_readiness::MAX_DIRECTORY_SERVERS,
        "At most 10 servers.",
    )?;
    if n.bind_password.as_ref().is_some_and(String::is_empty) {
        n.bind_password = None;
    }
    if n.bind_password.is_none() && o.bind_password.is_some() {
        let same = (&n.urls, n.start_tls, &n.ca_pem, &n.bind_dn)
            == (&o.urls, o.start_tls, &o.ca_pem, &o.bind_dn);
        if same {
            n.bind_password.clone_from(&o.bind_password);
        } else if n.mode != LdapMode::Off {
            return Err(Fail::invalid_because(
                "The servers, the CA or the account changed: type the password of the account again.",
            ));
        }
    }
    Ok(new)
}

fn directory(app: &App, s: &LdapSettings) -> Result<LdapDirectory, Fail> {
    LdapDirectory::new(s, Arc::clone(&app.hooks.clock)).map_err(|e| Fail::invalid_text(why(e)))
}

fn put_ldap(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let _one = app.changes();
    let old = ldap(app)?;
    let mut new = given_ldap(req, &old)?;
    if new.0.mode != LdapMode::Off {
        directory(app, &new.0)?;
    }
    if let Some(held) = save(app, req, LDAP, &old.0, &new.0)? {
        return Ok(held);
    }
    app.reload_auth()?;
    outbound::refresh(app);
    wipe(&mut new.0);
    ok(&new.0)
}

/// What the owner can look at when a directory does not answer.
fn no_answer(url: &str, reason: &str) -> String {
    let (name, port) = host_and_port(url).unwrap_or_else(|| (url.to_owned(), 636));
    format!(
        "{url}: no answer ({reason}). Check that the name {name} is right, that the server listens on port {port}, that \
         its certificate is from this CA and for this name, and that a firewall between the vault and the server lets \
         TCP port {port} through."
    )
}

fn test_ldap(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let s = given_ldap(req, &ldap(app)?)?;
    let result = match directory(app, &s.0) {
        Err(f) => TestResult {
            ok: false,
            message: f.message.into_owned(),
        },
        Ok(d) => {
            outbound::for_test(app, outbound::of_directory(&s.0.urls));
            let answers = wait(d.probe());
            let refused = |a: &Result<(), AuthError>| matches!(a, Err(AuthError::Refused(_)));
            let fault = if answers.iter().any(refused) {
                Some(Fault::SignInRefused)
            } else {
                let all = !answers.is_empty() && answers.iter().all(Result::is_ok);
                (!all).then_some(Fault::Unreachable)
            };
            crate::readiness::directory_tested(app, &req.ctx, &s.0, fault)?;
            let lines = s.0.urls.iter().zip(&answers).map(|(url, a)| match a {
                Ok(()) => format!("{url}: works."),
                Err(AuthError::Refused(_)) => {
                    format!("{url}: the server refuses the account or its password.")
                }
                Err(e) => no_answer(url, e.audit_reason()),
            });
            TestResult {
                ok: !answers.is_empty() && answers.iter().all(Result::is_ok),
                message: lines.collect::<Vec<_>>().join("\n"),
            }
        }
    };
    tested(app, req, LDAP, result)
}

fn session(app: &App) -> Result<SessionSettings, Fail> {
    if let Some(s) = stored::readable(&app.vault, SESSION)? {
        return Ok(s);
    }
    let p = SessionPolicy::default();
    let part = |ms: i64, unit: i64| u16::try_from(ms / unit).unwrap_or(u16::MAX);
    Ok(SessionSettings {
        idle_minutes: part(p.idle_ms, 60_000),
        absolute_hours: part(p.absolute_ms, 3_600_000),
        step_up_minutes: part(p.step_up_ms, 60_000),
    })
}

fn put_session(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let new: SessionSettings = req.json()?;
    check(
        (1..=1440).contains(&new.idle_minutes)
            && (1..=24).contains(&new.absolute_hours)
            && (1..=60).contains(&new.step_up_minutes),
        "Idle time 1 to 1440 minutes, session 1 to 24 hours, second factor 1 to 60 minutes.",
    )?;
    let _one = app.changes();
    if let Some(held) = save(app, req, SESSION, &session(app)?, &new)? {
        return Ok(held);
    }
    app.reload_auth()?;
    ok(&new)
}

fn put_syslog(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let new: SyslogSettings = req.json()?;
    if new.enabled {
        syslog::check(&new).map_err(Fail::invalid_because)?;
    }
    let _one = app.changes();
    if let Some(held) = save(app, req, SYSLOG, &syslog::settings_shown(app)?, &new)? {
        return Ok(held);
    }
    outbound::refresh(app);
    app.forwarder.changed();
    ok(&new)
}

/// One message that says it is a test. The server must take it and close the connection properly.
fn test_syslog(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let s: SyslogSettings = req.json()?;
    if syslog::check(&s).is_ok() {
        outbound::for_test(app, vec![(s.host.trim().to_owned(), s.port)]);
    }
    let result = match wait(syslog::test(app, &s)) {
        Ok(()) => TestResult {
            ok: true,
            message: "The server took a test message and confirmed it.".into(),
        },
        Err(text) => TestResult {
            ok: false,
            message: text,
        },
    };
    tested(app, req, SYSLOG, result)
}
