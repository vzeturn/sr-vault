//! Services: the systems whose passwords the vault may change. See docs/services.md.
use super::secrets::demand;
use super::{NORMAL, SMALL};
use crate::config_changes::{self, Change, Step};
use crate::dispatch::{Req, done, ok, page};
use crate::error::Fail;
use crate::people;
use crate::routes::{Access, Route};
use crate::services::check::ReportRow;
use crate::services::{
    LINK, REPORT, SERVICE, ServiceRow, Trusted, all, check, check_input, delete, deny, link,
    not_ready, put, refuse, service, work,
};
use crate::state::App;
use axum::http::StatusCode;
use axum::response::Response;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use sv_core::{AuditEvent, Context, SecretRef};
use sv_rotate::tls::{OPT_CA, TlsTrust, VERSIONS, ca_subjects};
use sv_types::*;

const MANAGERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Admin]);
const EVERYBODY: Access = Access::Person("names of services only, to choose one for a secret");
const WRITER: Access = Access::Person("the handler asks for the right to write at this name");

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/services", EVERYBODY, list),
    Route::post("/api/v1/services", MANAGERS, "service.create", create)
        .json(NORMAL)
        .step_up(),
    Route::get("/api/v1/services/{id}", MANAGERS, read),
    Route::put("/api/v1/services/{id}", MANAGERS, "service.update", update)
        .json(NORMAL)
        .step_up(),
    Route::delete("/api/v1/services/{id}", MANAGERS, "service.delete", remove).step_up(),
    Route::post(
        "/api/v1/services/{id}/probe",
        MANAGERS,
        "service.probe",
        probe,
    )
    .slow(),
    Route::post(
        "/api/v1/services/{id}/trust",
        MANAGERS,
        "service.trust",
        trust,
    )
    .json(NORMAL)
    .step_up()
    .slow(),
    Route::get("/api/v1/services/{id}/reports", MANAGERS, reports),
    Route::post(
        "/api/v1/services/{id}/check",
        MANAGERS,
        "service.check",
        run_check,
    )
    .slow(),
    Route::post(
        "/api/v1/services/{id}/trial",
        MANAGERS,
        "service.trial",
        trial,
    )
    .step_up(),
    Route::get("/api/v1/rotation/denied", MANAGERS, denied),
    Route::put(
        "/api/v1/rotation/denied",
        MANAGERS,
        "rotation.denied",
        set_denied,
    )
    .json(NORMAL)
    .step_up(),
    Route::post(
        "/api/v1/credentials/check",
        WRITER,
        "credential.check",
        typed,
    )
    .json(SMALL)
    .slow(),
];

fn owner(app: &App, ctx: &Context) -> Result<bool, Fail> {
    Ok(app.vault.roles(&ctx.actor)?.contains(&SystemRole::Owner))
}
fn show(app: &App, row: &ServiceRow, revision: u64) -> Result<Response, Fail> {
    let n = link::count(app, &row.id)?;
    let waiting = if row.ready() { 0 } else { n };
    ok(&row.shown(revision, n, waiting))
}
fn event(action: &'static str, row: &ServiceRow) -> AuditEvent {
    AuditEvent::new(action, Outcome::Success).target(&row.id, Some(&row.name))
}

fn list(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    let rows: Vec<(String, ServiceRow, u64)> = all(app, SERVICE)?;
    let mut out: Vec<ServiceItem> = rows
        .into_iter()
        .map(|(_, r, _)| ServiceItem {
            state: r.shown(0, 0, 0).state,
            id: r.id,
            name: r.name,
            driver: r.driver,
        })
        .collect();
    out.sort_by_key(|s| s.name.to_lowercase());
    page(out)
}
fn free(app: &App, input: &ServiceInput, but: &str) -> Result<(), Fail> {
    let rows: Vec<(String, ServiceRow, u64)> = all(app, SERVICE)?;
    for (_, r, _) in rows.iter().filter(|(id, _, _)| id != but) {
        if r.name.to_lowercase() == input.name.to_lowercase() {
            return Err(refuse("conflict", "Another service has this name."));
        }
        let same = |i: &ServiceInstance| {
            input
                .instances
                .iter()
                .any(|n| n.host.eq_ignore_ascii_case(&i.host) && n.port == i.port)
        };
        if r.driver == input.driver && r.instances.iter().any(same) {
            return Err(refuse("conflict", "Another service has this address."));
        }
    }
    Ok(())
}
/// The passwords of both secrets go to the server of this service: whoever names them must be allowed to see them.
/// Both logins are looked at before any connection.
fn usable(app: &App, req: &Req, input: &ServiceInput, action: &'static str) -> Result<(), Fail> {
    for secret in [&input.admin_secret, &input.trial_secret] {
        let meta = app
            .vault
            .get_secret(&req.ctx, &SecretRef::Id(secret.clone()))?
            .meta;
        demand(app, req, &meta, Capability::Reveal, action)?;
    }
    link::logins(app, &input.admin_secret, &input.trial_secret)
}
fn denied(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    ok(&deny::settings(app)?)
}
fn set_denied(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    deny::set(app, req, req.json()?)
}
fn create(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: ServiceInput = req.json()?;
    check_input(app, &input)?;
    usable(app, req, &input, "service.create")?;
    let _one = app.changes();
    free(app, &input, "")?;
    let mut new = serde_json::to_value(&input).map_err(|_| Fail::internal())?;
    if let Some(fields) = new.as_object_mut() {
        fields.remove("revision");
    }
    let what = format!("{}{}", config_changes::SERVICE_NEW, input.name);
    let change = Change {
        what: &what,
        old: &json!({}),
        new: &new,
        secrets: &[],
        refs: &["admin_secret", "trial_secret"],
        file: None,
    };
    let write = match config_changes::prepare(app, req, change)? {
        Step::Held(held) => return Ok(held),
        Step::Write(write) => write,
    };
    let id = uuid::Uuid::now_v7().to_string();
    let row = ServiceRow::new(id.clone(), input, app.now());
    let event = write.mark(event("service.create", &row));
    let mut ops = vec![put(SERVICE, &id, &row, Some(0))?];
    ops.extend(write.ops);
    let made = app.vault.kv_write(&req.ctx, ops, vec![event])?;
    crate::outbound::refresh(app);
    show(app, &row, made.first().copied().unwrap_or(1))
}
fn read(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let (row, revision) = service(app, req.param("id"))?;
    show(app, &row, revision)
}

/// A new epoch when an administrator who is no owner changes where passwords would be sent: what was proven for the
/// old address must not be given to the new one. Of a change that waited, it is the person who asked for it who counts.
fn moved(app: &App, req: &Req, row: &mut ServiceRow) -> Result<(), Fail> {
    if row.last_check.is_none() {
        return Ok(());
    }
    let by_owner = match config_changes::asked_by(app, req)? {
        Some(id) => people::certain_roles(app, &id)?.contains(&SystemRole::Owner),
        None => owner(app, &req.ctx)?,
    };
    if by_owner {
        return Ok(());
    }
    row.epoch += 1;
    row.checked_for = None;
    row.ready_for = None;
    row.open_trial = None;
    Ok(())
}
fn update(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let id = req.param("id");
    let input: ServiceInput = req.json()?;
    check_input(app, &input)?;
    usable(app, req, &input, "service.update")?;
    let _one = app.changes();
    let _use = app.services.service_alone(id).ok_or_else(work::busy)?;
    let (mut row, revision) = service(app, id)?;
    // A value that is put back has no revision. One that waited has an old one, because a check of the service makes a
    // new revision too. That nobody changed the settings since then is checked with the record.
    if req.order.is_none() && input.revision != Some(revision) {
        return Err(refuse("conflict", "Somebody else changed this service."));
    }
    if input.driver != row.driver {
        return Err(refuse("conflict", "The type of a service cannot change."));
    }
    free(app, &input, id)?;
    let kept = |i: ServiceInput| ServiceInput {
        revision: None,
        ..i
    };
    let old = ServiceInput {
        name: row.name.clone(),
        driver: row.driver,
        version: row.version.clone(),
        way: row.way,
        instances: row.instances.clone(),
        options: row.options.clone(),
        admin_secret: row.admin_secret.clone(),
        trial_secret: row.trial_secret.clone(),
        revision: None,
    };
    let new = kept(input.clone());
    let before = row.settings();
    let address = row.instances != input.instances;
    let version = row.version != input.version || row.way != input.way;
    row.name = input.name;
    row.version = input.version;
    row.way = input.way;
    row.admin_secret = input.admin_secret;
    row.trial_secret = input.trial_secret;
    row.options = input.options;
    row.instances = input.instances;
    if address {
        let names: Vec<String> = row
            .instances
            .iter()
            .map(crate::services::instance_name)
            .collect();
        row.trust.retain(|t| names.contains(&t.shown.instance));
    }
    if address {
        moved(app, req, &mut row)?;
    }
    if before != row.settings() || address {
        let reason = match (address, version) {
            (true, _) => "address",
            (_, true) => "version",
            _ => "settings",
        };
        let known = matches!(row.state, ServiceState::Ready | ServiceState::NeedsCheck);
        if known {
            row.to(ServiceState::NeedsCheck, Some(reason), app.now());
        } else {
            row.to(ServiceState::Draft, None, app.now());
        }
        // The trust did not change, so there is nothing to confirm again.
        if !known && row.trusted() {
            row.to(ServiceState::Reachable, None, app.now());
        }
    }
    let what = format!("service:{id}");
    let change = Change {
        what: &what,
        old: &old,
        new: &new,
        secrets: &[],
        refs: &["admin_secret", "trial_secret"],
        file: None,
    };
    let write = match config_changes::prepare(app, req, change)? {
        Step::Held(held) => return Ok(held),
        Step::Write(write) => write,
    };
    let event = write.mark(event("service.update", &row));
    let mut ops = vec![put(SERVICE, id, &row, Some(revision))?];
    ops.extend(write.ops);
    let made = app.vault.kv_write(&req.ctx, ops, vec![event])?;
    crate::outbound::refresh(app);
    show(app, &row, made.first().copied().unwrap_or(revision + 1))
}
fn remove(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let id = req.param("id");
    let _one = app.changes();
    let _use = app.services.service_alone(id).ok_or_else(work::busy)?;
    let (row, _) = service(app, id)?;
    let links: Vec<(String, link::Link, u64)> = all(app, LINK)?;
    // A binding that never signed in and has no rotation (that of the trial) goes with the service.
    let mine: Vec<_> = links.iter().filter(|(_, l, _)| l.service == id).collect();
    if mine
        .iter()
        .any(|(_, l, _)| l.config.is_some() || l.checked_at.is_some())
    {
        return Err(refuse(
            "service_in_use",
            "Secrets are bound to this service.",
        ));
    }
    let mut ops = vec![delete(SERVICE, id)];
    for (secret, _, _) in mine {
        ops.extend(link::gone(app, secret)?);
    }
    let old: Vec<(String, ReportRow, u64)> = all(app, REPORT)?;
    let mine = old
        .iter()
        .filter(|(k, _, _)| k.starts_with(&format!("{id}/")));
    ops.extend(mine.map(|(k, _, _)| delete(REPORT, k)));
    app.vault
        .kv_write(&req.ctx, ops, vec![event("service.delete", &row)])?;
    crate::outbound::refresh(app);
    done()
}

fn probe(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let (row, _) = service(app, req.param("id"))?;
    let seen = check::probe(app, &row)?;
    app.vault.record(&req.ctx, event("service.probe", &row))?;
    ok(&seen)
}
fn trust(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let id = req.param("id");
    let input: ServiceTrustInput = req.json()?;
    let _use = app.services.service_alone(id).ok_or_else(work::busy)?;
    let (mut row, revision) = service(app, id)?;
    let names = row.instances.iter().map(crate::services::instance_name);
    if !names.into_iter().any(|n| n == input.instance) {
        return Err(Fail::not_found());
    }
    let seen = check::probe(app, &row)?;
    let seen = seen.into_iter().find(|p| p.instance == input.instance);
    let seen = seen.ok_or_else(Fail::not_found)?;
    let (fingerprint, ca_pem) = match (input.fingerprint, input.ca_pem) {
        (Some(f), None) => {
            if !seen.reachable {
                return Err(refuse("unreachable", "The server does not answer now."));
            }
            if seen.fingerprint.as_deref() != Some(f.as_str()) {
                return Err(refuse(
                    "fingerprint_changed",
                    "The server shows another fingerprint now.",
                ));
            }
            (Some(f), None)
        }
        (None, Some(pem)) if row.driver.trust_kind() == TrustKind::Certificate => {
            let mut bare = row.clone();
            bare.trust.clear();
            let targets = bare.targets(app, false, &BTreeMap::new())?;
            let mut t = targets.into_iter().next().ok_or_else(Fail::invalid)?;
            t.options.insert(OPT_CA.to_owned(), pem.clone());
            if TlsTrust::new(&t, VERSIONS).is_err() {
                return Err(Fail::new(
                    StatusCode::BAD_REQUEST,
                    "bad_certificate",
                    "This is no certificate of a CA in PEM form.",
                ));
            }
            (None, Some(pem))
        }
        _ => return Err(Fail::invalid()),
    };
    let shown = ServiceTrust {
        instance: input.instance.clone(),
        kind: row.driver.trust_kind(),
        fingerprint,
        // Of the file, not of the server: this is what the second person decides about.
        ca_subject: ca_pem.as_deref().and_then(ca_subjects),
        not_after: seen.not_after,
        confirmed_by: req.ctx.actor.display.clone(),
        confirmed_at: app.now(),
    };
    // Only now: the server had up to half a minute to answer.
    let _one = app.changes();
    let trusted = Trusted { shown, ca_pem };
    let before = row
        .trust
        .iter()
        .find(|t| t.shown.instance == input.instance);
    let what = format!("{}{id}", config_changes::SERVICE_TRUST);
    let change = Change {
        what: &what,
        old: &shown_trust(&input.instance, before),
        new: &shown_trust(&input.instance, Some(&trusted)),
        secrets: &[],
        refs: &[],
        file: None,
    };
    let write = match config_changes::prepare(app, req, change)? {
        Step::Held(held) => return Ok(held),
        Step::Write(write) => write,
    };
    let old = row.settings();
    row.trust.retain(|t| t.shown.instance != input.instance);
    row.trust.push(trusted);
    row.trust
        .sort_by(|a, b| a.shown.instance.cmp(&b.shown.instance));
    if old != row.settings() {
        moved(app, req, &mut row)?;
        if row.state == ServiceState::Ready {
            row.to(ServiceState::NeedsCheck, Some("trust"), app.now());
        }
    }
    if row.trusted() && matches!(row.state, ServiceState::Draft | ServiceState::NeedsCheck) {
        row.to(ServiceState::Reachable, None, app.now());
    }
    let mut ops = vec![put(SERVICE, id, &row, Some(revision))?];
    let event = event("service.trust", &row).detail("instance", &input.instance);
    let event = write.mark(event);
    ops.extend(write.ops);
    let made = app.vault.kv_write(&req.ctx, ops, vec![event])?;
    show(app, &row, made.first().copied().unwrap_or(revision + 1))
}
/// What a record of changes shows of a trust: a certificate by its hash.
fn shown_trust(instance: &str, t: Option<&Trusted>) -> serde_json::Value {
    let ca = t.and_then(|t| t.ca_pem.as_ref());
    json!({
        "instance": instance,
        "fingerprint": t.and_then(|t| t.shown.fingerprint.as_ref()),
        "ca_subject": t.and_then(|t| t.shown.ca_subject.as_ref()),
        "ca_certificate": ca.map(|pem| config_changes::hash(pem.as_bytes())),
    })
}
fn reports(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let (row, _) = service(app, req.param("id"))?;
    let rows: Vec<(String, ReportRow, u64)> = all(app, REPORT)?;
    let mine = format!("{}/", row.id);
    let mut out: Vec<ServiceReport> = rows
        .into_iter()
        .filter(|(k, _, _)| k.starts_with(&mine))
        .map(|(_, r, _)| r.shown)
        .collect();
    out.sort_by(|a, b| b.id.cmp(&a.id));
    out.truncate(50);
    page(out)
}
fn run_check(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    ok(&check::service_check(app, &req.ctx, req.param("id"))?)
}
fn trial(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let id = req.param("id");
    let (row, _) = service(app, id)?;
    if !row.checked() {
        return Err(not_ready());
    }
    ok(&work::start_trial(app, &req.ctx, id)?)
}

/// Only who may write a secret of this name may try a password: the check would tell anybody else which one is good.
fn typed(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let request: CredentialCheckRequest = req.json()?;
    let rights = app
        .vault
        .capabilities(&req.ctx.actor, &request.secret_name)?;
    if !rights.contains(&Capability::Write) {
        let event = AuditEvent::new("credential.check", Outcome::Denied);
        app.refused(&req.ctx, event);
        return Err(Fail::forbidden());
    }
    ok(&check::typed(app, &req.ctx, &request)?)
}
