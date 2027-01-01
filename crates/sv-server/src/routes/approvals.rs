//! Requests that a second person decides: to see a value once ("approvals"), or to protect a secret less ("changes").
//!
//! Place for the emergency approval, when no second person can sign in: its own route here (POST
//! /approvals/{id}/emergency), where the holders of key shares take the place of the second person for this one
//! request. It needs two calls of `sv-core` that do not exist yet: one that checks shares against the valid set while
//! the vault is open and keeps nothing, and one that approves a request with that proof.
use super::secrets::weakens;
use super::{Access, Route, SMALL};
use crate::dispatch::{Req, ok, page};
use crate::error::Fail;
use crate::state::App;
use axum::response::Response;
use std::sync::Arc;
use sv_core::{ApprovalRecord, AuditEvent, SecretRef};
use sv_types::{
    ApprovalDecision, ApprovalInput, ApprovalState, ChangeDecision, ChangeInput, ChangeRequest,
    Outcome, ProtectionChange, SecretMeta, Sensitivity,
};

const CHECKED: Access = Access::Person("sv-core checks the grants of the person");
const DECIDE: &str = "approval.decide";
/// How long an approved change can be made.
const CHANGE_MINUTES: u32 = 24 * 60;

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/approvals", CHECKED, list),
    Route::post("/api/v1/approvals", CHECKED, "approval.request", request).json(SMALL),
    Route::post("/api/v1/approvals/{id}/decide", CHECKED, DECIDE, decide).json(SMALL),
    Route::get("/api/v1/changes", CHECKED, changes),
    Route::post(
        "/api/v1/changes",
        CHECKED,
        "approval.request_change",
        request_change,
    )
    .json(SMALL),
    Route::post(
        "/api/v1/changes/{id}/decide",
        CHECKED,
        DECIDE,
        decide_change,
    )
    .json(SMALL),
];

/// The secret as the caller may see it. None: no longer there, or not visible.
fn secret_of(app: &App, req: &Req, a: &ApprovalRecord) -> Result<Option<SecretMeta>, Fail> {
    let id = SecretRef::Id(a.secret_id.clone());
    match app.vault.get_secret(&req.ctx, &id) {
        Ok(s) => Ok(Some(s.meta)),
        Err(sv_core::Error::NotFound) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn list(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let state: Option<ApprovalState> = req.choice("state")?;
    let all = app.vault.list_approvals(&req.ctx)?;
    let wanted = all
        .iter()
        .filter(|a| a.change.is_none() && state.is_none_or(|s| s == a.state));
    page(wanted.map(ApprovalRecord::dto).collect())
}

fn request(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: ApprovalInput = req.json()?;
    let made = app
        .vault
        .request_approval(&req.ctx, &input.secret_id, &input.reason)?;
    ok(&made.dto())
}

fn decide(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let d: ApprovalDecision = req.json()?;
    ok(&decided(app, req, d.approve, d.minutes, d.note.as_deref(), false)?.dto())
}

/// `change` says over which of the two addresses the decision came: a person must see what it is about.
fn decided(
    app: &App,
    req: &Req,
    approve: bool,
    minutes: u32,
    note: Option<&str>,
    change: bool,
) -> Result<ApprovalRecord, Fail> {
    let id = req.param("id");
    let all = app.vault.list_approvals(&req.ctx)?;
    // A request that the caller cannot see is refused, and recorded, by the core.
    if let Some(a) = all.iter().find(|a| a.id == id) {
        if a.change.is_some() != change {
            return Err(Fail::not_found());
        }
        if approve {
            if a.requester_id != req.ctx.actor.id {
                let denied = AuditEvent::new(DECIDE, Outcome::Denied)
                    .target(&a.secret_id, Some(&a.secret_name))
                    .detail("approval", &a.id);
                different_people(app, req, &a.requester_id, denied)?;
            }
            if let Some(s) = secret_of(app, req, a)?
                && (change || s.sensitivity == Sensitivity::Critical)
            {
                req.need_step_up(app, DECIDE, &s)?;
            }
        }
    }
    let note = note.map(str::trim).filter(|n| !n.is_empty());
    if note.is_some_and(|n| n.chars().count() > 500) {
        return Err(Fail::invalid());
    }
    let a = app
        .vault
        .decide_approval(&req.ctx, id, approve, minutes)
        .map_err(|e| match e {
            sv_core::Error::Denied
                if all
                    .iter()
                    .any(|a| a.id == id && a.requester_id == req.ctx.actor.id) =>
            {
                Fail::own_request()
            }
            other => other.into(),
        })?;
    if note.is_some() {
        let event = AuditEvent::new("approval.note", Outcome::Success)
            .target(&a.secret_id, Some(&a.secret_name))
            .detail("approval", &a.id)
            .reason(note);
        app.vault.record(&req.ctx, event)?;
    }
    Ok(a)
}

/// The core compares identities. One person can have two: the sign-in part knows the links, and refuses when nobody
/// can prove that these are two people.
pub(super) fn different_people(
    app: &App,
    req: &Req,
    requester: &str,
    denied: AuditEvent,
) -> Result<(), Fail> {
    let auth = app.auth()?;
    let people = auth.sign_in.people();
    let Some(refusal) = people
        .same_or_unlinked_person(requester, &req.ctx.actor.id)?
        .refusal()
    else {
        return Ok(());
    };
    let e = sv_auth::AuthError::Refused(refusal);
    app.refused(&req.ctx, denied.detail("why", e.audit_reason()));
    Err(e.into())
}

fn view(app: &App, req: &Req, a: &ApprovalRecord) -> Result<Option<ChangeRequest>, Fail> {
    let Some(c) = &a.change else { return Ok(None) };
    let now = secret_of(app, req, a)?;
    let switches = (c.require_reason, c.require_approval);
    Ok(Some(ChangeRequest {
        id: a.id.clone(),
        secret_id: a.secret_id.clone(),
        secret_name: a.secret_name.clone(),
        new_name: c.name.clone(),
        new_sensitivity: c.sensitivity,
        weakens: now.map_or_else(Vec::new, |s| weakens(&s, &c.name, c.sensitivity, switches)),
        requester: a.requester_display.clone(),
        reason: a.reason.clone(),
        state: a.state,
        created_at: a.created_at,
        decided_by: a.decided_by_display.clone(),
    }))
}

fn changes(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let secret = req.query("secret");
    let mut out = Vec::new();
    for a in app.vault.list_approvals(&req.ctx)? {
        if secret.as_ref().is_none_or(|s| *s == a.secret_id)
            && let Some(c) = view(app, req, &a)?
        {
            out.push(c);
        }
    }
    page(out)
}

fn request_change(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let mut input: ChangeInput = req.json()?;
    if input.change.values.is_some() {
        return Err(Fail::invalid());
    }
    let change = ProtectionChange {
        name: std::mem::take(&mut input.change.name),
        sensitivity: input.change.sensitivity,
        require_reason: input.change.require_reason,
        require_approval: input.change.require_approval,
    };
    let made =
        app.vault
            .request_protection_change(&req.ctx, &input.secret_id, &change, &input.reason)?;
    ok(&view(app, req, &made)?.ok_or_else(Fail::internal)?)
}

/// After the approval the one who asked makes the same edit once more, and then it is let through.
fn decide_change(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let d: ChangeDecision = req.json()?;
    let a = decided(app, req, d.approve, CHANGE_MINUTES, d.note.as_deref(), true)?;
    ok(&view(app, req, &a)?.ok_or_else(Fail::internal)?)
}
