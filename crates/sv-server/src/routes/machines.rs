//! Identities of applications and their credentials, which are shown once.
use super::{Access, Route, SMALL};
use crate::authstore::{Change, audited};
use crate::dispatch::{Req, done, ok, page};
use crate::error::{Fail, admin_fail};
use crate::state::App;
use axum::response::Response;
use std::sync::Arc;
use sv_auth::machine;
use sv_auth::store::Table;
use sv_core::AuditEvent;
use sv_types::{
    Grant, Machine, MachineCreated, MachineInput, MachineSecret, MachineSecretInput, Outcome,
    SubjectKind, SystemRole,
};

const MANAGERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Admin]);

pub static ROUTES: &[Route] = &[
    Route::get(
        "/api/v1/machines",
        Access::Roles(&[SystemRole::Owner, SystemRole::Admin, SystemRole::Auditor]),
        list,
    ),
    Route::post("/api/v1/machines", MANAGERS, "machine.create", create)
        .json(SMALL)
        .step_up(),
    Route::put("/api/v1/machines/{id}", MANAGERS, "machine.update", update)
        .json(SMALL)
        .step_up(),
    Route::delete("/api/v1/machines/{id}", MANAGERS, "machine.delete", delete).step_up(),
    Route::post(
        "/api/v1/machines/{id}/credentials",
        MANAGERS,
        "machine.credentials",
        credentials,
    )
    .step_up(),
    Route::post(
        "/api/v1/machines/{id}/secret",
        MANAGERS,
        "machine.secret",
        secret,
    )
    .json(SMALL)
    .step_up(),
];

fn list(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    page(app.auth()?.machines.list()?)
}

fn event(action: &str, id: &str, input: &MachineInput) -> AuditEvent {
    let mut e = AuditEvent::new(action, Outcome::Success)
        .detail("addresses", input.allowed_cidrs.join(","))
        .detail("certificates", input.cert_fingerprints.join(","))
        .detail("enabled", input.enabled);
    if let Some(days) = input.secret_days {
        e = e.detail("secret_days", days);
    }
    if let Some(max) = input.secret_max_uses {
        e = e.detail("secret_max_uses", max);
    }
    if let Some(t) = &input.jwt {
        e = e
            .detail("token_issuer", &t.issuer)
            .detail("token_audience", &t.audience)
            .detail("token_key_address", &t.jwks_url);
        let rules = t.claims.iter().map(|r| format!("{}={}", r.name, r.value));
        let rules = rules.collect::<Vec<_>>();
        // A long text is cut in the audit; the hash of all rules is not.
        e = e.detail("token_claims", rules.join(", "));
        let rules = rules.join("\n");
        for (name, text) in [
            ("token_claims_sha256", &rules),
            ("token_keys_sha256", &t.jwks),
            ("token_ca_sha256", &t.ca),
        ] {
            if !text.is_empty() {
                e = e.detail(name, sv_auth::crypto::sha256_hex(text.as_bytes()));
            }
        }
    }
    e.target_id = (!id.is_empty()).then(|| id.to_owned());
    e.target_name = Some(input.name.trim().to_owned());
    e
}

fn settings(input: &MachineInput) -> machine::MachineInput {
    machine::MachineInput {
        name: input.name.clone(),
        allowed_cidrs: input.allowed_cidrs.clone(),
        cert_fingerprints: input.cert_fingerprints.clone(),
        token_ttl_secs: input.token_ttl_secs,
        secret_days: input.secret_days,
        secret_max_uses: input.secret_max_uses,
        jwt: input.jwt.clone(),
    }
}

/// Names stand in grants and in the audit, so two machines must not share one.
fn free_name(app: &App, name: &str, own: &str) -> Result<(), Fail> {
    let all = app.auth()?.machines.list()?;
    if all
        .iter()
        .any(|m| m.id != own && m.name.eq_ignore_ascii_case(name.trim()))
    {
        return Err(Fail::conflict_because("Another machine has this name."));
    }
    Ok(())
}

fn create(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    const ACTION: &str = "machine.create";
    let input: MachineInput = req.json()?;
    free_name(app, &input.name, "")?;
    let auth = app.auth()?;
    let event = event(ACTION, "", &input);
    let (mut machine, credentials) =
        audited(app, &req.ctx, Change::Put(Table::Machine), event, || {
            auth.machines.create(&settings(&input)).map_err(admin_fail)
        })?;
    if !input.enabled {
        machine = auth
            .machines
            .update(&machine.id, &settings(&input), false)
            .map_err(admin_fail)?;
    }
    crate::outbound::refresh(app);
    ok(&MachineCreated {
        machine,
        credentials,
    })
}

/// The machine and its grants. An administrator without rights on a folder must not get them through a machine:
/// with new credentials, another address or another certificate one becomes that machine.
fn mine(app: &App, req: &Req, action: &str) -> Result<(Machine, Vec<Grant>), Fail> {
    let machine = app.auth()?.machines.get(req.param("id"))?;
    let machine = machine.ok_or_else(Fail::not_found)?;
    let mut grants = app.vault.list_grants(&req.ctx)?;
    grants.retain(|g| g.subject_kind == SubjectKind::Machine && g.subject == machine.id);
    let me = &req.ctx.actor;
    if app.vault.roles(me)?.contains(&SystemRole::Owner) {
        return Ok((machine, grants));
    }
    for g in &grants {
        if !app.vault.may_give_on(me, &g.folder)? {
            let event = AuditEvent::new(action, Outcome::Denied)
                .target(&machine.id, Some(&machine.name))
                .detail("why", "no_capability")
                .detail("folder", &g.folder);
            app.refused(&req.ctx, event);
            return Err(Fail::forbidden());
        }
    }
    Ok((machine, grants))
}

fn update(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    const ACTION: &str = "machine.update";
    let input: MachineInput = req.json()?;
    let (machine, _) = mine(app, req, ACTION)?;
    free_name(app, &input.name, &machine.id)?;
    let auth = app.auth()?;
    let event = event(ACTION, &machine.id, &input);
    let new = audited(app, &req.ctx, Change::Put(Table::Machine), event, || {
        auth.machines
            .update(&machine.id, &settings(&input), input.enabled)
            .map_err(admin_fail)
    })?;
    crate::outbound::refresh(app);
    ok(&new)
}

fn delete(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    const ACTION: &str = "machine.delete";
    let (machine, grants) = mine(app, req, ACTION)?;
    // First the rights: if this stops half way, a machine without rights is left, and the next try goes on.
    for g in &grants {
        app.vault.delete_grant(&req.ctx, &g.id)?;
    }
    let auth = app.auth()?;
    let event = AuditEvent::new(ACTION, Outcome::Success).target(&machine.id, Some(&machine.name));
    audited(app, &req.ctx, Change::Delete(Table::Machine), event, || {
        auth.machines.delete(&machine.id)
    })?;
    let id = format!("machine:{}", machine.id);
    auth.sign_in.sessions().close_all(&id)?;
    crate::outbound::refresh(app);
    done()
}

fn credentials(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    const ACTION: &str = "machine.credentials";
    let (machine, _) = mine(app, req, ACTION)?;
    let auth = app.auth()?;
    let event = AuditEvent::new(ACTION, Outcome::Success).target(&machine.id, Some(&machine.name));
    let credentials = audited(app, &req.ctx, Change::Put(Table::Machine), event, || {
        auth.machines.renew_credentials(&machine.id)
    })?;
    let machine = auth
        .machines
        .get(&machine.id)?
        .ok_or_else(Fail::not_found)?;
    ok(&MachineCreated {
        machine,
        credentials,
    })
}

/// A new secret id beside the old one. The same rights as for new credentials.
fn secret(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    const ACTION: &str = "machine.secret";
    let input: MachineSecretInput = req.json()?;
    let (machine, _) = mine(app, req, ACTION)?;
    let auth = app.auth()?;
    let event = AuditEvent::new(ACTION, Outcome::Success)
        .target(&machine.id, Some(&machine.name))
        .detail("overlap_hours", input.overlap_hours);
    let new = audited(app, &req.ctx, Change::Put(Table::Machine), event, || {
        auth.machines
            .rotate_secret(&machine.id, input.overlap_hours)
            .map_err(admin_fail)
    })?;
    ok(&MachineSecret {
        role_id: new.role_id,
        secret_id: new.secret_id.expose().to_owned(),
        previous_until: new.previous_until,
    })
}
