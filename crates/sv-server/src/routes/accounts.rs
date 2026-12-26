//! Break-glass accounts. Only an owner sees and changes them; their roles are grants like all others.
use super::{Access, Route, SMALL};
use crate::authstore::{Change, audited};
use crate::dispatch::{Req, done, ok, page};
use crate::error::{Fail, admin_fail};
use crate::identity::local_id;
use crate::people::{self, Known};
use crate::setup::wait;
use crate::state::{App, Auth};
use crate::withdrawals::{settle, taking};
use axum::response::Response;
use std::sync::Arc;
use sv_auth::Secret;
use sv_auth::local::LocalAccount as Stored;
use sv_auth::store::Table;
use sv_core::{AuditEvent, Context};
use sv_types::{Grant, LocalAccount, LocalAccountInput, Outcome, SubjectKind, SystemRole};

const OWNER: Access = Access::Roles(&[SystemRole::Owner]);

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/local-accounts", OWNER, list),
    Route::post("/api/v1/local-accounts", OWNER, "account.create", create)
        .json(SMALL)
        .step_up(),
    Route::put(
        "/api/v1/local-accounts/{id}",
        OWNER,
        "account.update",
        update,
    )
    .json(SMALL)
    .step_up(),
    Route::delete(
        "/api/v1/local-accounts/{id}",
        OWNER,
        "account.delete",
        delete,
    )
    .step_up(),
];

/// The grants that hold the roles of an account.
fn role_grants(app: &App, ctx: &Context, id: &str) -> Result<Vec<Grant>, Fail> {
    let mut all = app.vault.list_grants(ctx)?;
    let actor = local_id(id);
    all.retain(|g| g.subject_kind == SubjectKind::User && g.subject == actor);
    Ok(all)
}

fn view(app: &App, auth: &Auth, ctx: &Context, a: &Stored) -> Result<LocalAccount, Fail> {
    let id = local_id(&a.id);
    let known = people::get(&app.vault, &id)?;
    let grants = role_grants(app, ctx, &a.id)?;
    let mut roles: Vec<_> = grants.iter().filter_map(|g| g.system_role).collect();
    roles.sort_unstable();
    roles.dedup();
    Ok(LocalAccount {
        id: a.id.clone(),
        username: a.username.clone(),
        display: known
            .as_ref()
            .map_or_else(|| a.username.clone(), |k| k.display.clone()),
        roles,
        enabled: a.enabled,
        totp_enrolled: auth.sign_in.totp().is_enrolled(&id)?,
        last_used: known.and_then(|k| k.last_seen),
    })
}

fn list(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let auth = app.auth()?;
    let all = auth.local.list()?;
    let all: Result<Vec<_>, _> = all.iter().map(|a| view(app, &auth, &req.ctx, a)).collect();
    page(all?)
}

fn find(auth: &Auth, id: &str) -> Result<Stored, Fail> {
    let all = auth.local.list()?;
    all.into_iter()
        .find(|a| a.id == id)
        .ok_or_else(Fail::not_found)
}

fn event(action: &str, id: &str, username: &str) -> AuditEvent {
    let mut e = AuditEvent::new(action, Outcome::Success);
    e.target_id = (!id.is_empty()).then(|| local_id(id));
    e.target_name = Some(username.to_owned());
    e
}

/// Gives the missing roles before it takes the others away.
fn set_roles(
    app: &App,
    ctx: &Context,
    account: &Stored,
    wanted: &[SystemRole],
) -> Result<(), Fail> {
    let old = role_grants(app, ctx, &account.id)?;
    for role in wanted {
        if old
            .iter()
            .all(|g| g.system_role != Some(*role) || g.expires_at.is_some())
        {
            let grant = Grant {
                id: String::new(),
                subject_kind: SubjectKind::User,
                subject: local_id(&account.id),
                subject_display: account.username.clone(),
                folder: String::new(),
                capabilities: Vec::new(),
                system_role: Some(*role),
                expires_at: None,
            };
            app.vault.put_grant(ctx, grant)?;
        }
    }
    let mut gone = old;
    gone.retain(|g| g.system_role.is_some_and(|r| !wanted.contains(&r)));
    if gone.is_empty() {
        return Ok(());
    }
    let id = local_id(&account.id);
    taking(app, SubjectKind::User, &[&id], || {
        for g in gone {
            app.vault.delete_grant(ctx, &g.id)?;
        }
        people::role_taken(app, SubjectKind::User, &id)
    })
}

fn save_display(app: &App, ctx: &Context, account: &Stored, display: &str) -> Result<(), Fail> {
    let mut known = Known::local(account, display);
    if let Some(old) = people::get(&app.vault, &known.id)? {
        known.last_seen = old.last_seen;
        if old == known {
            return Ok(());
        }
    }
    let event = event("account.display", &account.id, &account.username);
    app.vault
        .kv_write(ctx, vec![known.save(app.now())?], vec![event])?;
    Ok(())
}

fn create(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let mut input: LocalAccountInput = req.json()?;
    let password = Secret::new(input.password.take().unwrap_or_default());
    let _turn = app.accounts();
    let auth = app.auth()?;
    let event = event("account.create", "", input.username.trim());
    // The hash of the password takes a while, so nothing is written before it is ready.
    let account = audited(
        app,
        &req.ctx,
        Change::Put(Table::LocalAccount),
        event,
        || wait(auth.local.create(&input.username, password)).map_err(admin_fail),
    )?;
    save_display(app, &req.ctx, &account, &input.display)?;
    set_roles(app, &req.ctx, &account, &input.roles)?;
    if !input.enabled {
        auth.sign_in.set_local_enabled(&account.username, false)?;
    }
    let account = find(&auth, &account.id)?;
    ok(&view(app, &auth, &req.ctx, &account)?)
}

/// With the last break-glass owner the way back into the vault would be gone when the identity provider is down.
fn keep_a_way_in(app: &App, auth: &Auth, req: &Req, leaving: &str) -> Result<(), Fail> {
    for other in auth.local.list()? {
        if other.enabled && other.id != leaving && is_owner(app, &req.ctx, &other.id)? {
            return Ok(());
        }
    }
    Err(Fail::conflict_because(
        "The last break-glass account with the owner role must stay.",
    ))
}

fn is_owner(app: &App, ctx: &Context, id: &str) -> Result<bool, Fail> {
    let grants = role_grants(app, ctx, id)?;
    Ok(grants
        .iter()
        .any(|g| g.system_role == Some(SystemRole::Owner) && g.expires_at.is_none()))
}

fn not_myself(req: &Req, id: &str) -> Result<(), Fail> {
    if req.ctx.actor.id == local_id(id) {
        return Err(Fail::conflict_because("This is your own account."));
    }
    Ok(())
}

fn update(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    const ACTION: &str = "account.update";
    let mut input: LocalAccountInput = req.json()?;
    let password = input
        .password
        .take()
        .filter(|p| !p.is_empty())
        .map(Secret::new);
    let _turn = app.accounts();
    settle(app)?;
    let auth = app.auth()?;
    let account = find(&auth, req.param("id"))?;
    if !account.username.eq_ignore_ascii_case(input.username.trim()) {
        return Err(Fail::invalid_because(
            "The user name of an account cannot be changed.",
        ));
    }
    if account.enabled && !input.enabled {
        not_myself(req, &account.id)?;
    }
    let stays = input.enabled && input.roles.contains(&SystemRole::Owner);
    if account.enabled && !stays && is_owner(app, &req.ctx, &account.id)? {
        keep_a_way_in(app, &auth, req, &account.id)?;
    }
    let sign_in = &auth.sign_in;
    if let Some(password) = password {
        let event = event(ACTION, &account.id, &account.username).detail("changed", "password");
        audited(
            app,
            &req.ctx,
            Change::Put(Table::LocalAccount),
            event,
            || wait(sign_in.set_local_password(&account.username, password)).map_err(admin_fail),
        )?;
    }
    if account.enabled != input.enabled {
        let event = event(ACTION, &account.id, &account.username).detail("enabled", input.enabled);
        let id = local_id(&account.id);
        let to = Change::Put(Table::LocalAccount);
        taking(app, SubjectKind::User, &[&id], || {
            audited(app, &req.ctx, to, event, || {
                sign_in.set_local_enabled(&account.username, input.enabled)
            })
        })?;
    }
    save_display(app, &req.ctx, &account, &input.display)?;
    set_roles(app, &req.ctx, &account, &input.roles)?;
    let account = find(&auth, &account.id)?;
    ok(&view(app, &auth, &req.ctx, &account)?)
}

fn delete(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let _turn = app.accounts();
    settle(app)?;
    let auth = app.auth()?;
    let account = find(&auth, req.param("id"))?;
    not_myself(req, &account.id)?;
    if account.enabled && is_owner(app, &req.ctx, &account.id)? {
        keep_a_way_in(app, &auth, req, &account.id)?;
    }
    let event = event("account.delete", &account.id, &account.username);
    let id = local_id(&account.id);
    taking(app, SubjectKind::User, &[&id], || {
        // First the rights, as for machines.
        for g in role_grants(app, &req.ctx, &account.id)? {
            app.vault.delete_grant(&req.ctx, &g.id)?;
        }
        let to = Change::Delete(Table::LocalAccount);
        audited(app, &req.ctx, to, event, || {
            auth.sign_in.delete_local(&account.username)
        })?;
        let gone = vec![Known::forget(&id)];
        app.vault.kv_write(&req.ctx, gone, vec![])?;
        Ok(())
    })?;
    done()
}
