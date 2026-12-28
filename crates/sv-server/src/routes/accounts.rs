//! Break-glass accounts. Only an owner sees and changes them; their roles are grants like all others.
use super::{Access, Route, SMALL};
use crate::authstore::{Change, audited};
use crate::dispatch::{Req, done, ok, page};
use crate::error::{Fail, admin_fail};
use crate::identity::local_id;
use crate::people::{self, Known};
use crate::setup::wait;
use crate::state::{App, Auth};
use crate::way_in::{is_owner, keep_a_way_in, role_grants};
use crate::withdrawals::{settle, taking};
use axum::response::Response;
use std::sync::Arc;
use sv_auth::Secret;
use sv_auth::local::LocalAccount as Stored;
use sv_auth::store::Table;
use sv_auth::totp::ENROL_CODE_TTL_MS;
use sv_core::{AuditEvent, Context};
use sv_types::admin::LocalAccountMade;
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

/// Everything that belongs to a new account. The answer is the code with which its person sets up the second factor:
/// without one of an administrator nobody can.
fn equip(
    app: &Arc<App>,
    auth: &Auth,
    ctx: &Context,
    account: &Stored,
    input: &LocalAccountInput,
) -> Result<Secret, Fail> {
    save_display(app, ctx, account, &input.display)?;
    set_roles(app, ctx, account, &input.roles)?;
    if !input.enabled {
        auth.sign_in.set_local_enabled(&account.username, false)?;
    }
    let id = local_id(&account.id);
    let event = AuditEvent::new("auth.enrol_code", Outcome::Success)
        .target(&id, Some(&account.username))
        .detail("replaces_factor", false);
    audited(app, ctx, Change::Put(Table::EnrolCode), event, || {
        auth.sign_in.issue_enrol_code(&id)
    })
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
    let code = match equip(app, &auth, &req.ctx, &account, &input) {
        Ok(code) => code,
        Err(why) => {
            // An account without its code looks finished, but its person can never come in. So it goes again as a whole.
            if let Err(f) = remove(app, &auth, &req.ctx, &account) {
                tracing::error!(
                    code = f.code,
                    "an account that was not made to the end cannot be taken back"
                );
            }
            return Err(why);
        }
    };
    ok(&LocalAccountMade {
        id: account.id,
        username: account.username,
        enrol_code: code.expose().to_owned(),
        expires_at: app.now() + ENROL_CODE_TTL_MS,
    })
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
        keep_a_way_in(app, &auth, &req.ctx, &account.id)?;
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
        keep_a_way_in(app, &auth, &req.ctx, &account.id)?;
    }
    remove(app, &auth, &req.ctx, &account)?;
    done()
}

/// Whether it may go is decided before. The turn of the accounts is in hand.
pub(crate) fn remove(app: &App, auth: &Auth, ctx: &Context, account: &Stored) -> Result<(), Fail> {
    take_away(app, auth, ctx, account, || {
        // First the rights, as for machines.
        for g in role_grants(app, ctx, &account.id)? {
            app.vault.delete_grant(ctx, &g.id)?;
        }
        Ok(())
    })
}

/// For the setup alone: the vault never lets the last owner go, so the right stays and the next owner gets it.
pub(crate) fn remove_without_rights(
    app: &App,
    auth: &Auth,
    ctx: &Context,
    account: &Stored,
) -> Result<(), Fail> {
    take_away(app, auth, ctx, account, || Ok(()))
}

fn take_away(
    app: &App,
    auth: &Auth,
    ctx: &Context,
    account: &Stored,
    rights: impl FnOnce() -> Result<(), Fail>,
) -> Result<(), Fail> {
    let event = event("account.delete", &account.id, &account.username);
    let id = local_id(&account.id);
    taking(app, SubjectKind::User, &[&id], || {
        rights()?;
        let to = Change::Delete(Table::LocalAccount);
        audited(app, ctx, to, event, || {
            auth.sign_in.delete_local(&account.username)
        })?;
        let gone = vec![Known::forget(&id)];
        app.vault.kv_write(ctx, gone, vec![])?;
        Ok(())
    })
}
