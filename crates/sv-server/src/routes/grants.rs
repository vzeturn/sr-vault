//! Who may do what. The rules about owner and administrator are in `sv-core`; here a typed name becomes the identity
//! that never changes.
use super::{Access, Route, SMALL};
use crate::dispatch::{Req, done, ok, page};
use crate::error::Fail;
use crate::state::App;
use crate::way_in::keep_with_grant;
use crate::withdrawals::{settle, taking};
use crate::{identity, people};
use axum::response::Response;
use std::sync::Arc;
use sv_core::Context;
use sv_types::{Grant, GrantInput, SubjectKind, SystemRole};

const MANAGERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Admin]);

pub static ROUTES: &[Route] = &[
    Route::get(
        "/api/v1/grants",
        Access::Roles(&[SystemRole::Owner, SystemRole::Admin, SystemRole::Auditor]),
        list,
    ),
    Route::post("/api/v1/grants", MANAGERS, "grant.create", create)
        .json(SMALL)
        .step_up(),
    Route::put("/api/v1/grants/{id}", MANAGERS, "grant.update", update)
        .json(SMALL)
        .step_up(),
    Route::delete("/api/v1/grants/{id}", MANAGERS, "grant.delete", delete).step_up(),
];

fn list(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    page(app.vault.list_grants(&req.ctx)?)
}

/// Id and name of the subject. A name that the administrator types is used only for groups: the vault cannot ask the
/// identity provider for theirs.
fn subject(app: &App, input: &GrantInput) -> Result<(String, String), Fail> {
    match input.subject_kind {
        SubjectKind::User => {
            let who = people::find(&app.vault, &input.subject)?;
            Ok((who.id, who.login))
        }
        SubjectKind::Machine => {
            let id = identity::subject(input.subject_kind, &input.subject);
            let found = app.auth()?.machines.get(&id)?;
            let found = found.ok_or(Fail::invalid_because("There is no such machine."))?;
            Ok((found.id, found.name))
        }
        SubjectKind::SamlGroup | SubjectKind::LdapGroup => {
            let id = identity::subject(input.subject_kind, &input.subject);
            let name = match input.subject_display.trim() {
                "" => id.clone(),
                n => n.to_owned(),
            };
            Ok((id, name))
        }
    }
}

/// The one way in which a right is given or changed. `old`: call it with the turn of the accounts in hand.
pub(super) fn give(
    app: &App,
    req: &Req,
    input: GrantInput,
    old: Option<&Grant>,
) -> Result<Grant, Fail> {
    let same = old.filter(|g| {
        g.subject_kind == input.subject_kind
            && (g.subject == input.subject || g.subject_display == input.subject)
    });
    // Somebody who has left can still lose a right.
    let (subject, subject_display) = match same {
        Some(g) => (g.subject.clone(), g.subject_display.clone()),
        None => subject(app, &input)?,
    };
    let grant = Grant {
        id: old.map(|g| g.id.clone()).unwrap_or_default(),
        subject_kind: input.subject_kind,
        subject,
        subject_display,
        folder: input.folder,
        capabilities: input.capabilities,
        system_role: input.system_role,
        expires_at: input.expires_at,
    };
    if let Some(old) = old {
        keep_with_grant(app, &req.ctx, old, Some(&grant), "grant.update")?;
    }
    let had_role = old.filter(|g| g.system_role.is_some());
    let Some(old) = had_role else {
        return Ok(app.vault.put_grant(&req.ctx, grant)?);
    };
    let taken = (grant.system_role, grant.subject_kind, &grant.subject)
        != (old.system_role, old.subject_kind, &old.subject)
        || grant.expires_at.is_some_and(|at| at <= app.now());
    if !taken {
        return Ok(app.vault.put_grant(&req.ctx, grant)?);
    }
    taking(app, old.subject_kind, &[&old.subject], || {
        let done = app.vault.put_grant(&req.ctx, grant)?;
        people::role_taken(app, old.subject_kind, &old.subject)?;
        Ok(done)
    })
}

fn create(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    ok(&give(app, req, req.json()?, None)?)
}

fn update(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let _turn = app.accounts();
    settle(app)?;
    let all = app.vault.list_grants(&req.ctx)?;
    let old = all.iter().find(|g| g.id == req.param("id"));
    let old = old.ok_or_else(Fail::not_found)?;
    ok(&give(app, req, req.json()?, Some(old))?)
}

fn delete(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let _turn = app.accounts();
    remove(app, &req.ctx, req.param("id"))?;
    done()
}

/// Call it with the turn of the accounts (`App::accounts`) in hand.
pub(super) fn remove(app: &App, ctx: &Context, id: &str) -> Result<(), Fail> {
    settle(app)?;
    let old = app.vault.list_grants(ctx)?;
    let old = old.into_iter().find(|g| g.id == id);
    if let Some(old) = &old {
        keep_with_grant(app, ctx, old, None, "grant.delete")?;
    }
    match old.filter(|g| g.system_role.is_some()) {
        Some(old) => taking(app, old.subject_kind, &[&old.subject], || {
            app.vault.delete_grant(ctx, id)?;
            people::role_taken(app, old.subject_kind, &old.subject)
        }),
        None => Ok(app.vault.delete_grant(ctx, id)?),
    }
}
