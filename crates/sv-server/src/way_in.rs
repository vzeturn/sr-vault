//! The break-glass accounts are the way back into the vault when the identity provider is down. One of them always stays
//! an owner, on whichever page a role is taken.
use crate::error::Fail;
use crate::identity::local_id;
use crate::people;
use crate::state::{App, Auth};
use sv_core::Context;
use sv_types::{Grant, SubjectKind, SystemRole};

/// The grants that hold the roles of an account.
pub fn role_grants(app: &App, ctx: &Context, id: &str) -> Result<Vec<Grant>, Fail> {
    let mut all = app.vault.list_grants(ctx)?;
    let actor = local_id(id);
    all.retain(|g| g.subject_kind == SubjectKind::User && g.subject == actor);
    Ok(all)
}

/// A role with an end date is no way in: it ends by itself, and nobody is asked then. The recovery with the shares asks
/// the same, or a vault with nothing but such an owner would have no way back.
pub fn is_lasting_owner(g: &Grant) -> bool {
    g.system_role == Some(SystemRole::Owner) && g.expires_at.is_none()
}

fn is_way_in(g: &Grant) -> bool {
    g.subject_kind == SubjectKind::User && is_lasting_owner(g)
}

pub fn is_owner(app: &App, ctx: &Context, id: &str) -> Result<bool, Fail> {
    Ok(role_grants(app, ctx, id)?.iter().any(is_way_in))
}

/// With the last break-glass owner the way back into the vault would be gone when the identity provider is down.
pub fn keep_a_way_in(app: &App, auth: &Auth, ctx: &Context, leaving: &str) -> Result<(), Fail> {
    for other in auth.local.list()? {
        if other.enabled
            && other.id != leaving
            && is_owner(app, ctx, &other.id)?
            // Without a second factor the account opens nothing. A damaged one is none.
            && auth
                .sign_in
                .totp()
                .is_enrolled(&local_id(&other.id))
                .unwrap_or(false)
        {
            return Ok(());
        }
    }
    Err(Fail::conflict_because(
        "The last break-glass account with the owner role must stay.",
    ))
}

/// The same for a grant that changes to `new`, or goes. Call it with the turn of the accounts (`App::accounts`) in hand,
/// or two changes at once take one owner each.
pub fn keep_with_grant(
    app: &App,
    ctx: &Context,
    old: &Grant,
    new: Option<&Grant>,
    action: &str,
) -> Result<(), Fail> {
    if !is_way_in(old) || new.is_some_and(|n| is_way_in(n) && n.subject == old.subject) {
        return Ok(());
    }
    let auth = app.auth()?;
    let all = auth.local.list()?;
    let Some(account) = all.iter().find(|a| local_id(&a.id) == old.subject) else {
        return Ok(());
    };
    // Who may not take the role at all gets that answer, and it is on record.
    people::owner(app, ctx, action)?;
    let own = role_grants(app, ctx, &account.id)?;
    if !account.enabled || own.iter().any(|g| g.id != old.id && is_way_in(g)) {
        return Ok(());
    }
    keep_a_way_in(app, &auth, ctx, &account.id)
}
