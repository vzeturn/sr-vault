//! Grants and role checks.
use crate::{
    engine::Tx,
    error::{Error, Result},
    model::*,
    policy::{self, Rights},
    store::T,
    vault::Vault,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::Arc};
use sv_types::*;
use uuid::Uuid;

/// The row of a grant. With a mark it gives nothing until an owner confirms it (see `recover.rs`).
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StoredGrant {
    #[serde(flatten)]
    pub grant: Grant,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unproven: Option<ChainSays>,
}

impl Tx<'_> {
    pub fn rights(&self, actor: &Actor) -> Rights<'_> {
        Rights::new(self.cache.grants.values().map(Arc::as_ref), actor, self.now)
    }
    /// Ok for the system and for holders of one of the roles; otherwise records the denial.
    pub fn need_role(&mut self, ctx: &Context, roles: &[SystemRole], action: &str) -> Result<()> {
        if has_role(&self.rights(&ctx.actor), &ctx.actor, roles) {
            return Ok(());
        }
        self.refused(ctx, AuditEvent::new(action, Outcome::Denied));
        Err(Error::Denied)
    }
}

/// Records why something is refused, and gives the error for it.
pub(crate) fn denied(tx: &mut Tx<'_>, ctx: &Context, action: &str, why: &str) -> Error {
    let event = AuditEvent::new(action, Outcome::Denied).detail("why", why);
    tx.refused(ctx, event);
    Error::Denied
}

fn has_role(rights: &Rights<'_>, actor: &Actor, roles: &[SystemRole]) -> bool {
    actor.kind == ActorKind::System || rights.roles().iter().any(|r| roles.contains(r))
}

pub(crate) fn parse_id(id: &str) -> Result<Uuid> {
    Uuid::parse_str(id).map_err(|_| Error::NotFound)
}

impl Vault {
    /// Active system roles of an actor, from grants.
    pub fn roles(&self, actor: &Actor) -> Result<Vec<SystemRole>> {
        let view = self.shared.view()?;
        let grants = view.grants.values().map(Arc::as_ref);
        let rights = Rights::new(grants, actor, self.shared.now());
        Ok(rights.roles().into_iter().collect())
    }
    /// What this actor may do with a secret of this name, by the grants.
    pub fn capabilities(&self, actor: &Actor, name: &str) -> Result<Vec<Capability>> {
        let view = self.shared.view()?;
        let grants = view.grants.values().map(Arc::as_ref);
        let rights = Rights::new(grants, actor, self.shared.now());
        Ok(rights.on(name).into_iter().collect())
    }
    /// The same question as `put_grant` asks: does this actor manage all that a grant with this folder reaches?
    pub fn may_give_on(&self, actor: &Actor, folder: &str) -> Result<bool> {
        let view = self.shared.view()?;
        let grants = view.grants.values().map(Arc::as_ref);
        let rights = Rights::new(grants, actor, self.shared.now());
        Ok(rights.on_folder(folder).contains(&Capability::Manage))
    }
    /// Ok for the system and for holders of one of the roles; otherwise records the denial under `action`.
    pub fn authorize(&self, ctx: &Context, roles: &[SystemRole], action: &str) -> Result<()> {
        if ctx.actor.kind == ActorKind::System {
            // Audit and backup of the system go on while the stored state is not proven.
            return self.shared.ring().map(|_| ());
        }
        let view = self.shared.view()?;
        let grants = view.grants.values().map(Arc::as_ref);
        let rights = Rights::new(grants, &ctx.actor, self.shared.now());
        if has_role(&rights, &ctx.actor, roles) {
            return Ok(());
        }
        let refused = AuditEvent::new(action, Outcome::Denied);
        if self.shared.refusal(ctx, &refused) {
            self.record(ctx, refused)?;
        }
        Err(Error::Denied)
    }

    /// Owner, admin, auditor or system. Grants that give nothing after a recovery are in `unproven`.
    pub fn list_grants(&self, ctx: &Context) -> Result<Vec<Grant>> {
        use SystemRole::*;
        self.authorize(ctx, &[Owner, Admin, Auditor], "grant.list")?;
        let view = self.shared.view()?;
        Ok(view.grants.values().map(|g| g.as_ref().clone()).collect())
    }

    /// Empty id creates. The folder "/" means everything, "#" before a name only the secret with this name. Owner may give all; admin only capabilities on
    /// folders where the admin has `manage`, never to themself and never a system role.
    pub fn put_grant(&self, ctx: &Context, mut grant: Grant) -> Result<Grant> {
        if grant.folder.len() > 1 {
            grant.folder = grant.folder.trim_end_matches('/').to_owned();
        }
        grant.capabilities.sort_unstable();
        grant.capabilities.dedup();
        check(&grant, self.shared.now())?;
        let new = grant.id.is_empty();
        let id = match new {
            true => Uuid::new_v4(),
            false => parse_id(&grant.id)?,
        };
        grant.id = id.to_string();
        let ctx = ctx.clone();
        self.writer.submit(move |tx| {
            let action = if new { "grant.create" } else { "grant.update" };
            tx.trusted()?;
            may_change(tx, &ctx, &grant, action)?;
            tx.writable()?;
            if !new {
                let old = tx.cache.grants.get(&id).cloned().ok_or(Error::NotFound)?;
                may_change(tx, &ctx, &old, action)?;
            }
            let had_owner = lasting_owner(tx);
            Arc::make_mut(&mut tx.cache.grants).insert(id, Arc::new(grant.clone()));
            keep_owner(tx, had_owner)?;
            tx.put_record(T::Grants, &id, &grant)?;
            tx.log(&ctx, describe(&grant, action, Outcome::Success));
            Ok(grant)
        })
    }

    /// Same rules as `put_grant`. The last owner grant without end date stays. Works also while changes are
    /// switched off and on a full disk: what takes a right away must not wait for room.
    pub fn delete_grant(&self, ctx: &Context, id: &str) -> Result<()> {
        let id = parse_id(id)?;
        let view = self.shared.view()?;
        let rights = Rights::new(
            view.grants.values().map(Arc::as_ref),
            &ctx.actor,
            self.shared.now(),
        );
        // Nobody else may cost the reserve of the disk.
        let urgent = has_role(&rights, &ctx.actor, &[SystemRole::Owner, SystemRole::Admin])
            && (view.grants.contains_key(&id) || view.off.contains_key(&id));
        let ctx = ctx.clone();
        self.writer.submit_if(urgent, move |tx| {
            tx.trusted()?;
            // Role first, so that a stranger cannot find out which ids exist.
            tx.need_role(
                &ctx,
                &[SystemRole::Owner, SystemRole::Admin],
                "grant.delete",
            )?;
            let on = tx.cache.grants.get(&id).map(|g| g.as_ref().clone());
            let off = tx.cache.off.get(&id).map(|g| g.grant.clone());
            let old = on.or(off).ok_or(Error::NotFound)?;
            may_change(tx, &ctx, &old, "grant.delete")?;
            let had_owner = lasting_owner(tx);
            Arc::make_mut(&mut tx.cache.grants).remove(&id);
            Arc::make_mut(&mut tx.cache.off).remove(&id);
            keep_owner(tx, had_owner)?;
            tx.remove(T::Grants, id.as_bytes());
            tx.log(&ctx, describe(&old, "grant.delete", Outcome::Success));
            Ok(())
        })
    }
}

pub(crate) fn check(g: &Grant, now: TimeMs) -> Result<()> {
    if g.subject.trim() != g.subject || g.subject.is_empty() || g.subject.len() > 1024 {
        return Err(Error::Invalid("subject"));
    }
    if g.subject_display.len() > 1024 {
        return Err(Error::Invalid("subject name"));
    }
    if g.capabilities.is_empty() && g.system_role.is_none() {
        return Err(Error::Invalid("a grant needs a capability or a role"));
    }
    if !g.capabilities.is_empty() && !policy::valid_folder(&g.folder) {
        return Err(Error::Invalid("folder (use / for everything)"));
    }
    if g.system_role.is_some() && g.subject_kind == SubjectKind::Machine {
        return Err(Error::Invalid("a machine cannot have a system role"));
    }
    if !policy::active(g, now) {
        return Err(Error::Invalid("end date is over"));
    }
    Ok(())
}

fn may_change(tx: &mut Tx<'_>, ctx: &Context, g: &Grant, action: &str) -> Result<()> {
    let rights = tx.rights(&ctx.actor);
    let owner = has_role(&rights, &ctx.actor, &[SystemRole::Owner]);
    let admin = rights.roles().contains(&SystemRole::Admin)
        && g.system_role.is_none()
        && !policy::names_actor(g, &ctx.actor)
        && rights.on_folder(&g.folder).contains(&Capability::Manage);
    if owner || admin {
        return Ok(());
    }
    tx.refused(ctx, describe(g, action, Outcome::Denied));
    Err(Error::Denied)
}

/// An owner without end date.
pub(crate) fn lasting(g: &Grant) -> bool {
    g.system_role == Some(SystemRole::Owner) && g.expires_at.is_none()
}
fn lasting_owner(tx: &Tx<'_>) -> bool {
    tx.cache.grants.values().any(|g| lasting(g))
}
fn keep_owner(tx: &Tx<'_>, had_owner: bool) -> Result<()> {
    if had_owner && !lasting_owner(tx) {
        return Err(Error::Conflict("the last owner without end date must stay"));
    }
    Ok(())
}

pub(crate) fn describe(g: &Grant, action: &str, outcome: Outcome) -> AuditEvent {
    let caps: BTreeSet<String> = g.capabilities.iter().map(|c| format!("{c:?}")).collect();
    let mut e = AuditEvent::new(action, outcome)
        .target(&g.id, Some(&g.subject_display))
        .detail("subject", &g.subject)
        .detail("subject_kind", format!("{:?}", g.subject_kind))
        .detail("folder", &g.folder)
        .detail(
            "capabilities",
            caps.into_iter().collect::<Vec<_>>().join(","),
        );
    if let Some(r) = g.system_role {
        e = e.detail("role", format!("{r:?}"));
    }
    if let Some(t) = g.expires_at {
        e = e.detail("expires_at", t);
    }
    e
}
