//! Less protection for a secret needs a second person (see docs/adr): switching off "needs approval" or
//! "needs reason", a lower sensitivity, or a protected secret into another folder or to another name where
//! somebody gets rights by it. Where nobody else could approve, only the console with recovery shares can do it.
use crate::{
    access::denied,
    engine::Tx,
    error::{Error, Result},
    model::*,
    policy,
    rekey::own,
    reveal::{clean_reason, current_state, is_requester},
    secrets::{SecretRec, by_id, check_live, done},
    vault::Vault,
};
use std::sync::Arc;
use sv_types::*;
use uuid::Uuid;

const NOBODY: Error = Error::Conflict(
    "less protection needs the approval of a second person, and nobody else here may approve; use the console with recovery shares",
);

pub(crate) fn change_of(i: &SecretInput) -> ProtectionChange {
    ProtectionChange {
        name: i.name.clone(),
        sensitivity: i.sensitivity,
        require_reason: i.require_reason,
        require_approval: i.require_approval,
    }
}
/// Name and protection as they are.
pub(crate) fn now(r: &SecretRec) -> ProtectionChange {
    ProtectionChange {
        name: r.name.clone(),
        sensitivity: r.sensitivity,
        require_reason: r.require_reason,
        require_approval: r.require_approval,
    }
}
fn folder(name: &str) -> &str {
    name.rsplit_once('/').map_or("", |(f, _)| f)
}
fn lowers(tx: &Tx<'_>, rec: &SecretRec, c: &ProtectionChange) -> bool {
    let protected =
        rec.require_approval || rec.require_reason || rec.sensitivity > Sensitivity::Normal;
    (rec.require_approval && !c.require_approval)
        || (rec.require_reason && !c.require_reason)
        || c.sensitivity < rec.sensitivity
        || (protected && (folder(&rec.name) != folder(&c.name) || tx.rename_gives(rec, c)))
}
/// The protection after a change, and what it was before.
pub(crate) fn describe(mut e: AuditEvent, old: &SecretRec, new: &SecretRec) -> AuditEvent {
    e = e
        .detail("require_reason", new.require_reason)
        .detail("require_approval", new.require_approval)
        .detail("sensitivity", format!("{:?}", new.sensitivity));
    if old.name != new.name {
        e = e.detail("old_name", &old.name);
    }
    if old.require_reason != new.require_reason {
        e = e.detail("old_require_reason", old.require_reason);
    }
    if old.require_approval != new.require_approval {
        e = e.detail("old_require_approval", old.require_approval);
    }
    if old.sensitivity != new.sensitivity {
        e = e.detail("old_sensitivity", format!("{:?}", old.sensitivity));
    }
    e
}

impl Tx<'_> {
    /// Does somebody have a right at the new name that the same subject does not have at the old one? A grant
    /// may name one secret, so this can happen inside a folder too.
    fn rename_gives(&self, rec: &SecretRec, c: &ProtectionChange) -> bool {
        let grants = || self.cache.grants.values();
        let live = || grants().filter(|g| policy::active(g, self.now));
        let has = |g: &Grant, cap: &Capability| {
            live().any(|o| {
                (o.subject_kind, &o.subject) == (g.subject_kind, &g.subject)
                    && policy::covers(&o.folder, &rec.name)
                    && o.capabilities.contains(cap)
            })
        };
        rec.name != c.name
            && live().any(|g| {
                policy::covers(&g.folder, &c.name) && g.capabilities.iter().any(|cap| !has(g, cap))
            })
    }
    /// `manage` at both places, and no right there that the mover does not have here.
    pub fn may_move(
        &mut self,
        ctx: &Context,
        rec: &SecretRec,
        c: &ProtectionChange,
        action: &str,
    ) -> Result<()> {
        let have = self.rights(&ctx.actor).on(&rec.name);
        let there = self.rights(&ctx.actor).on(&c.name);
        if !there.contains(&Capability::Manage) || !there.is_subset(&have) {
            self.deny(ctx, rec, action, "move_would_give_rights");
            return Err(Error::Denied);
        }
        Ok(())
    }
    /// Uses up the approval when the change takes protection away. Returns who gave it.
    pub fn second_person(
        &mut self,
        ctx: &Context,
        rec: &SecretRec,
        c: &ProtectionChange,
        action: &str,
    ) -> Result<Option<String>> {
        if !lowers(self, rec, c) {
            return Ok(None);
        }
        if ctx.actor.kind == ActorKind::System {
            self.deny(ctx, rec, action, "less_protection_needs_shares");
            return Err(Error::Denied);
        }
        let mut all = self.cache.approvals.iter();
        let found = all.find(|(_, a)| {
            a.secret_id == rec.id
                && is_requester(a, ctx)
                && a.change.as_ref() == Some(c)
                && current_state(a, self.now) == ApprovalState::Approved
        });
        if let Some((id, a)) = found.map(|(id, a)| (*id, a.as_ref().clone())) {
            let by = a.decided_by_id.clone().unwrap_or_default();
            let used = ApprovalRecord {
                release_until: Some(self.now),
                ..a
            };
            self.store_approval(id, &used)?;
            return Ok(Some(by));
        }
        if !self.somebody_else(ctx, rec) {
            self.deny(ctx, rec, action, "nobody_else_may_approve");
            return Err(NOBODY);
        }
        self.deny(ctx, rec, action, "less_protection_without_approval");
        Err(Error::ApprovalRequired)
    }
    /// Could anybody but this person approve? A group counts: its members are known only at sign-in.
    fn somebody_else(&self, ctx: &Context, rec: &SecretRec) -> bool {
        self.cache.grants.values().any(|g| {
            let decides = g.system_role == Some(SystemRole::Owner)
                || (g.capabilities.contains(&Capability::Manage)
                    && policy::covers(&g.folder, &rec.name));
            let other = match g.subject_kind {
                SubjectKind::User => g.subject != ctx.actor.id,
                SubjectKind::Machine => false,
                SubjectKind::SamlGroup | SubjectKind::LdapGroup => true,
            };
            decides && other && policy::active(g, self.now)
        })
    }
    /// Puts name and protection into the record.
    pub fn protect(&mut self, id: Uuid, rec: &mut SecretRec, c: ProtectionChange) -> Result<()> {
        if rec.name != c.name {
            if self.cache.names.contains_key(&c.name) {
                return Err(Error::Conflict("the name is taken"));
            }
            self.forget_name(&id, &rec.name);
            Arc::make_mut(&mut self.cache.names).insert(c.name.clone(), id);
        }
        rec.name = c.name;
        rec.sensitivity = c.sensitivity;
        rec.require_reason = c.require_reason;
        rec.require_approval = c.require_approval;
        Ok(())
    }
}

fn check(c: &ProtectionChange) -> Result<()> {
    match policy::valid_name(&c.name) {
        true => Ok(()),
        false => Err(Error::Invalid("name")),
    }
}

impl Vault {
    /// Asks a second person for less protection: switching off "needs approval" or "needs reason", a lower
    /// sensitivity, or moving a protected secret to another folder or to a name where somebody gets rights
    /// by it. Needs `manage` and a reason. After the
    /// approval `update_secret` with the same change works once.
    pub fn request_protection_change(
        &self,
        ctx: &Context,
        secret_id: &str,
        change: &ProtectionChange,
        reason: &str,
    ) -> Result<ApprovalRecord> {
        check(change)?;
        let reason = clean_reason(Some(reason))?.ok_or(Error::ReasonRequired)?;
        let (ctx, target, change) = (ctx.clone(), by_id(secret_id), change.clone());
        self.writer.submit(move |tx| {
            let action = "approval.request_change";
            let (_, rec) = tx.secret_for(&ctx, &target, &[Capability::Manage], action)?;
            if ctx.actor.kind != ActorKind::User {
                tx.deny(&ctx, &rec, action, "not_a_person");
                return Err(Error::Denied);
            }
            if rec.name != change.name {
                tx.may_move(&ctx, &rec, &change, action)?;
            }
            if !lowers(tx, &rec, &change) {
                return Err(Error::Invalid("this change needs no approval"));
            }
            if !tx.somebody_else(&ctx, &rec) {
                tx.deny(&ctx, &rec, action, "nobody_else_may_approve");
                return Err(NOBODY);
            }
            tx.new_approval(&ctx, &rec, reason, Some(change), action)
        })
    }

    /// Break-glass for an installation with one person: the same change with recovery shares instead of a
    /// second person. Console only (`Context::system`), recorded.
    pub fn change_protection_with_shares(
        &self,
        ctx: &Context,
        secret_id: &str,
        change: &ProtectionChange,
        reason: &str,
        shares: &[&str],
    ) -> Result<Secret> {
        check(change)?;
        let reason = clean_reason(Some(reason))?.ok_or(Error::ReasonRequired)?;
        let (ctx, target, change) = (ctx.clone(), by_id(secret_id), change.clone());
        let shares = own(shares);
        self.writer.alone(move |e| {
            let action = "secret.change_protection";
            let config = e.config()?;
            if ctx.actor.kind != ActorKind::System {
                return e.run_now(move |tx| Err(denied(tx, &ctx, action, "not_the_console")));
            }
            e.prove(&ctx, &config, &shares, action)?;
            e.run_now(move |tx| {
                let (id, old) = tx.secret_for(&ctx, &target, &[Capability::Manage], action)?;
                tx.writable()?;
                check_live(&old, None)?;
                let mut rec = old.as_ref().clone();
                tx.protect(id, &mut rec, change)?;
                let rec = tx.save(id, rec)?;
                let e = describe(done(action, &rec), &old, &rec)
                    .reason(Some(&reason))
                    .detail("approved_by", "recovery shares");
                tx.log(&ctx, e);
                Ok(tx.view_of(&ctx, &rec))
            })
        })
    }
}
