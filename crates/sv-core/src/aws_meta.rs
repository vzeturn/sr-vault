//! What only the AWS endpoint knows about a secret: the resource policy, the recovery window, the day of
//! the last read and the rotation rules.

use std::collections::BTreeMap;

use crate::{
    Actor, AuditEvent, Context, Error, Result, Secret, Vault,
    access::parse_id,
    engine::Tx,
    resource_policy::{Ask, Policy},
    secrets::{SecretRec, by_id, done},
    store::{self, T, row},
    versions::version_key,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use sv_types::{ActorKind, Capability, Outcome, TimeMs};
use uuid::Uuid;

pub const DAY_MS: TimeMs = 86_400_000;

/// The rules of `RotateSecret`, kept as they were sent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AwsRotation {
    pub automatically_after_days: Option<u32>,
    pub duration: Option<String>,
    pub schedule_expression: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AwsMeta {
    pub policy: Option<String>,
    /// The machine that each name in the policy meant when it was saved: name to stable id.
    pub policy_machines: BTreeMap<String, String>,
    /// Set by a delete with a recovery window: no restore after it, then the secret is removed.
    pub recover_until: Option<TimeMs>,
    /// Start of the day (UTC) of the last read of the value.
    pub last_accessed: Option<TimeMs>,
    pub rotation: Option<AwsRotation>,
}

impl AwsMeta {
    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether the policy refuses this. A policy that cannot be read refuses everything.
    pub(crate) fn refuses(
        &self,
        rec: &SecretRec,
        actor: &Actor,
        source_ip: Option<&str>,
        action: &str,
        stages: &[String],
        now: TimeMs,
    ) -> bool {
        if actor.kind != ActorKind::Machine {
            return false;
        }
        let Some(text) = &self.policy else {
            return false;
        };
        Policy::parse(text).map_or(true, |p| {
            let own: Vec<&str> = pinned(&self.policy_machines, &actor.id).collect();
            names_of(&self.policy_machines, actor).any(|machine| {
                let ask = Ask {
                    action,
                    machine,
                    source_ip,
                    stages,
                    tags: &rec.tags,
                    now,
                };
                p.denies_held(&ask, &own)
            })
        })
    }

    /// What the policy could keep this machine from: `Some(true)` whatever the request is, `Some(false)` under
    /// conditions. People are never kept from anything.
    pub(crate) fn keeps(&self, actor: &Actor, action: &str) -> Option<bool> {
        if actor.kind != ActorKind::Machine {
            return None;
        }
        let text = self.policy.as_ref()?;
        let Ok(p) = Policy::parse(text) else {
            return Some(true);
        };
        let own: Vec<&str> = pinned(&self.policy_machines, &actor.id).collect();
        names_of(&self.policy_machines, actor)
            .filter_map(|machine| p.keeps(action, machine, &own))
            .max()
    }
}

/// The names a policy may mean this machine by: its name now, and each name that was saved with its id.
/// So a rename does not free a machine, and a new machine under the old name is held too.
fn names_of<'a>(
    saved: &'a BTreeMap<String, String>,
    actor: &'a Actor,
) -> impl Iterator<Item = &'a str> {
    std::iter::once(actor.display.as_str()).chain(pinned(saved, &actor.id))
}

/// The names that were saved with this id.
fn pinned<'a>(saved: &'a BTreeMap<String, String>, id: &'a str) -> impl Iterator<Item = &'a str> {
    let found = saved.iter().filter(move |(_, saved)| *saved == id);
    found.map(|(name, _)| name.as_str())
}

impl Tx<'_> {
    /// Removes a secret and all its versions.
    pub(crate) fn remove_for_good(
        &mut self,
        ctx: &Context,
        id: Uuid,
        rec: &SecretRec,
        action: &str,
    ) {
        for v in &rec.versions {
            self.remove(T::Versions, &version_key(&id, v.version));
        }
        self.remove(T::Secrets, id.as_bytes());
        Arc::make_mut(&mut self.cache.secrets).remove(&id);
        self.forget_name(&id, &rec.name);
        self.log(ctx, crate::secrets::done(action, rec));
    }

    /// Remembers the day of a read. Not a change of the secret: no new revision, and a read still works
    /// when nothing can be written.
    pub(crate) fn note_access(&mut self, id: Uuid, rec: &SecretRec) -> Result<()> {
        let day = self.now - self.now.rem_euclid(DAY_MS);
        if rec.aws.last_accessed == Some(day) || self.writable().is_err() {
            return Ok(());
        }
        let mut rec = rec.clone();
        rec.aws.last_accessed = Some(day);
        self.put_record(T::Secrets, &id, &rec)?;
        Arc::make_mut(&mut self.cache.secrets).insert(id, Arc::new(rec));
        Ok(())
    }
}

impl Vault {
    /// `NotFound` when the caller holds no capability on the secret.
    pub fn aws_meta(&self, ctx: &Context, id: &str) -> Result<AwsMeta> {
        self.get_secret(ctx, &crate::SecretRef::Id(id.to_owned()))?;
        let view = self.shared.view()?;
        let rec = view.secrets.get(&parse_id(id)?).ok_or(Error::NotFound)?;
        Ok(rec.aws.clone())
    }

    /// `Denied`, and a record, when the resource policy refuses a machine. Says nothing about a secret
    /// that does not exist: the operation that follows answers that.
    pub fn check_policy(
        &self,
        ctx: &Context,
        id: &str,
        action: &'static str,
        stages: &[String],
    ) -> Result<()> {
        let Some(rec) = self.refused_by_policy(ctx, id, action, stages)? else {
            return Ok(());
        };
        let ctx = ctx.clone();
        self.writer.submit(move |tx| {
            tx.deny(&ctx, &rec, "aws.policy", action);
            Err(Error::Denied)
        })
    }

    /// The same question without a record, for a list that leaves such a secret out.
    pub fn policy_allows(&self, ctx: &Context, id: &str, action: &str) -> Result<bool> {
        Ok(self.refused_by_policy(ctx, id, action, &[])?.is_none())
    }

    fn refused_by_policy(
        &self,
        ctx: &Context,
        id: &str,
        action: &str,
        stages: &[String],
    ) -> Result<Option<Arc<SecretRec>>> {
        let target = crate::SecretRef::Id(id.to_owned());
        if self.get_secret(ctx, &target).is_err() {
            return Ok(None);
        }
        let view = self.shared.view()?;
        let Some(rec) = view.secrets.get(&parse_id(id)?) else {
            return Ok(None);
        };
        let ip = ctx.source_ip.as_deref();
        let now = self.shared.now();
        let refused = rec.aws.refuses(rec, &ctx.actor, ip, action, stages, now);
        Ok(refused.then(|| rec.clone()))
    }

    /// Writes or takes away the resource policy. `manage`. `machines` gives the id of each machine that the
    /// policy names. A policy that could keep the writer from changing it again is refused. From the first
    /// policy on, a version that does not know policies refuses the file.
    pub fn set_resource_policy(
        &self,
        ctx: &Context,
        id: &str,
        policy: Option<String>,
        machines: BTreeMap<String, String>,
    ) -> Result<Secret> {
        self.set_resource_policy_at(ctx, id, policy, machines, None)
    }

    /// The same, refused when somebody else changed the secret since `expected`.
    pub fn set_resource_policy_at(
        &self,
        ctx: &Context,
        id: &str,
        policy: Option<String>,
        machines: BTreeMap<String, String>,
        expected: Option<u64>,
    ) -> Result<Secret> {
        if let Some(text) = &policy {
            let parsed = Policy::parse(text).map_err(Error::Invalid)?;
            let locked = ["PutResourcePolicy", "DeleteResourcePolicy"]
                .iter()
                .any(|a| names_of(&machines, &ctx.actor).any(|me| parsed.could_deny(me, a)));
            if ctx.actor.kind == ActorKind::Machine && locked {
                return Err(Error::Invalid("the policy would lock out its writer"));
            }
        }
        let action = match policy {
            Some(_) => "secret.policy",
            None => "secret.policy_delete",
        };
        let (ctx, target) = (ctx.clone(), by_id(id));
        self.writer.submit(move |tx| {
            let (id, old) = tx.secret_for(&ctx, &target, &[Capability::Manage], action)?;
            tx.writable()?;
            live(&old)?;
            crate::secrets::check_revision(&old, expected)?;
            if policy.is_some() {
                tx.raise(store::WITH_POLICY)?;
            }
            let mut rec = old.as_ref().clone();
            rec.aws.policy = policy;
            rec.aws.policy_machines = machines;
            let rec = tx.save(id, rec)?;
            tx.log(&ctx, done(action, &rec));
            Ok(tx.view_of(&ctx, &rec))
        })
    }

    /// The rules of `RotateSecret`. `rotate`.
    pub fn set_aws_rotation(
        &self,
        ctx: &Context,
        id: &str,
        rules: Option<AwsRotation>,
    ) -> Result<Secret> {
        let action = "secret.rotation_rules";
        self.manage(ctx, id, Capability::Rotate, action, move |rec, _| {
            live(rec)?;
            rec.aws.rotation = rules;
            Ok(())
        })
    }

    /// Delete with a recovery window of 7 to 30 days. `manage`.
    pub fn delete_secret_within(&self, ctx: &Context, id: &str, days: u32) -> Result<Secret> {
        self.delete_within(ctx, id, days, None)
    }

    /// The same, refused when somebody else changed the secret since `expected`.
    pub fn delete_within(
        &self,
        ctx: &Context,
        id: &str,
        days: u32,
        expected: Option<u64>,
    ) -> Result<Secret> {
        if !(7..=30).contains(&days) {
            return Err(Error::Invalid("The waiting time is 7 to 30 days."));
        }
        let action = "secret.delete";
        self.manage(ctx, id, Capability::Manage, action, move |rec, now| {
            live(rec)?;
            crate::secrets::check_revision(rec, expected)?;
            rec.deleted_at = Some(now);
            rec.aws.recover_until = Some(now + TimeMs::from(days) * DAY_MS);
            Ok(())
        })
    }

    fn restart_windows(&self) -> Result<()> {
        self.writer.submit_urgent(move |tx| {
            tx.writable()?;
            let mut count = 0;
            for (id, old) in tx.cache.secrets.clone().iter() {
                let (Some(from), Some(end)) = (old.deleted_at, old.aws.recover_until) else {
                    continue;
                };
                let mut rec = old.as_ref().clone();
                rec.aws.recover_until = Some(tx.now + (end - from).clamp(0, 30 * DAY_MS));
                tx.save(*id, rec)?;
                count += 1;
            }
            tx.remove(T::Meta, row::RESTORED);
            let event = AuditEvent::new("secret.windows_restarted", Outcome::Success);
            tx.log(
                &Context::system("recovery_window"),
                event.detail("count", count),
            );
            Ok(())
        })
    }

    /// Removes a secret at once, deleted or not. Nothing brings it back. `manage`, a record of its own.
    pub fn force_delete(&self, ctx: &Context, id: &str) -> Result<Secret> {
        let (ctx, target) = (ctx.clone(), crate::SecretRef::Id(id.to_owned()));
        self.writer.submit_urgent(move |tx| {
            let action = "secret.force_delete";
            let (id, rec) = tx.secret_for(&ctx, &target, &[Capability::Manage], action)?;
            tx.writable()?;
            let mut gone = rec.as_ref().clone();
            gone.deleted_at.get_or_insert(tx.now);
            let view = tx.view_of(&ctx, &gone);
            tx.remove_for_good(&ctx, id, &rec, action);
            Ok(view)
        })
    }

    /// Removes what was deleted with a recovery window that is over. For the minute task. In a vault that
    /// comes from a backup the windows start again first: the backup may have been restored for such a secret.
    pub fn purge_due(&self) -> Result<u64> {
        let now = self.shared.now();
        self.shared.view()?;
        let restored = store::border(|| {
            store::fetch(&store::begin_read(&self.shared.db)?, T::Meta, row::RESTORED)
        })?;
        if restored.is_some() {
            self.restart_windows()?;
        }
        let due = move |r: &SecretRec| {
            r.deleted_at.is_some() && r.aws.recover_until.is_some_and(|end| now >= end)
        };
        if !self.shared.view()?.secrets.values().any(|r| due(r)) {
            return Ok(0);
        }
        self.writer.submit_urgent(move |tx| {
            tx.writable()?;
            let ctx = Context::system("recovery_window");
            let old: Vec<_> = tx
                .cache
                .secrets
                .iter()
                .filter(|(_, r)| due(r))
                .map(|(id, r)| (*id, r.clone()))
                .collect();
            for (id, rec) in &old {
                tx.remove_for_good(&ctx, *id, rec, "secret.purge");
            }
            tx.log(
                &ctx,
                AuditEvent::new("secret.purge_due", Outcome::Success).detail("count", old.len()),
            );
            Ok(old.len() as u64)
        })
    }
}

fn live(rec: &SecretRec) -> Result<()> {
    match rec.deleted_at {
        Some(_) => Err(Error::Conflict("the secret is deleted")),
        None => Ok(()),
    }
}
