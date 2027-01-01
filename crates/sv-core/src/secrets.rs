//! Secrets: metadata and soft delete. Values are only read in `reveal.rs`.
use crate::{
    access::parse_id,
    aws_meta::AwsMeta,
    engine::{Tx, rd},
    error::{Error, Result},
    model::*,
    policy::{self, Rights},
    protect::change_of,
    store::T,
    vault::Vault,
    versions::{USED_TOKEN, check_new},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Bound,
    sync::Arc,
};
use sv_types::*;
use uuid::Uuid;

const MIN_PURGE_AGE: i64 = 7 * 86_400_000;

/// Stored form of the metadata.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SecretRec {
    pub id: Id,
    pub name: String,
    pub kind: SecretKind,
    pub sensitivity: Sensitivity,
    pub description: String,
    pub tags: BTreeMap<String, String>,
    pub created_at: TimeMs,
    pub updated_at: TimeMs,
    pub expires_at: Option<TimeMs>,
    pub deleted_at: Option<TimeMs>,
    pub require_reason: bool,
    pub require_approval: bool,
    pub rotation: Option<RotationSummary>,
    pub revision: u64,
    pub next_version: u32,
    pub versions: Vec<VersionRecord>,
    /// Versions that were AWSPENDING in the rotation that runs now.
    pub rotated: Vec<u32>,
    /// Set by a recovery: the full protection is on and programs get nothing until an owner confirms it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unproven: Option<Doubt>,
    /// What only the AWS endpoint knows.
    #[serde(default, skip_serializing_if = "AwsMeta::is_empty")]
    pub aws: AwsMeta,
}
/// Why a secret is not proven, and what its row said before the protection was put on.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Doubt {
    pub chain: ChainSays,
    pub stored: ProtectionChange,
}

impl SecretRec {
    pub fn with_stage(&self, stage: &str) -> Option<&VersionRecord> {
        self.versions
            .iter()
            .find(|v| v.stages.iter().any(|s| s == stage))
    }
    pub fn select(&self, s: &VersionSelector) -> Option<&VersionRecord> {
        match s {
            VersionSelector::Current => self.with_stage(STAGE_CURRENT),
            VersionSelector::Stage(s) => self.with_stage(s),
            VersionSelector::Number(n) => self.versions.iter().find(|v| v.version == *n),
            VersionSelector::Token(t) => self.versions.iter().find(|v| v.token == *t),
        }
    }
    fn view(&self, allowed: BTreeSet<Capability>) -> Secret {
        let current = self.with_stage(STAGE_CURRENT);
        Secret {
            revision: self.revision,
            meta: SecretMeta {
                id: self.id.clone(),
                name: self.name.clone(),
                kind: self.kind,
                sensitivity: self.sensitivity,
                description: self.description.clone(),
                fields: current.map(|v| v.fields.clone()).unwrap_or_default(),
                tags: self.tags.clone(),
                current_version: current.map_or(0, |v| v.version),
                created_at: self.created_at,
                updated_at: self.updated_at,
                expires_at: self.expires_at,
                deleted_at: self.deleted_at,
                purge_at: self.deleted_at.and(self.aws.recover_until),
                require_reason: self.require_reason,
                require_approval: self.require_approval,
                rotation: self.rotation.clone(),
                allowed: allowed.into_iter().collect(),
                revision: self.revision,
            },
        }
    }
}

fn check_meta(i: &SecretInput) -> Result<()> {
    if !policy::valid_name(&i.name) {
        return Err(Error::Invalid(
            "name: letters, digits, _ + = . @ - and / between parts",
        ));
    }
    if i.description.chars().count() > 2048 {
        return Err(Error::Invalid("description"));
    }
    let bad = |(k, v): (&String, &String)| {
        k.is_empty() || k.chars().count() > 128 || v.chars().count() > 256
    };
    if i.tags.len() > 50 || i.tags.iter().any(bad) {
        return Err(Error::Invalid("tags"));
    }
    Ok(())
}

impl Tx<'_> {
    /// Finds a secret and asks for one of the capabilities. A caller without any capability gets `NotFound`.
    pub fn secret_for(
        &mut self,
        ctx: &Context,
        target: &SecretRef,
        any_of: &[Capability],
        action: &str,
    ) -> Result<(Uuid, Arc<SecretRec>)> {
        self.trusted()?;
        let id = match target {
            SecretRef::Id(id) => parse_id(id).ok(),
            SecretRef::Name(name) => self.cache.names.get(name).copied(),
        };
        let found = id.and_then(|id| Some((id, self.cache.secrets.get(&id)?.clone())));
        let Some((id, rec)) = found else {
            let mut e = AuditEvent::new(action, Outcome::Failure).detail("why", "not_found");
            match target {
                SecretRef::Id(id) => e.target_id = Some(id.clone()),
                SecretRef::Name(name) => e.target_name = Some(name.clone()),
            }
            self.refused(ctx, e);
            return Err(Error::NotFound);
        };
        self.watch_deleted(ctx, &rec, action);
        let have = self.rights(&ctx.actor).on(&rec.name);
        if any_of.iter().any(|c| have.contains(c)) {
            return Ok((id, rec));
        }
        self.deny(ctx, &rec, action, "no_capability");
        Err(match have.is_empty() {
            true => Error::NotFound,
            false => Error::Denied,
        })
    }
    pub fn deny(&mut self, ctx: &Context, rec: &SecretRec, action: &str, why: &str) {
        let e = AuditEvent::new(action, Outcome::Denied)
            .target(&rec.id, Some(&rec.name))
            .detail("why", why);
        self.refused(ctx, e);
    }
    pub fn view_of(&self, ctx: &Context, rec: &SecretRec) -> Secret {
        rec.view(self.rights(&ctx.actor).on(&rec.name))
    }
    /// After a recovery two secrets may have one name: only the one that holds it gives it up.
    pub fn forget_name(&mut self, id: &Uuid, name: &str) {
        if self.cache.names.get(name) == Some(id) {
            Arc::make_mut(&mut self.cache.names).remove(name);
        }
    }
    /// No secret before enough of the shares came back.
    pub fn shares_confirmed(&self) -> Result<()> {
        match rd(&self.shared.config)
            .as_ref()
            .is_some_and(|c| c.confirmed)
        {
            true => Ok(()),
            false => Err(Error::SharesNotConfirmed),
        }
    }
    /// Stores changed metadata with the next revision.
    pub fn save(&mut self, id: Uuid, mut rec: SecretRec) -> Result<Arc<SecretRec>> {
        rec.revision += 1;
        rec.updated_at = self.now;
        self.put_record(T::Secrets, &id, &rec)?;
        let rec = Arc::new(rec);
        Arc::make_mut(&mut self.cache.secrets).insert(id, rec.clone());
        Ok(rec)
    }
}

pub(crate) fn check_live(rec: &SecretRec, expected: Option<u64>) -> Result<()> {
    if rec.deleted_at.is_some() {
        return Err(Error::Conflict("the secret is deleted"));
    }
    check_revision(rec, expected)
}
pub(crate) fn check_revision(rec: &SecretRec, expected: Option<u64>) -> Result<()> {
    match expected {
        Some(e) if e != rec.revision => Err(Error::StaleRevision),
        _ => Ok(()),
    }
}
pub(crate) fn done(action: &str, rec: &SecretRec) -> AuditEvent {
    AuditEvent::new(action, Outcome::Success).target(&rec.id, Some(&rec.name))
}
pub(crate) fn by_id(id: &str) -> SecretRef {
    SecretRef::Id(id.to_owned())
}

/// Bytes that the names, the description and the tags of a waiting write hold.
fn size_of(i: &SecretInput) -> usize {
    let tags: usize = i.tags.iter().map(|(k, v)| k.len() + v.len()).sum();
    i.name.len() + i.description.len() + tags
}

impl Vault {
    /// Needs `write` on the name. `token` as in `NewVersion`.
    pub fn create_secret(
        &self,
        ctx: &Context,
        mut input: SecretInput,
        token: Option<String>,
    ) -> Result<Secret> {
        let values = input.values.take().map(SecretValues::new);
        self.create_secret_exact(ctx, input, values, token)
    }

    /// The same with values that keep their exact text. `input.values` is not used.
    pub fn create_secret_exact(
        &self,
        ctx: &Context,
        mut input: SecretInput,
        values: Option<SecretValues>,
        token: Option<String>,
    ) -> Result<Secret> {
        input.values.take().map(SecretValues::new);
        let new = values.map(|values| NewVersion {
            values,
            stages: Vec::new(),
            token,
        });
        check_meta(&input)?;
        new.as_ref().map_or(Ok(()), check_new)?;
        let size = size_of(&input) + new.as_ref().map_or(0, |n| n.values.size());
        let ctx = ctx.clone();
        self.writer.submit_sized(&self.shared, size, move |tx| {
            let action = "secret.create";
            tx.trusted()?;
            if !tx
                .rights(&ctx.actor)
                .on(&input.name)
                .contains(&Capability::Write)
            {
                let mut e = AuditEvent::new(action, Outcome::Denied);
                e.target_name = Some(input.name.clone());
                tx.refused(&ctx, e);
                return Err(Error::Denied);
            }
            if let Some(id) = tx.cache.names.get(&input.name).copied() {
                let rec = tx.cache.secrets.get(&id).cloned().ok_or(Error::Integrity)?;
                if let (None, Some(n)) = (rec.deleted_at, &new) {
                    // Only the request that made the secret counts as a repeat.
                    match tx.used_token(&ctx, &id, &rec, n, action) {
                        Ok(Some(v)) if v.version == 1 => return Ok(tx.view_of(&ctx, &rec)),
                        Err(e) if e != USED_TOKEN => return Err(e),
                        _ => {}
                    }
                }
                tx.deny(&ctx, &rec, action, "name_taken");
                return Err(Error::Conflict("the name is taken"));
            }
            // Also without values: the setup may still start again from nothing.
            tx.shares_confirmed()?;
            tx.writable()?;
            let id = Uuid::new_v4();
            let mut rec = SecretRec {
                id: id.to_string(),
                name: input.name,
                kind: input.kind,
                sensitivity: input.sensitivity,
                description: input.description,
                tags: input.tags,
                created_at: tx.now,
                updated_at: tx.now,
                expires_at: input.expires_at,
                deleted_at: None,
                require_reason: input.require_reason,
                require_approval: input.require_approval,
                rotation: None,
                revision: 0,
                next_version: 1,
                versions: Vec::new(),
                rotated: Vec::new(),
                unproven: None,
                aws: AwsMeta::default(),
            };
            if let Some(n) = &new {
                tx.add_version(&ctx, &id, &mut rec, n, action)?;
            }
            Arc::make_mut(&mut tx.cache.names).insert(rec.name.clone(), id);
            let rec = tx.save(id, rec)?;
            tx.log(&ctx, done(action, &rec));
            Ok(tx.view_of(&ctx, &rec))
        })
    }

    /// `NotFound` when the caller holds no capability on it.
    pub fn get_secret(&self, ctx: &Context, target: &SecretRef) -> Result<Secret> {
        let view = self.shared.view()?;
        let id = match target {
            SecretRef::Id(id) => parse_id(id).ok(),
            SecretRef::Name(name) => view.names.get(name).copied(),
        };
        if let Some(rec) = id.and_then(|id| view.secrets.get(&id)) {
            let grants = view.grants.values().map(Arc::as_ref);
            let have = Rights::new(grants, &ctx.actor, self.shared.now()).on(&rec.name);
            if !have.is_empty() {
                return Ok(rec.view(have));
            }
        }
        // Slow path: the refusal is recorded.
        let (ctx, target) = (ctx.clone(), target.clone());
        self.writer.submit(move |tx| {
            let any = &policy::ALL_CAPABILITIES;
            let (_, rec) = tx.secret_for(&ctx, &target, any, "secret.read_meta")?;
            Ok(tx.view_of(&ctx, &rec))
        })
    }

    /// Sorted by name; the cursor is opaque. Only secrets on which the caller has a capability.
    pub fn list_secrets(
        &self,
        ctx: &Context,
        filter: &SecretFilter,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<SecretMeta>> {
        let view = self.shared.view()?;
        let grants = view.grants.values().map(Arc::as_ref);
        let rights = Rights::new(grants, &ctx.actor, self.shared.now());
        let limit = limit.clamp(1, 1000);
        let folder = filter.folder.as_deref().filter(|f| !f.is_empty());
        let folder = folder.map(|f| match f.len() {
            1 => f,
            _ => f.trim_end_matches('/'),
        });
        let q = filter.q.as_ref().map(|q| q.trim().to_lowercase());
        let hit = |rec: &SecretRec| {
            let text = |q: &str| {
                rec.name.to_lowercase().contains(q)
                    || rec.description.to_lowercase().contains(q)
                    || rec
                        .tags
                        .iter()
                        .any(|(k, v)| k.to_lowercase().contains(q) || v.to_lowercase().contains(q))
            };
            rec.deleted_at.is_some() == filter.deleted
                && filter.kind.is_none_or(|k| k == rec.kind)
                && folder.is_none_or(|f| policy::covers(f, &rec.name))
                && q.as_deref().is_none_or(text)
        };
        let start = cursor.map_or(Bound::Unbounded, |c| Bound::Excluded(c.to_owned()));
        let mut items: Vec<SecretMeta> = Vec::new();
        for id in view
            .names
            .range((start, Bound::Unbounded))
            .map(|(_, id)| id)
        {
            let Some(rec) = view.secrets.get(id).filter(|r| hit(r)) else {
                continue;
            };
            let have = rights.on(&rec.name);
            if have.is_empty() {
                continue;
            }
            if items.len() == limit {
                let next_cursor = items.last().map(|m| m.name.clone());
                return Ok(Page { items, next_cursor });
            }
            items.push(rec.view(have).meta);
        }
        Ok(Page {
            items,
            next_cursor: None,
        })
    }

    /// `write` for description, tags, kind, end date and values; `manage` as well for name, sensitivity and
    /// the reason and approval switches. A move that gives the mover new rights is refused. Less protection
    /// (a switch off, a lower sensitivity, or a protected secret into another folder or to a name where somebody
    /// gets rights by it) also needs an approved
    /// `request_protection_change` with the same change; it is used up by this call.
    pub fn update_secret(
        &self,
        ctx: &Context,
        id: &str,
        mut input: SecretInput,
        expected: Option<u64>,
    ) -> Result<Secret> {
        let new = input.values.take().map(|v| NewVersion {
            values: SecretValues::new(v),
            ..NewVersion::default()
        });
        check_meta(&input)?;
        new.as_ref().map_or(Ok(()), check_new)?;
        let size = size_of(&input) + new.as_ref().map_or(0, |n| n.values.size());
        let (ctx, target) = (ctx.clone(), by_id(id));
        self.writer.submit_sized(&self.shared, size, move |tx| {
            use Capability::{Manage, Write};
            let action = "secret.update";
            let (id, old) = tx.secret_for(&ctx, &target, &[Write, Manage], action)?;
            let have = tx.rights(&ctx.actor).on(&old.name);
            let moved = old.name != input.name;
            let protection = moved
                || old.sensitivity != input.sensitivity
                || old.require_reason != input.require_reason
                || old.require_approval != input.require_approval;
            let content = new.is_some()
                || old.description != input.description
                || old.tags != input.tags
                || old.kind != input.kind
                || old.expires_at != input.expires_at;
            if (protection && !have.contains(&Manage)) || (content && !have.contains(&Write)) {
                tx.deny(&ctx, &old, action, "no_capability");
                return Err(Error::Denied);
            }
            let change = change_of(&input);
            if moved {
                tx.may_move(&ctx, &old, &change, action)?;
            }
            tx.writable()?;
            check_live(&old, expected)?;
            let approved_by = tx.second_person(&ctx, &old, &change, action)?;
            let mut rec = old.as_ref().clone();
            tx.protect(id, &mut rec, change)?;
            rec.kind = input.kind;
            rec.description = input.description;
            rec.tags = input.tags;
            rec.expires_at = input.expires_at;
            let gone = match &new {
                Some(n) => tx.add_version(&ctx, &id, &mut rec, n, action)?.1,
                None => Vec::new(),
            };
            let rec = tx.save(id, rec)?;
            let mut e = crate::protect::describe(done(action, &rec), &old, &rec)
                .detail("values_changed", new.is_some())
                .list("pruned", &gone);
            if let Some(by) = approved_by {
                e = e.detail("approved_by", by);
            }
            tx.log(&ctx, e);
            Ok(tx.view_of(&ctx, &rec))
        })
    }

    /// Soft delete, `manage`. The name stays taken until the purge.
    pub fn delete_secret(&self, ctx: &Context, id: &str, expected: Option<u64>) -> Result<Secret> {
        self.manage(
            ctx,
            id,
            Capability::Manage,
            "secret.delete",
            move |rec, now| {
                check_live(rec, expected)?;
                rec.deleted_at = Some(now);
                Ok(())
            },
        )
    }
    pub fn restore_secret(&self, ctx: &Context, id: &str) -> Result<Secret> {
        self.manage(
            ctx,
            id,
            Capability::Manage,
            "secret.restore",
            |rec, now| match rec.deleted_at.take() {
                Some(_) if rec.aws.recover_until.is_some_and(|end| now >= end) => {
                    Err(Error::Conflict("the recovery window is over"))
                }
                Some(_) => {
                    rec.aws.recover_until = None;
                    Ok(())
                }
                None => Err(Error::Conflict("the secret is not deleted")),
            },
        )
    }
    /// Summary shown in lists. `rotate`.
    pub fn set_rotation(
        &self,
        ctx: &Context,
        id: &str,
        rotation: Option<RotationSummary>,
    ) -> Result<Secret> {
        self.manage(
            ctx,
            id,
            Capability::Rotate,
            "secret.rotation",
            move |rec, _| {
                rec.rotation = rotation;
                Ok(())
            },
        )
    }
    pub(crate) fn manage(
        &self,
        ctx: &Context,
        id: &str,
        cap: Capability,
        action: &'static str,
        change: impl FnOnce(&mut SecretRec, TimeMs) -> Result<()> + Send + 'static,
    ) -> Result<Secret> {
        let (ctx, target) = (ctx.clone(), by_id(id));
        self.writer.submit(move |tx| {
            let (id, old) = tx.secret_for(&ctx, &target, &[cap], action)?;
            tx.writable()?;
            let mut rec = old.as_ref().clone();
            change(&mut rec, tx.now)?;
            let rec = tx.save(id, rec)?;
            tx.log(&ctx, done(action, &rec));
            Ok(tx.view_of(&ctx, &rec))
        })
    }

    /// Removes for good what was deleted more than `older_than_ms` ago (at least 7 days). Owner or system.
    pub fn purge_deleted(&self, ctx: &Context, older_than_ms: i64) -> Result<u64> {
        if older_than_ms < MIN_PURGE_AGE {
            return Err(Error::Invalid("deleted secrets stay for 7 days"));
        }
        let ctx = ctx.clone();
        self.writer.submit_urgent(move |tx| {
            tx.trusted()?;
            tx.need_role(&ctx, &[SystemRole::Owner], "secret.purge")?;
            let limit = tx.now - older_than_ms;
            let old: Vec<_> = tx
                .cache
                .secrets
                .iter()
                .filter(|(_, r)| r.deleted_at.is_some_and(|t| t <= limit))
                .map(|(id, r)| (*id, r.clone()))
                .collect();
            for (id, rec) in &old {
                tx.remove_for_good(&ctx, *id, rec, "secret.purge");
            }
            Ok(old.len() as u64)
        })
    }

    pub fn stats(&self) -> Result<Stats> {
        let view = self.shared.view()?;
        let now = self.shared.now();
        let soon = now + 30 * 86_400_000;
        let live = |r: &&Arc<SecretRec>| r.deleted_at.is_none();
        let secrets = view.secrets.values().filter(live);
        let waiting = |a: &&Arc<ApprovalRecord>| {
            crate::reveal::current_state(a, now) == ApprovalState::Waiting
        };
        let count = secrets.clone().count();
        Ok(Stats {
            secrets: count as u64,
            deleted: (view.secrets.len() - count) as u64,
            versions: secrets.clone().map(|r| r.versions.len() as u64).sum(),
            expiring_30d: secrets
                .filter(|r| r.expires_at.is_some_and(|t| t <= soon))
                .count() as u64,
            grants: view.grants.len() as u64,
            approvals_waiting: view.approvals.values().filter(waiting).count() as u64,
            audit_records: self.audit_head()?.seq,
        })
    }
}
