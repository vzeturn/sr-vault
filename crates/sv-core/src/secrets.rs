//! Secrets: metadata, versions, stages, soft delete. Values are only read in `reveal.rs`.
use crate::{
    access::parse_id,
    crypto::SecretBytes,
    engine::Tx,
    error::{Error, Result},
    model::*,
    policy::{self, Rights},
    store::T,
    vault::Vault,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Bound,
    sync::Arc,
};
use sv_types::*;
use uuid::Uuid;

const MAX_VERSIONS: usize = 100;
const MAX_STAGES: usize = 20;
const MAX_VALUES: usize = 128 * 1024;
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
                require_reason: self.require_reason,
                require_approval: self.require_approval,
                rotation: self.rotation.clone(),
                allowed: allowed.into_iter().collect(),
            },
        }
    }
    /// Puts or removes one label. A label is on one version at most; the old CURRENT becomes PREVIOUS.
    fn move_stage(&mut self, stage: &str, to: Option<u32>) -> Result<()> {
        if let Some(n) = to
            && !self.versions.iter().any(|v| v.version == n)
        {
            return Err(Error::NotFound);
        }
        if to.is_none() && stage == STAGE_CURRENT {
            return Err(Error::Conflict("AWSCURRENT must stay on a version"));
        }
        let old = self.with_stage(stage).map(|v| v.version);
        if old == to {
            return Ok(());
        }
        for v in &mut self.versions {
            v.stages.retain(|s| s != stage);
            if Some(v.version) == to {
                v.stages.push(stage.to_owned());
                if v.stages.len() > MAX_STAGES {
                    return Err(Error::Invalid("too many stages on one version"));
                }
            }
        }
        if stage == STAGE_CURRENT && old.is_some() {
            self.move_stage(STAGE_PREVIOUS, old)?;
        }
        Ok(())
    }
}

impl SecretValues {
    /// Number of fields, then length and bytes of each name and value. No JSON, because its parser and
    /// printer leave copies in buffers that are not wiped.
    pub(crate) fn encode(&self) -> SecretBytes {
        let size = self
            .iter()
            .map(|(k, v)| k.len() + v.len() + 8)
            .sum::<usize>();
        let mut out = Vec::with_capacity(size + 4);
        out.extend((self.iter().count() as u32).to_be_bytes());
        for part in self.iter().flat_map(|(k, v)| [k, v]) {
            out.extend((part.len() as u32).to_be_bytes());
            out.extend(part.as_bytes());
        }
        SecretBytes::new(out)
    }
    pub(crate) fn decode(mut b: &[u8]) -> Result<Self> {
        fn number(b: &mut &[u8]) -> Result<usize> {
            let (n, rest) = b.split_first_chunk::<4>().ok_or(Error::Integrity)?;
            *b = rest;
            Ok(u32::from_be_bytes(*n) as usize)
        }
        fn text(b: &mut &[u8]) -> Result<String> {
            let n = number(b)?;
            let (t, rest) = b.split_at_checked(n).ok_or(Error::Integrity)?;
            *b = rest;
            Ok(std::str::from_utf8(t)
                .map_err(|_| Error::Integrity)?
                .to_owned())
        }
        let mut out = BTreeMap::new();
        for _ in 0..number(&mut b)? {
            out.insert(text(&mut b)?, text(&mut b)?);
        }
        Ok(Self::new(out))
    }
    fn check(&self) -> Result<()> {
        let fields = self.fields();
        if fields.is_empty() || fields.len() > 64 {
            return Err(Error::Invalid("1 to 64 fields"));
        }
        if fields
            .iter()
            .any(|f| f.trim().is_empty() || f.len() > 128 || f.chars().any(char::is_control))
        {
            return Err(Error::Invalid("field name"));
        }
        if self.encode().expose().len() > MAX_VALUES {
            return Err(Error::Invalid("values are over 128 KiB"));
        }
        Ok(())
    }
}

/// Key of a version row: secret id | version.
pub(crate) fn version_key(id: &Uuid, version: u32) -> Vec<u8> {
    let mut k = id.as_bytes().to_vec();
    k.extend(version.to_be_bytes());
    k
}

fn check_stage(stage: &str) -> Result<()> {
    let known = [STAGE_CURRENT, STAGE_PENDING, STAGE_PREVIOUS].contains(&stage);
    let custom = !stage.is_empty()
        && stage.len() <= 256
        && !stage.to_ascii_uppercase().starts_with("AWS")
        && stage
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_+=.@-".contains(&b));
    match known || custom {
        true => Ok(()),
        false => Err(Error::Invalid("stage")),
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
            self.log(ctx, e);
            return Err(Error::NotFound);
        };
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
        self.log(ctx, e);
    }
    fn view_of(&self, ctx: &Context, rec: &SecretRec) -> Secret {
        rec.view(self.rights(&ctx.actor).on(&rec.name))
    }
    /// Stores changed metadata with the next revision.
    fn save(&mut self, id: Uuid, mut rec: SecretRec) -> Result<Arc<SecretRec>> {
        rec.revision += 1;
        rec.updated_at = self.now;
        self.put_record(T::Secrets, &id, &rec)?;
        let rec = Arc::new(rec);
        Arc::make_mut(&mut self.cache.secrets).insert(id, rec.clone());
        Ok(rec)
    }
    /// Adds a version with its labels and returns its number.
    fn add_version(
        &mut self,
        ctx: &Context,
        id: &Uuid,
        rec: &mut SecretRec,
        new: &NewVersion,
    ) -> Result<VersionRecord> {
        let version = rec.next_version;
        rec.next_version = version
            .checked_add(1)
            .ok_or(Error::Conflict("no version number left"))?;
        let row = self
            .ring
            .seal_value(id.as_bytes(), version, new.values.encode().expose())?;
        self.put(T::Versions, &version_key(id, version), row);
        rec.versions.push(VersionRecord {
            version,
            created_at: self.now,
            created_by: ctx.actor.id.clone(),
            stages: Vec::new(),
            fields: new.values.fields(),
            token: new
                .token
                .clone()
                .unwrap_or_else(|| Uuid::new_v4().to_string()),
            created_by_kind: ctx.actor.kind,
            asked_stages: new.stages.clone(),
        });
        let default = [STAGE_CURRENT.to_owned()];
        let stages = match new.stages.is_empty() {
            true => &default[..],
            false => &new.stages[..],
        };
        for s in stages {
            rec.move_stage(s, Some(version))?;
        }
        while rec.versions.len() > MAX_VERSIONS {
            // Only a version without any label may go: a labelled one can be live somewhere.
            let old = rec.versions.iter().position(|v| v.stages.is_empty());
            let old = old.ok_or(Error::Conflict("too many labelled versions"))?;
            let gone = rec.versions.remove(old);
            self.remove(T::Versions, &version_key(id, gone.version));
        }
        rec.select(&VersionSelector::Number(version))
            .cloned()
            .ok_or(Error::Crypto)
    }
    /// For a repeated request: the version with this token, if the values are the same.
    fn repeated(
        &self,
        id: &Uuid,
        rec: &SecretRec,
        new: &NewVersion,
    ) -> Result<Option<VersionRecord>> {
        let Some(token) = &new.token else {
            return Ok(None);
        };
        let Some(v) = rec.select(&VersionSelector::Token(token.clone())) else {
            return Ok(None);
        };
        match self.open_version(id, v.version)?.encode() == new.values.encode() {
            true => Ok(Some(v.clone())),
            false => Err(Error::Conflict("this token was used for other values")),
        }
    }
    pub fn open_version(&self, id: &Uuid, version: u32) -> Result<SecretValues> {
        let row = self
            .get(T::Versions, &version_key(id, version))?
            .ok_or(Error::Integrity)?;
        SecretValues::decode(&self.ring.open_value(id.as_bytes(), version, &row)?)
    }
}

fn check_live(rec: &SecretRec, expected: Option<u64>) -> Result<()> {
    if rec.deleted_at.is_some() {
        return Err(Error::Conflict("the secret is deleted"));
    }
    check_revision(rec, expected)
}
fn check_revision(rec: &SecretRec, expected: Option<u64>) -> Result<()> {
    match expected {
        Some(e) if e != rec.revision => Err(Error::StaleRevision),
        _ => Ok(()),
    }
}
fn done(action: &str, rec: &SecretRec) -> AuditEvent {
    AuditEvent::new(action, Outcome::Success).target(&rec.id, Some(&rec.name))
}
fn check_new(new: &NewVersion) -> Result<()> {
    new.values.check()?;
    new.stages.iter().try_for_each(|s| check_stage(s))?;
    match &new.token {
        Some(t) if t.is_empty() || t.len() > 64 || !t.bytes().all(|b| b.is_ascii_graphic()) => {
            Err(Error::Invalid("token"))
        }
        _ => Ok(()),
    }
}
fn by_id(id: &str) -> SecretRef {
    SecretRef::Id(id.to_owned())
}

impl Vault {
    /// Needs `write` on the name. `token` as in `NewVersion`.
    pub fn create_secret(
        &self,
        ctx: &Context,
        mut input: SecretInput,
        token: Option<String>,
    ) -> Result<Secret> {
        let new = input.values.take().map(|v| NewVersion {
            values: SecretValues::new(v),
            stages: Vec::new(),
            token,
        });
        check_meta(&input)?;
        new.as_ref().map_or(Ok(()), check_new)?;
        let ctx = ctx.clone();
        self.writer.submit(move |tx| {
            let action = "secret.create";
            if !tx
                .rights(&ctx.actor)
                .on(&input.name)
                .contains(&Capability::Write)
            {
                let mut e = AuditEvent::new(action, Outcome::Denied);
                e.target_name = Some(input.name.clone());
                tx.log(&ctx, e);
                return Err(Error::Denied);
            }
            if let Some(id) = tx.cache.names.get(&input.name).copied() {
                let rec = tx.cache.secrets.get(&id).cloned().ok_or(Error::Integrity)?;
                if let (None, Some(n)) = (rec.deleted_at, &new)
                    && tx.repeated(&id, &rec, n)?.is_some()
                {
                    return Ok(tx.view_of(&ctx, &rec));
                }
                return Err(Error::Conflict("the name is taken"));
            }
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
            };
            if let Some(n) = &new {
                tx.add_version(&ctx, &id, &mut rec, n)?;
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
    /// the reason and approval switches. A move that gives the mover new rights is refused.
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
        let (ctx, target) = (ctx.clone(), by_id(id));
        self.writer.submit(move |tx| {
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
            if moved {
                let there = tx.rights(&ctx.actor).on(&input.name);
                if !there.contains(&Manage) || !there.is_subset(&have) {
                    tx.deny(&ctx, &old, action, "move_would_give_rights");
                    return Err(Error::Denied);
                }
            }
            tx.writable()?;
            check_live(&old, expected)?;
            let mut rec = old.as_ref().clone();
            if moved {
                if tx.cache.names.contains_key(&input.name) {
                    return Err(Error::Conflict("the name is taken"));
                }
                let names = Arc::make_mut(&mut tx.cache.names);
                names.remove(&old.name);
                names.insert(input.name.clone(), id);
            }
            rec.name = input.name;
            rec.kind = input.kind;
            rec.sensitivity = input.sensitivity;
            rec.description = input.description;
            rec.tags = input.tags;
            rec.expires_at = input.expires_at;
            rec.require_reason = input.require_reason;
            rec.require_approval = input.require_approval;
            if let Some(n) = &new {
                tx.add_version(&ctx, &id, &mut rec, n)?;
            }
            let rec = tx.save(id, rec)?;
            let mut e = done(action, &rec)
                .detail("values_changed", new.is_some())
                .detail("require_reason", rec.require_reason)
                .detail("require_approval", rec.require_approval);
            if moved {
                e = e.detail("old_name", &old.name);
            }
            tx.log(&ctx, e);
            Ok(tx.view_of(&ctx, &rec))
        })
    }

    /// `write`, or `rotate` when the only stage is AWSPENDING.
    pub fn put_version(
        &self,
        ctx: &Context,
        id: &str,
        new: NewVersion,
        expected: Option<u64>,
    ) -> Result<VersionRecord> {
        check_new(&new)?;
        let (ctx, target) = (ctx.clone(), by_id(id));
        self.writer.submit(move |tx| {
            let action = "secret.put_version";
            let pending = new.stages.len() == 1 && new.stages[0] == STAGE_PENDING;
            let caps = match pending {
                true => &[Capability::Write, Capability::Rotate][..],
                false => &[Capability::Write][..],
            };
            let (id, old) = tx.secret_for(&ctx, &target, caps, action)?;
            if let Some(v) = tx.repeated(&id, &old, &new)? {
                return Ok(v);
            }
            tx.writable()?;
            check_live(&old, expected)?;
            let mut rec = old.as_ref().clone();
            let v = tx.add_version(&ctx, &id, &mut rec, &new)?;
            let rec = tx.save(id, rec)?;
            let e = done(action, &rec)
                .detail("version", v.version)
                .detail("stages", v.stages.join(","));
            tx.log(&ctx, e);
            Ok(v)
        })
    }

    /// Moves labels, all or nothing. Moving AWSCURRENT puts AWSPREVIOUS on the old one. `write` or `rotate`.
    pub fn change_stages(
        &self,
        ctx: &Context,
        id: &str,
        changes: &[StageChange],
        expected: Option<u64>,
    ) -> Result<Secret> {
        changes.iter().try_for_each(|c| check_stage(&c.stage))?;
        let (ctx, target, changes) = (ctx.clone(), by_id(id), changes.to_vec());
        self.writer.submit(move |tx| {
            let action = "secret.change_stages";
            let caps = [Capability::Write, Capability::Rotate];
            let (id, old) = tx.secret_for(&ctx, &target, &caps, action)?;
            tx.writable()?;
            check_live(&old, expected)?;
            let mut rec = old.as_ref().clone();
            for c in &changes {
                rec.move_stage(&c.stage, c.to)?;
            }
            let rec = tx.save(id, rec)?;
            let mut e = done(action, &rec);
            for c in &changes {
                let to = c.to.map_or("removed".to_owned(), |v| v.to_string());
                e = e.detail(&c.stage, to);
            }
            tx.log(&ctx, e);
            Ok(tx.view_of(&ctx, &rec))
        })
    }

    pub fn versions(&self, ctx: &Context, id: &str) -> Result<Vec<VersionRecord>> {
        self.get_secret(ctx, &by_id(id))?;
        let view = self.shared.view()?;
        let rec = view.secrets.get(&parse_id(id)?).ok_or(Error::NotFound)?;
        Ok(rec.versions.clone())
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
            |rec, _| match rec.deleted_at.take() {
                Some(_) => Ok(()),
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
    fn manage(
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
        self.writer.submit(move |tx| {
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
                for v in &rec.versions {
                    tx.remove(T::Versions, &version_key(id, v.version));
                }
                tx.remove(T::Secrets, id.as_bytes());
                Arc::make_mut(&mut tx.cache.secrets).remove(id);
                Arc::make_mut(&mut tx.cache.names).remove(&rec.name);
                tx.log(&ctx, done("secret.purge", rec));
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
            expiring_30d: secrets
                .filter(|r| r.expires_at.is_some_and(|t| t <= soon))
                .count() as u64,
            grants: view.grants.len() as u64,
            approvals_waiting: view.approvals.values().filter(waiting).count() as u64,
            audit_records: self.audit_head()?.seq,
        })
    }
}
