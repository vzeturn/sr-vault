//! Versions: values, request tokens, labels, and which old versions may go.
use crate::{
    access::parse_id,
    crypto::SecretBytes,
    engine::{Tx, lock},
    error::{Error, Result},
    model::*,
    secrets::{SecretRec, by_id, check_live, check_revision, done},
    store::T,
    vault::Vault,
};
use std::collections::BTreeMap;
use sv_types::*;
use uuid::Uuid;

const MAX_VERSIONS: usize = 100;
const MAX_STAGES: usize = 20;
const MAX_VALUES: usize = 128 * 1024;
/// A younger version is never removed: somebody may still be about to use it.
const YOUNG: i64 = 86_400_000;
pub(crate) const USED_TOKEN: Error = Error::Conflict("this token was already used");

impl SecretRec {
    /// Puts or removes one label. A label is on one version at most; the old CURRENT becomes PREVIOUS.
    pub fn move_stage(&mut self, stage: &str, to: Option<u32>) -> Result<()> {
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
        if let Some(n) = to.filter(|n| stage == STAGE_PENDING && !self.rotated.contains(n)) {
            self.rotated.push(n);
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
    /// A rotation that is not over. It may still need every version that was AWSPENDING in it.
    pub(crate) fn rotating(&self) -> bool {
        use RotationState::*;
        let state = self.rotation.as_ref().map(|r| r.state);
        matches!(state, Some(Pending | Set | Tested | Failed))
    }
    /// Takes out what is over the limit and returns the numbers.
    fn make_room(&mut self, now: TimeMs) -> Result<Vec<u32>> {
        if !self.rotating() {
            let pending = self.with_stage(STAGE_PENDING).map(|v| v.version);
            self.rotated.retain(|n| Some(*n) == pending);
        }
        let mut gone = Vec::new();
        while self.versions.len() > MAX_VERSIONS {
            let free = |v: &VersionRecord| {
                v.stages.is_empty()
                    && now - v.created_at >= YOUNG
                    && !self.rotated.contains(&v.version)
            };
            let old = self.versions.iter().position(free);
            let old = old.ok_or(Error::Conflict(
                "too many versions, and all are labelled, in a rotation or younger than 24 hours",
            ))?;
            gone.push(self.versions.remove(old).version);
        }
        Ok(gone)
    }
}

impl SecretValues {
    /// Number of fields, then length and bytes of each name and value. No JSON, because its parser and
    /// printer leave copies in buffers that are not wiped.
    pub(crate) fn encode(&self) -> SecretBytes {
        let size = self
            .iter()
            .map(|(k, v)| k.len() + v.len() + 8)
            .sum::<usize>()
            + self.original().map_or(0, |t| t.len() + 4);
        let mut out = Vec::with_capacity(size + 4);
        out.extend((self.iter().count() as u32).to_be_bytes());
        for part in self.iter().flat_map(|(k, v)| [k, v]) {
            out.extend((part.len() as u32).to_be_bytes());
            out.extend(part.as_bytes());
        }
        // After the fields: a version of the program that does not know it stops before.
        if let Some(t) = self.original() {
            out.extend((t.len() as u32).to_be_bytes());
            out.extend(t.as_bytes());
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
        let out = Self::new(out);
        match b.is_empty() {
            true => Ok(out),
            false => Ok(out.with_original(text(&mut b)?)),
        }
    }
    pub(crate) fn size(&self) -> usize {
        let fields: usize = self.iter().map(|(k, v)| k.len() + v.len()).sum();
        fields + self.original().map_or(0, str::len)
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
        // The sender's text is a second copy of the fields: it has its own bound.
        let extra = self.original().map_or(0, |t| t.len() + 4);
        if extra > MAX_VALUES || self.encode().expose().len() - extra > MAX_VALUES {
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

pub(crate) fn check_stages(stages: &[String]) -> Result<()> {
    if stages.len() > MAX_STAGES {
        return Err(Error::Invalid("at most 20 stages"));
    }
    if (1..stages.len()).any(|i| stages[..i].contains(&stages[i])) {
        return Err(Error::Invalid("a stage is named twice"));
    }
    stages.iter().try_for_each(|s| check_stage(s))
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

impl Tx<'_> {
    /// Adds a version with its labels. Also returns the numbers of the old ones that went.
    pub fn add_version(
        &mut self,
        ctx: &Context,
        id: &Uuid,
        rec: &mut SecretRec,
        new: &NewVersion,
        action: &str,
    ) -> Result<(VersionRecord, Vec<u32>)> {
        self.shares_confirmed()?;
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
        let gone = match rec.make_room(self.now) {
            Ok(gone) => gone,
            Err(e) => {
                self.deny(ctx, rec, action, "version_limit");
                return Err(e);
            }
        };
        for n in &gone {
            self.remove(T::Versions, &version_key(id, *n));
        }
        let v = rec.select(&VersionSelector::Number(version)).cloned();
        Ok((v.ok_or(Error::Crypto)?, gone))
    }
    /// Looks up the request token. The same request of the same actor again gives its version; every
    /// other use is one and the same conflict, because the answer must not tell anything about the value.
    /// All uses are recorded, and an actor with many conflicts is refused without looking.
    pub fn used_token(
        &mut self,
        ctx: &Context,
        id: &Uuid,
        rec: &SecretRec,
        new: &NewVersion,
        action: &str,
    ) -> Result<Option<VersionRecord>> {
        let Some(token) = &new.token else {
            return Ok(None);
        };
        let Some(v) = rec.select(&VersionSelector::Token(token.clone())) else {
            return Ok(None);
        };
        let now = self.now;
        if lock(&self.shared.counters).blocked(ctx, now) {
            self.deny(ctx, rec, action, "too_many_token_conflicts");
            return Err(Error::Limited);
        }
        let mine = v.created_by == ctx.actor.id && v.created_by_kind == ctx.actor.kind;
        if mine
            && v.asked_stages == new.stages
            && self.open_version(id, v.version)?.encode() == new.values.encode()
        {
            self.log(ctx, done(action, rec).detail("repeated", v.version));
            return Ok(Some(v.clone()));
        }
        lock(&self.shared.counters).conflict(ctx, now);
        let event = AuditEvent::new(action, Outcome::Denied)
            .target(&rec.id, Some(&rec.name))
            .detail("why", "token_used")
            .detail("version", v.version);
        self.log(ctx, event);
        Err(USED_TOKEN)
    }
    pub fn open_version(&self, id: &Uuid, version: u32) -> Result<SecretValues> {
        let row = self
            .get(T::Versions, &version_key(id, version))?
            .ok_or(Error::Integrity)?;
        SecretValues::decode(&self.ring.open_value(id.as_bytes(), version, &row)?)
    }
}

pub(crate) fn check_new(new: &NewVersion) -> Result<()> {
    new.values.check()?;
    check_stages(&new.stages)?;
    match &new.token {
        Some(t) if t.is_empty() || t.len() > 64 || !t.bytes().all(|b| b.is_ascii_graphic()) => {
            Err(Error::Invalid("token"))
        }
        _ => Ok(()),
    }
}
impl Vault {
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
        let size = new.values.size();
        self.writer.submit_sized(&self.shared, size, move |tx| {
            let action = "secret.put_version";
            let pending = new.stages.len() == 1 && new.stages[0] == STAGE_PENDING;
            let caps = match pending {
                true => &[Capability::Write, Capability::Rotate][..],
                false => &[Capability::Write][..],
            };
            let (id, old) = tx.secret_for(&ctx, &target, caps, action)?;
            check_live(&old, None)?;
            if let Some(v) = tx.used_token(&ctx, &id, &old, &new, action)? {
                return Ok(v);
            }
            tx.writable()?;
            check_revision(&old, expected)?;
            let mut rec = old.as_ref().clone();
            let (v, gone) = tx.add_version(&ctx, &id, &mut rec, &new, action)?;
            let rec = tx.save(id, rec)?;
            let e = done(action, &rec)
                .detail("version", v.version)
                .list("stages", &v.stages)
                .list("pruned", &gone);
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
        let stages: Vec<String> = changes.iter().map(|c| c.stage.clone()).collect();
        check_stages(&stages)?;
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
}
