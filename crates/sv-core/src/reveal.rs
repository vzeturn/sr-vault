//! The only two ways to a value, and the approvals. Check, audit record and opening happen inside the
//! writer; the answer leaves it only after the audit record is on the disk.
use crate::{
    access::parse_id,
    engine::Tx,
    error::{Error, Result},
    model::*,
    policy::Rights,
    secrets::{SecretRec, check_live},
    store::T,
    vault::Vault,
};
use std::sync::Arc;
use sv_types::*;
use uuid::Uuid;

const HOUR: i64 = 3_600_000;
const WAIT: i64 = 24 * HOUR;
/// Decided and forgotten requests leave the store after 30 days; the audit chain keeps their history.
const KEEP: i64 = 30 * 24 * HOUR;
const MAX_WAITING: usize = 20;

/// The stored state with time applied.
pub(crate) fn current_state(a: &ApprovalRecord, now: TimeMs) -> ApprovalState {
    match a.state {
        ApprovalState::Waiting if now >= a.created_at + WAIT => ApprovalState::Expired,
        ApprovalState::Approved if a.release_until.is_none_or(|t| now >= t) => {
            ApprovalState::Expired
        }
        s => s,
    }
}

pub(crate) fn is_requester(a: &ApprovalRecord, ctx: &Context) -> bool {
    a.requester_id == ctx.actor.id && a.requester_kind == ctx.actor.kind
}

pub(crate) fn clean_reason(reason: Option<&str>) -> Result<Option<String>> {
    match reason.map(str::trim).filter(|r| !r.is_empty()) {
        Some(r) if r.chars().count() > 500 => Err(Error::Invalid("reason: at most 500 characters")),
        r => Ok(r.map(str::to_owned)),
    }
}

impl Tx<'_> {
    fn has_approval(&self, ctx: &Context, rec: &SecretRec) -> bool {
        self.cache.approvals.values().any(|a| {
            a.secret_id == rec.id
                && a.change.is_none()
                && is_requester(a, ctx)
                && current_state(a, self.now) == ApprovalState::Approved
        })
    }

    /// Opens one version and records it. Every refusal is recorded too.
    fn open_logged(
        &mut self,
        ctx: &Context,
        (id, rec): (Uuid, Arc<SecretRec>),
        version: &VersionSelector,
        fields: &[String],
        reason: Option<String>,
        action: &str,
    ) -> Result<Opened> {
        if rec.deleted_at.is_some() {
            self.deny(ctx, &rec, action, "deleted");
            return Err(Error::Conflict("the secret is deleted"));
        }
        let Some(v) = rec.select(version).cloned() else {
            self.deny(ctx, &rec, action, "no_such_version");
            return Err(Error::NotFound);
        };
        if fields.iter().any(|f| !v.fields.contains(f)) {
            self.deny(ctx, &rec, action, "no_such_field");
            return Err(Error::Invalid("field"));
        }
        let (ip, aws) = (ctx.source_ip.as_deref(), "GetSecretValue");
        if rec
            .aws
            .refuses(&rec, &ctx.actor, ip, aws, &v.stages, self.now)
        {
            self.deny(ctx, &rec, "aws.policy", aws);
            return Err(Error::Denied);
        }
        let mut values = match self.open_version(&id, v.version) {
            Ok(values) => values,
            Err(e) => {
                let event = AuditEvent::new(action, Outcome::Failure)
                    .target(&rec.id, Some(&rec.name))
                    .detail("why", e.code());
                self.log(ctx, event);
                return Err(e);
            }
        };
        let shown = match fields.is_empty() {
            true => &v.fields,
            false => fields,
        };
        values.keep_only(shown);
        self.note_access(id, &rec)?;
        let event = AuditEvent::new(action, Outcome::Success)
            .target(&rec.id, Some(&rec.name))
            .reason(reason.as_deref())
            .detail("version", v.version)
            .list("fields", shown);
        self.log(ctx, event);
        self.watch_read(ctx, &rec);
        Ok(Opened {
            secret_id: rec.id.clone(),
            name: rec.name.clone(),
            version: v,
            values,
        })
    }
}

impl Vault {
    /// For people: checks `reveal`, reason and approval, writes the audit record durably, then returns the
    /// values. Empty `fields` means all.
    pub fn reveal(&self, ctx: &Context, id: &str, request: &RevealRequest) -> Result<Opened> {
        let reason = clean_reason(request.reason.as_deref())?;
        let size: usize = request.fields.iter().map(String::len).sum();
        if request.fields.len() > 64 || size > 64 * 128 {
            return Err(Error::Invalid("field"));
        }
        self.watch_load();
        let (ctx, target) = (ctx.clone(), SecretRef::Id(id.to_owned()));
        let fields = request.fields.clone();
        let version = match request.version {
            Some(n) => VersionSelector::Number(n),
            None => VersionSelector::Current,
        };
        self.writer.submit(move |tx| {
            let action = "secret.reveal";
            let found = tx.secret_for(&ctx, &target, &[Capability::Reveal], action)?;
            let rec = &found.1;
            if ctx.actor.kind != ActorKind::User {
                tx.deny(&ctx, rec, action, "not_a_person");
                return Err(Error::Denied);
            }
            if rec.require_reason && reason.is_none() {
                tx.deny(&ctx, rec, action, "no_reason");
                return Err(Error::ReasonRequired);
            }
            if rec.require_approval && !tx.has_approval(&ctx, rec) {
                tx.deny(&ctx, rec, action, "no_approval");
                return Err(Error::ApprovalRequired);
            }
            tx.open_logged(&ctx, found, &version, &fields, reason, action)
        })
    }

    /// For machines (capability `use`) and the system. Refused for people. Reason and approval do not apply.
    pub fn read_for_app(
        &self,
        ctx: &Context,
        target: &SecretRef,
        version: &VersionSelector,
    ) -> Result<Opened> {
        self.watch_load();
        let (ctx, target, version) = (ctx.clone(), target.clone(), version.clone());
        self.writer.submit(move |tx| {
            let action = "secret.use";
            let found = tx.secret_for(&ctx, &target, &[Capability::Use], action)?;
            if ctx.actor.kind == ActorKind::User {
                tx.deny(&ctx, &found.1, action, "a_person");
                return Err(Error::Denied);
            }
            if found.1.unproven.is_some() {
                // A program cannot ask for an approval, and an old name could give it a secret of others.
                tx.deny(&ctx, &found.1, action, "unproven");
                return Err(Error::Denied);
            }
            tx.open_logged(&ctx, found, &version, &[], None, action)
        })
    }

    /// Needs `reveal` on the secret and a reason. Waits at most 24 hours.
    pub fn request_approval(
        &self,
        ctx: &Context,
        secret_id: &str,
        reason: &str,
    ) -> Result<ApprovalRecord> {
        let reason = clean_reason(Some(reason))?.ok_or(Error::ReasonRequired)?;
        let (ctx, target) = (ctx.clone(), SecretRef::Id(secret_id.to_owned()));
        self.writer.submit(move |tx| {
            let action = "approval.request";
            let (_, rec) = tx.secret_for(&ctx, &target, &[Capability::Reveal], action)?;
            if ctx.actor.kind != ActorKind::User {
                tx.deny(&ctx, &rec, action, "not_a_person");
                return Err(Error::Denied);
            }
            tx.new_approval(&ctx, &rec, reason, None, action)
        })
    }

    /// Another person with `manage` on the secret, or an Owner. Refusing an approved request takes it back;
    /// that works also while changes are switched off and on a full disk.
    /// `release_minutes` 1 to 1440.
    pub fn decide_approval(
        &self,
        ctx: &Context,
        id: &str,
        approve: bool,
        release_minutes: u32,
    ) -> Result<ApprovalRecord> {
        if approve && !(1..=1440).contains(&release_minutes) {
            return Err(Error::Invalid("release time: 1 to 1440 minutes"));
        }
        let id = parse_id(id)?;
        // Only who may decide can cost the reserve of the disk.
        let urgent = !approve && self.may_refuse(ctx, &id)?;
        let ctx = ctx.clone();
        self.writer.submit_if(urgent, move |tx| {
            let action = "approval.decide";
            tx.trusted()?;
            let Some(a) = tx.cache.approvals.get(&id).cloned() else {
                let e = AuditEvent::new(action, Outcome::Failure).target(&id.to_string(), None);
                tx.refused(&ctx, e.detail("why", "not_found"));
                return Err(Error::NotFound);
            };
            let secret = parse_id(&a.secret_id)?;
            let rec = tx
                .cache
                .secrets
                .get(&secret)
                .cloned()
                .ok_or(Error::NotFound)?;
            let person = ctx.actor.kind == ActorKind::User;
            let own = a.requester_id == ctx.actor.id;
            if !person || own || !may_decide(&tx.rights(&ctx.actor), &rec.name) {
                let why = if own { "own_request" } else { "no_capability" };
                let visible = own || !tx.rights(&ctx.actor).on(&rec.name).is_empty();
                tx.deny(&ctx, &rec, action, why);
                return Err(if visible {
                    Error::Denied
                } else {
                    Error::NotFound
                });
            }
            let state = match (current_state(&a, tx.now), approve) {
                (ApprovalState::Waiting, true) => ApprovalState::Approved,
                (ApprovalState::Waiting | ApprovalState::Approved, false) => ApprovalState::Refused,
                _ => {
                    return Err(Error::Conflict(
                        "the request was already decided or is over",
                    ));
                }
            };
            if approve {
                tx.writable()?;
            }
            let mut a = a.as_ref().clone();
            a.state = state;
            a.release_until = approve.then(|| tx.now + i64::from(release_minutes) * 60_000);
            a.decided_by_id = Some(ctx.actor.id.clone());
            a.decided_by_display = Some(ctx.actor.display.clone());
            tx.store_approval(id, &a)?;
            let mut e = AuditEvent::new(action, Outcome::Success)
                .target(&rec.id, Some(&rec.name))
                .detail("approval", &a.id)
                .detail("requester", &a.requester_id)
                .detail("approved", approve);
            if let Some(t) = a.release_until {
                e = e.detail("release_until", t);
            }
            tx.log(&ctx, with_change(e, &a));
            Ok(a)
        })
    }

    fn may_refuse(&self, ctx: &Context, id: &Uuid) -> Result<bool> {
        let view = self.shared.view()?;
        let grants = view.grants.values().map(Arc::as_ref);
        let rights = Rights::new(grants, &ctx.actor, self.shared.now());
        let secret = view.approvals.get(id).map(|a| parse_id(&a.secret_id));
        let secret = secret.transpose()?.and_then(|id| view.secrets.get(&id));
        Ok(ctx.actor.kind == ActorKind::User
            && secret.is_some_and(|s| may_decide(&rights, &s.name)))
    }

    /// The caller's own requests and those the caller may decide, newest first.
    pub fn list_approvals(&self, ctx: &Context) -> Result<Vec<ApprovalRecord>> {
        let view = self.shared.view()?;
        let now = self.shared.now();
        let rights = Rights::new(view.grants.values().map(Arc::as_ref), &ctx.actor, now);
        let system = ctx.actor.kind == ActorKind::System;
        let mut out: Vec<ApprovalRecord> = view
            .approvals
            .values()
            .filter(|a| {
                // The present name decides: the secret may have been moved.
                let name = parse_id(&a.secret_id)
                    .ok()
                    .and_then(|id| Some(view.secrets.get(&id)?.name.as_str()));
                system
                    || (a.requester_id == ctx.actor.id && a.requester_kind == ctx.actor.kind)
                    || name.is_some_and(|n| may_decide(&rights, n))
            })
            .map(|a| ApprovalRecord {
                state: current_state(a, now),
                ..a.as_ref().clone()
            })
            .collect();
        out.sort_by(|a, b| (b.created_at, &b.id).cmp(&(a.created_at, &a.id)));
        Ok(out)
    }
}

fn with_change(e: AuditEvent, a: &ApprovalRecord) -> AuditEvent {
    let Some(c) = &a.change else {
        return e;
    };
    e.detail("new_name", &c.name)
        .detail("new_sensitivity", format!("{:?}", c.sensitivity))
        .detail("new_require_reason", c.require_reason)
        .detail("new_require_approval", c.require_approval)
}

fn may_decide(rights: &Rights<'_>, name: &str) -> bool {
    rights.on(name).contains(&Capability::Manage) || rights.roles().contains(&SystemRole::Owner)
}

impl Tx<'_> {
    /// One waiting or running approval per person, secret and kind: so a refusal always ends the right.
    pub fn new_approval(
        &mut self,
        ctx: &Context,
        rec: &SecretRec,
        reason: String,
        change: Option<ProtectionChange>,
        action: &str,
    ) -> Result<ApprovalRecord> {
        self.writable()?;
        check_live(rec, None)?;
        let now = self.now;
        let old: Vec<Uuid> = self
            .cache
            .approvals
            .iter()
            .filter(|(_, a)| a.release_until.unwrap_or(a.created_at) + KEEP < now)
            .map(|(id, _)| *id)
            .collect();
        for id in old {
            Arc::make_mut(&mut self.cache.approvals).remove(&id);
            self.remove(T::Approvals, id.as_bytes());
        }
        let mine: Vec<&Arc<ApprovalRecord>> = self
            .cache
            .approvals
            .values()
            .filter(|a| {
                is_requester(a, ctx)
                    && matches!(
                        current_state(a, now),
                        ApprovalState::Waiting | ApprovalState::Approved
                    )
            })
            .collect();
        let same = |a: &&Arc<ApprovalRecord>| {
            a.secret_id == rec.id && a.change.is_some() == change.is_some()
        };
        if mine.iter().any(same) {
            return Err(Error::Conflict("a request is already waiting or approved"));
        }
        if mine.len() >= MAX_WAITING {
            return Err(Error::Conflict("too many requests are waiting"));
        }
        let id = Uuid::new_v4();
        let a = ApprovalRecord {
            id: id.to_string(),
            secret_id: rec.id.clone(),
            secret_name: rec.name.clone(),
            requester_id: ctx.actor.id.clone(),
            requester_kind: ctx.actor.kind,
            requester_display: ctx.actor.display.clone(),
            reason,
            state: ApprovalState::Waiting,
            created_at: now,
            release_until: None,
            decided_by_id: None,
            decided_by_display: None,
            change,
        };
        self.store_approval(id, &a)?;
        let e = AuditEvent::new(action, Outcome::Success)
            .target(&rec.id, Some(&rec.name))
            .reason(Some(&a.reason))
            .detail("approval", &a.id);
        self.log(ctx, with_change(e, &a));
        Ok(a)
    }
    pub fn store_approval(&mut self, id: Uuid, a: &ApprovalRecord) -> Result<()> {
        self.put_record(T::Approvals, &id, a)?;
        Arc::make_mut(&mut self.cache.approvals).insert(id, Arc::new(a.clone()));
        Ok(())
    }
}
