//! Who reads a secret: the applications with a right to it, and the last reads and refusals, for who manages it.
use super::{Access, Route};
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::state::App;
use axum::response::Response;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use sv_core::{AuditEvent, AuditFilter, Context, SecretRef, policy};
use sv_types::{
    AuditRecord, Capability, Outcome, SecretReader, SecretUse, SecretUses, SubjectKind,
};

const ACTION: &str = "secret.uses";
const SIGN_IN: &str = "auth.machine";
/// The newest that the page shows.
const SHOWN: usize = 50;

pub static ROUTES: &[Route] = &[Route::get(
    "/api/v1/secrets/{id}/uses",
    Access::Person("the handler asks for `manage` on the secret"),
    uses,
)];

/// `?from=`: only what happened since then. The page asks with it while an application tries its connection.
fn uses(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let from = req
        .query("from")
        .map(|v| v.parse().map_err(|_| Fail::invalid()))
        .transpose()?;
    let id = SecretRef::Id(req.param("id").to_owned());
    let meta = app.vault.get_secret(&req.ctx, &id)?.meta;
    if !meta.allowed.contains(&Capability::Manage) {
        let event = AuditEvent::new(ACTION, Outcome::Denied)
            .target(&meta.id, Some(&meta.name))
            .detail("why", "no_capability");
        app.refused(&req.ctx, event);
        return Err(Fail::forbidden());
    }
    // The right was asked above, for this one secret; nothing of another secret leaves this function.
    let system = Context::system("secret uses");
    let now = app.now();
    let granted: BTreeSet<String> = app
        .vault
        .list_grants(&system)?
        .into_iter()
        .filter(|g| g.subject_kind == SubjectKind::Machine && policy::active(g, now))
        .filter(|g| g.capabilities.contains(&Capability::Use))
        .filter(|g| policy::covers(&g.folder, &meta.name))
        .map(|g| g.subject)
        .collect();
    let machines = &app.auth()?.machines;
    let mut readers = Vec::new();
    // A refused sign-in names nobody: only the fingerprint of the role id that was sent.
    let mut prints = BTreeMap::new();
    for m in machines.list()? {
        if !granted.contains(&m.id) {
            continue;
        }
        if let Some(role) = machines.role_id(&m.id)? {
            prints.insert(app.vault.fingerprint(&role.to_lowercase())?, m.name.clone());
        }
        readers.push(SecretReader {
            id: m.id,
            name: m.name,
            enabled: m.enabled,
            allowed_cidrs: m.allowed_cidrs,
            last_used: m.last_used,
        });
    }
    let find = |filter: AuditFilter| {
        let page = app.vault.audit_query(&system, &filter, None, 1000)?;
        Ok::<_, Fail>(page.items)
    };
    let mut events: Vec<AuditRecord> = Vec::new();
    for action in ["secret.use", "secret.reveal"] {
        events.extend(find(AuditFilter {
            from,
            target_id: Some(meta.id.clone()),
            action: Some(action.into()),
            ..AuditFilter::default()
        })?);
    }
    if !readers.is_empty() {
        let mut signed = find(AuditFilter {
            from,
            action: Some(SIGN_IN.into()),
            ..AuditFilter::default()
        })?;
        signed.retain(|r| granted.contains(&r.actor_id) || refused_name(&prints, r).is_some());
        events.extend(signed);
    }
    events.sort_unstable_by_key(|r| std::cmp::Reverse(r.seq));
    events.truncate(SHOWN);
    let events = events
        .into_iter()
        .map(|r| SecretUse {
            time: r.time,
            who: refused_name(&prints, &r).unwrap_or(r.actor_display),
            kind: r.actor_kind,
            source_ip: r.source_ip,
            action: r.action,
            outcome: r.outcome,
            why: r.details.get("why").cloned(),
        })
        .collect();
    ok(&SecretUses { readers, events })
}

fn refused_name(prints: &BTreeMap<String, String>, r: &AuditRecord) -> Option<String> {
    if r.action != SIGN_IN || r.outcome == Outcome::Success {
        return None;
    }
    prints.get(r.details.get("name_fingerprint")?).cloned()
}
