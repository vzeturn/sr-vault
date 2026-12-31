//! Who reads a secret: the applications with a right to it, and the last reads and refusals, for who manages it.
use super::{Access, Route};
use crate::aws;
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::state::App;
use axum::response::Response;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use sv_core::{AuditEvent, Context, SecretRef, policy};
use sv_types::{
    AuditRecord, Capability, Outcome, SecretReader, SecretUse, SecretUses, SubjectKind,
};

const ACTION: &str = "secret.uses";
const SIGN_IN: &str = "auth.machine";
/// The newest that the page shows.
const SHOWN: usize = 50;
/// Fingerprint of a name for signing in, and whose it is.
type Prints = BTreeMap<String, (String, String)>;

pub static ROUTES: &[Route] = &[Route::get(
    "/api/v1/secrets/{id}/uses",
    Access::Person("the handler asks for `manage` on the secret"),
    uses,
)
// The page asks again and again while it waits for the first call of an application.
.background()];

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
    // A refused sign-in names nobody: only the fingerprint of the role id or the AWS key id that was sent.
    let mut prints = Prints::new();
    for m in machines.list()? {
        if !granted.contains(&m.id) {
            continue;
        }
        let names = [machines.role_id(&m.id)?, m.access_key_id];
        for name in names.into_iter().flatten() {
            let print = app.vault.fingerprint(&name.to_lowercase())?;
            prints.insert(print, (m.id.clone(), m.name.clone()));
        }
        readers.push(SecretReader {
            id: m.id,
            name: m.name,
            enabled: m.enabled,
            allowed_cidrs: m.allowed_cidrs,
            last_used: m.last_used,
        });
    }
    let signs_in = |r: &AuditRecord| matches!(r.action.as_str(), SIGN_IN | aws::REFUSED);
    let wanted = |r: &AuditRecord| match r.action.as_str() {
        "secret.use" | "secret.reveal" => r.target_id.as_deref() == Some(meta.id.as_str()),
        _ => signs_in(r) && (granted.contains(&r.actor_id) || refused_name(&prints, r).is_some()),
    };
    let (events, more) = app.vault.audit_recent(&system, from, SHOWN, wanted)?;
    let events = events
        .into_iter()
        .map(|r| {
            let (who_id, who) = refused_name(&prints, &r)
                .cloned()
                .unwrap_or((r.actor_id, r.actor_display));
            SecretUse {
                time: r.time,
                who_id,
                who,
                kind: r.actor_kind,
                source_ip: r.source_ip,
                action: r.action,
                outcome: r.outcome,
                why: r.details.get("why").cloned(),
            }
        })
        .collect();
    ok(&SecretUses {
        readers,
        events,
        more,
    })
}

/// Id and name of the application whose name a refused sign-in or a refused signature held.
fn refused_name<'a>(prints: &'a Prints, r: &AuditRecord) -> Option<&'a (String, String)> {
    if r.outcome == Outcome::Success {
        return None;
    }
    prints.get(r.details.get("name_fingerprint")?)
}
