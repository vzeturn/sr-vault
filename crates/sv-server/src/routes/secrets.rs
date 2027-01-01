//! Secrets, their versions and folders. Who may do what is decided and recorded in `sv-core`; this layer adds the
//! fresh second factor for critical secrets and for less protection.
use super::{Access, Route, secret_labels, secret_rules};
use crate::dispatch::{Req, done, ok};
use crate::error::Fail;
use crate::people;
use crate::services::link;
use crate::services::rotation_state::{self, RotationFilter};
use crate::state::App;
use axum::http::{HeaderValue, header};
use axum::response::Response;
use serde::{Deserialize, Serialize, Serializer};
use std::collections::BTreeMap;
use std::sync::Arc;
use sv_core::{AuditEvent, NewVersion, Opened, Secret, SecretFilter, SecretRef, SecretValues};
use sv_types::{
    Capability, Folder, Outcome, RevealRequest, SecretInput, SecretKind, SecretMeta, Sensitivity,
    VersionInfo, Weakening,
};

const CHECKED: Access = Access::Person("sv-core checks the grants of the person");

/// Names the check of a sign-in that a new secret comes from.
const CHECK_TICKET_HEADER: &str = "x-check-ticket";

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/secrets", CHECKED, list),
    Route::post("/api/v1/secrets", CHECKED, "secret.create", create).json(super::NORMAL),
    Route::get("/api/v1/secrets/{id}", CHECKED, read),
    Route::put("/api/v1/secrets/{id}", CHECKED, "secret.update", update),
    Route::delete("/api/v1/secrets/{id}", CHECKED, "secret.delete", delete),
    Route::post(
        "/api/v1/secrets/{id}/restore",
        CHECKED,
        "secret.restore",
        restore,
    ),
    Route::get("/api/v1/secrets/{id}/versions", CHECKED, versions),
    Route::post(
        "/api/v1/secrets/{id}/versions",
        CHECKED,
        "secret.put_version",
        put_version,
    )
    .json(super::NORMAL),
    Route::post(
        "/api/v1/secrets/{id}/reveal",
        CHECKED,
        "secret.reveal",
        reveal,
    )
    .json(super::SMALL),
    Route::get("/api/v1/folders", CHECKED, folders),
];

/// The metadata with its revision as ETag. "If-Match" with it refuses a change on top of somebody else's.
fn answer(s: &Secret) -> Result<Response, Fail> {
    tagged(ok(&s.meta)?, &s.revision.to_string())
}

pub fn tagged(mut res: Response, tag: &str) -> Result<Response, Fail> {
    let tag = HeaderValue::from_str(&format!("\"{tag}\"")).map_err(|_| Fail::internal())?;
    res.headers_mut().insert(header::ETAG, tag);
    Ok(res)
}

pub(super) fn meta(app: &App, req: &Req) -> Result<SecretMeta, Fail> {
    let id = SecretRef::Id(req.param("id").to_owned());
    Ok(app.vault.get_secret(&req.ctx, &id)?.meta)
}

/// Critical secrets ask for a fresh second factor. Somebody without the right gets the refusal of the core instead.
pub(super) fn guard(
    app: &App,
    req: &Req,
    on: &SecretMeta,
    right: Capability,
    action: &str,
) -> Result<(), Fail> {
    if on.sensitivity == Sensitivity::Critical && on.allowed.contains(&right) {
        req.need_step_up(app, action, on)?;
    }
    Ok(())
}

/// For routes that go on with the rights of the server: the core is not asked there, so the right of the person is
/// asked here.
pub(super) fn demand(
    app: &App,
    req: &Req,
    on: &SecretMeta,
    right: Capability,
    action: &'static str,
) -> Result<(), Fail> {
    if !on.allowed.contains(&right) {
        let event = AuditEvent::new(action, Outcome::Denied).target(&on.id, Some(&on.name));
        app.refused(&req.ctx, event);
        return Err(Fail::forbidden());
    }
    guard(app, req, on, right, action)
}

fn folder_of(name: &str) -> &str {
    name.rsplit_once('/').map_or("", |(f, _)| f)
}

/// What a change would make weaker. `sv-core` decides; this list is for the screen and for the second factor.
pub fn weakens(
    old: &SecretMeta,
    name: &str,
    sensitivity: Sensitivity,
    (reason, approval): (bool, bool),
) -> Vec<Weakening> {
    let guarded =
        old.require_approval || old.require_reason || old.sensitivity > Sensitivity::Normal;
    [
        (old.require_approval && !approval, Weakening::ApprovalOff),
        (old.require_reason && !reason, Weakening::ReasonOff),
        (sensitivity < old.sensitivity, Weakening::SensitivityDown),
        (
            guarded && folder_of(&old.name) != folder_of(name),
            Weakening::LeavesProtectedFolder,
        ),
    ]
    .into_iter()
    .filter_map(|(on, w)| on.then_some(w))
    .collect()
}

fn list(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let filter = SecretFilter {
        q: req.query("q"),
        folder: req.query("folder"),
        kind: req.choice::<SecretKind>("kind")?,
        deleted: req.query("deleted").is_some_and(|v| v == "true"),
    };
    let rotating = req.query("rotating").is_some_and(|v| v == "true");
    let rotation = match req.query("rotation") {
        None => None,
        Some(text) => Some(RotationFilter::parse(&text).ok_or_else(Fail::invalid)?),
    };
    let mut cursor = req.query("cursor");
    loop {
        let mut page =
            app.vault
                .list_secrets(&req.ctx, &filter, cursor.as_deref(), req.limit(100))?;
        if rotating {
            page.items.retain(|s| s.rotation.is_some());
        }
        secret_labels::narrow(req, &mut page.items);
        if let Some(want) = rotation {
            let (now, mut kept) = (app.now(), Vec::new());
            for secret in page.items {
                if rotation_state::of(app, &secret.id, now)?.is(want) {
                    kept.push(secret);
                }
            }
            page.items = kept;
        }
        if !page.items.is_empty() || page.next_cursor.is_none() {
            return ok(&page);
        }
        cursor = page.next_cursor;
    }
}

fn create(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: SecretInput = req.json()?;
    let Some(ticket) = req.header(CHECK_TICKET_HEADER).map(str::to_owned) else {
        return answer(&app.vault.create_secret(&req.ctx, input, None)?);
    };
    // The values were proven at a service a moment ago: the new secret is bound to it.
    let tickets = &app.services.tickets;
    let (good, bind) = tickets.take(app, &req.ctx, &ticket, &input)?;
    let made = match app.vault.create_secret(&req.ctx, input, None) {
        Ok(made) => made,
        Err(e) => {
            tickets.put_back(&ticket, good);
            return Err(e.into());
        }
    };
    link::attach(app, &req.ctx, &made.meta, &bind, Some(&good))?;
    answer(&made)
}

fn read(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let id = SecretRef::Id(req.param("id").to_owned());
    answer(&app.vault.get_secret(&req.ctx, &id)?)
}

fn update(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    const ACTION: &str = "secret.update";
    let mut input: SecretInput = req.json()?;
    let change = || {
        let old = meta(app, req)?;
        guard(app, req, &old, Capability::Write, ACTION)?;
        let switches = (input.require_reason, input.require_approval);
        let less = !weakens(&old, &input.name, input.sensitivity, switches).is_empty();
        if less && old.allowed.contains(&Capability::Manage) {
            req.need_step_up(app, ACTION, &old)?;
        }
        req.expected()
    };
    match change() {
        Ok(expected) => match app
            .vault
            .update_secret(&req.ctx, req.param("id"), input, expected)
        {
            Err(sv_core::Error::ApprovalRequired) => Err(Fail::second_person()),
            other => answer(&other?),
        },
        Err(f) => {
            // Wipes them.
            drop(input.values.take().map(SecretValues::new));
            Err(f)
        }
    }
}

fn delete(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let old = meta(app, req)?;
    guard(app, req, &old, Capability::Manage, "secret.delete")?;
    // A caller that names no revision removes as before.
    let gone = match req.query("days") {
        Some(days) => {
            let days = days.parse().map_err(|_| Fail::invalid())?;
            app.vault
                .delete_within(&req.ctx, &old.id, days, req.expected()?)
        }
        None => app.vault.delete_secret(&req.ctx, &old.id, req.expected()?),
    };
    gone.map_err(secret_rules::changed)?;
    link::deleted(app, &old.id);
    done()
}

fn restore(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let old = meta(app, req)?;
    guard(app, req, &old, Capability::Manage, "secret.restore")?;
    if old.deleted_at.is_some() {
        link::coming_back(app, &old.id)?;
    }
    answer(&app.vault.restore_secret(&req.ctx, &old.id)?)
}

/// The author by name, where the vault knows the person; else the id as it is stored.
fn named(app: &App, mut v: VersionInfo) -> VersionInfo {
    if let Ok(Some(k)) = people::get(&app.vault, &v.created_by) {
        v.created_by = k.display;
    }
    v
}

fn versions(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let all = app.vault.versions(&req.ctx, req.param("id"))?;
    let all: Vec<VersionInfo> = all.iter().rev().map(|v| named(app, v.info())).collect();
    ok(&all)
}

/// Without stages the new version becomes the current one. The same token again gives the same version.
#[derive(Deserialize)]
struct VersionInput {
    values: BTreeMap<String, String>,
    #[serde(default)]
    stages: Vec<String>,
    token: Option<String>,
}

fn put_version(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: VersionInput = req.json()?;
    let new = NewVersion {
        values: SecretValues::new(input.values),
        stages: input.stages,
        token: input.token,
    };
    let on = meta(app, req)?;
    guard(app, req, &on, Capability::Write, "secret.put_version")?;
    let made = app
        .vault
        .put_version(&req.ctx, &on.id, new, req.expected()?)?;
    ok(&made.info())
}

/// Writes the fields straight into the buffer of the answer, so that no copy of a value stays in memory.
pub fn fields<S: Serializer>(values: &&SecretValues, s: S) -> Result<S::Ok, S::Error> {
    s.collect_map(values.iter())
}

/// Like `sv_types::Revealed`.
#[derive(Serialize)]
struct Shown<'a> {
    version: u32,
    #[serde(serialize_with = "fields")]
    values: &'a SecretValues,
}

fn reveal(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let request: RevealRequest = req.json()?;
    let on = meta(app, req)?;
    guard(app, req, &on, Capability::Reveal, "secret.reveal")?;
    let Opened {
        version, values, ..
    } = app.vault.reveal(&req.ctx, &on.id, &request)?;
    link::revealed(app, &on.id)?;
    ok(&Shown {
        version: version.version,
        values: &values,
    })
}

/// Every folder on the way to a secret that the caller may see, with the number of secrets below it.
fn folders(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let filter = SecretFilter::default();
    let mut count: BTreeMap<String, u64> = BTreeMap::new();
    let mut cursor = None;
    loop {
        let page = app
            .vault
            .list_secrets(&req.ctx, &filter, cursor.as_deref(), 1000)?;
        for s in &page.items {
            for (at, _) in s.name.match_indices('/') {
                *count.entry(s.name[..at].to_owned()).or_default() += 1;
            }
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    let all = count.into_iter();
    ok(&all
        .map(|(path, secrets)| Folder { path, secrets })
        .collect::<Vec<_>>())
}
