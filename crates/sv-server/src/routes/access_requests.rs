//! A right for a limited time: asked with a reason and the number of a change ticket, decided by a second person. The
//! grant that an approval makes ends by itself. A request says nothing about whether its folder exists.
use super::approvals::different_people;
use super::settings::{CHANGE, OWNER, save};
use super::{Access, Route, SMALL, grants};
use crate::dispatch::{Req, ok, page};
use crate::error::Fail;
use crate::identity::LOCAL;
use crate::people;
use crate::settings as stored;
use crate::state::App;
use axum::response::Response;
use std::sync::Arc;
use sv_core::policy::valid_folder;
use sv_core::{AuditEvent, KvOp, SecretBytes};
use sv_types::*;

/// A person asks for themselves and sees their own; the handlers check the rest.
const ANYONE: Access = Access::Person("only their own requests; all with a system role");
const MANAGERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Admin]);
const COLLECTION: &str = "access_requests";
pub const SETTINGS: &str = "access_requests";
const DECIDE: &str = "access.decide";
const KEPT: usize = 1_000;
const OPEN_PER_PERSON: usize = 10;
/// Also those that were withdrawn: otherwise one person could push the decided requests of everybody out of the list.
const PER_DAY: usize = 20;
const HOUR: TimeMs = 3_600_000;
const OPEN_FOR: TimeMs = 7 * 24 * HOUR;

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/access-requests", ANYONE, list),
    Route::post("/api/v1/access-requests", ANYONE, "access.request", ask).json(SMALL),
    Route::post(
        "/api/v1/access-requests/{id}/decide",
        MANAGERS,
        DECIDE,
        decide,
    )
    .json(SMALL)
    .step_up(),
    Route::post(
        "/api/v1/access-requests/{id}/withdraw",
        ANYONE,
        "access.withdraw",
        withdraw,
    ),
    Route::get("/api/v1/settings/access-requests", ANYONE, shown),
    Route::put(
        "/api/v1/settings/access-requests",
        OWNER,
        CHANGE,
        put_settings,
    )
    .json(SMALL)
    .step_up(),
];

struct Kept {
    request: AccessRequest,
    revision: u64,
}

/// The oldest first. One that nobody decided in 7 days has ended.
fn all(app: &App) -> Result<Vec<Kept>, Fail> {
    let now = app.now();
    let rows = app.vault.kv_list(COLLECTION, None, KEPT)?;
    let found = rows.iter().filter_map(|row| {
        // One that this version cannot read does not hide the others.
        let Ok(mut request) = serde_json::from_slice::<AccessRequest>(row.value.expose()) else {
            tracing::error!(key = row.key, "a request for access cannot be read");
            return None;
        };
        if request.state == AccessState::Open && now >= request.requested_at + OPEN_FOR {
            request.state = AccessState::Expired;
        }
        Some(Kept {
            request,
            revision: row.revision,
        })
    });
    Ok(found.collect())
}

fn find(app: &App, id: &str) -> Result<Kept, Fail> {
    let found = all(app)?.into_iter().find(|k| k.request.id == id);
    found.ok_or_else(Fail::not_found)
}

fn op(r: &AccessRequest, expected: Option<u64>) -> Result<KvOp, Fail> {
    let value = serde_json::to_vec(r).map_err(|_| Fail::internal())?;
    Ok(KvOp::Put {
        collection: COLLECTION.into(),
        key: r.id.clone(),
        value: SecretBytes::new(value),
        expires_at: None,
        expected,
    })
}

fn event(action: &str, r: &AccessRequest, outcome: Outcome) -> AuditEvent {
    AuditEvent::new(action, outcome)
        .target(&r.id, Some(&r.folder))
        .detail("access_request", &r.id)
        .detail("ticket", &r.ticket)
        .detail("hours", r.hours)
}

fn list(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    // Every system role reads: owner, administrator and auditor.
    let everything = !app.vault.roles(&req.ctx.actor)?.is_empty();
    let mine = &req.ctx.actor.id;
    let found = all(app)?.into_iter().rev().map(|k| k.request);
    page(
        found
            .filter(|r| everything || &r.requester_id == mine)
            .collect(),
    )
}

/// One line of text, trimmed, within the length.
fn text(value: &str, min: usize, max: usize, wrong: &'static str) -> Result<String, Fail> {
    let value = value.trim();
    let n = value.chars().count();
    if n < min || n > max || value.chars().any(char::is_control) {
        return Err(Fail::invalid_because(wrong));
    }
    Ok(value.to_owned())
}

fn ask(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: AccessRequestInput = req.json()?;
    let mut folder = input.folder.trim().to_owned();
    if folder.len() > 1 {
        folder = folder.trim_end_matches('/').to_owned();
    }
    if !valid_folder(&folder) {
        return Err(Fail::invalid_because("This is not the name of a folder."));
    }
    let mut capabilities = input.capabilities;
    capabilities.sort_unstable();
    capabilities.dedup();
    if capabilities.is_empty() {
        return Err(Fail::invalid_because("Choose at least one right."));
    }
    if !(1..=MAX_ACCESS_HOURS).contains(&input.hours) {
        return Err(Fail::invalid_because("Access lasts 1 to 720 hours."));
    }
    let reason = text(&input.reason, 5, 500, "The reason needs 5 to 500 signs.")?;
    let ticket = text(
        &input.ticket,
        0,
        60,
        "The number of the ticket has at most 60 signs.",
    )?;
    if ticket.is_empty() && ticket_required(app)? {
        return Err(Fail::invalid_because("The number of a ticket is needed."));
    }
    // Twice at once: the count and the new request are one turn.
    let _turn = app.accounts();
    let known = all(app)?;
    let auth = app.auth()?;
    let people = auth.sign_in.people();
    let me = people.person_of(&req.ctx.actor.id)?;
    let now = app.now();
    let (mut open, mut today) = (0, 0);
    for r in known.iter().map(|k| &k.request) {
        let is_open = r.state == AccessState::Open;
        let is_new = now < r.requested_at + 24 * HOUR;
        if (is_open || is_new) && people.person_of(&r.requester_id)? == me {
            open += usize::from(is_open);
            today += usize::from(is_new);
        }
    }
    if open >= OPEN_PER_PERSON {
        return Err(Fail::conflict_because(
            "Ten of your requests are open. Withdraw one first.",
        ));
    }
    if today >= PER_DAY {
        return Err(Fail::conflict_because(
            "You made twenty requests in 24 hours. Try again tomorrow.",
        ));
    }
    let r = AccessRequest {
        id: format!("{now:015}-{}", uuid::Uuid::new_v4().simple()),
        requester_id: req.ctx.actor.id.clone(),
        requester: req.ctx.actor.display.clone(),
        folder,
        capabilities,
        hours: input.hours,
        reason,
        ticket,
        requested_at: now,
        state: AccessState::Open,
        decided_by: None,
        decided_at: None,
        note: String::new(),
        grant_id: None,
        ends_at: None,
    };
    let mut ops = vec![op(&r, None)?];
    if known.len() >= KEPT {
        // What was decided is kept longest: it says why somebody had a right.
        let withdrawn = |k: &&Kept| {
            matches!(
                k.request.state,
                AccessState::Withdrawn | AccessState::Expired
            )
        };
        let ended = |k: &&Kept| k.request.state != AccessState::Open;
        let oldest = known.iter().find(withdrawn);
        let Some(oldest) = oldest.or_else(|| known.iter().find(ended)) else {
            return Err(Fail::conflict_because("Too many requests are open."));
        };
        ops.push(KvOp::Delete {
            collection: COLLECTION.into(),
            key: oldest.request.id.clone(),
            expected: None,
        });
    }
    let e = event("access.request", &r, Outcome::Success).reason(Some(r.reason.as_str()));
    app.vault.kv_write(&req.ctx, ops, vec![e])?;
    ok(&r)
}

const NOT_OPEN: &str = "This request has already been decided or has ended.";

fn decide(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let d: AccessDecision = req.json()?;
    let note = text(&d.note, 0, 500, "The note has at most 500 signs.")?;
    let _turn = app.accounts();
    let Kept {
        mut request,
        revision,
    } = find(app, req.param("id"))?;
    if request.state != AccessState::Open {
        return Err(Fail::conflict_because(NOT_OPEN));
    }
    if request.requester_id == req.ctx.actor.id {
        app.refused(&req.ctx, event(DECIDE, &request, Outcome::Denied));
        return Err(Fail::own_request());
    }
    if d.approve {
        let denied = event(DECIDE, &request, Outcome::Denied);
        different_people(app, req, &request.requester_id, denied)?;
        let who = &request.requester_id;
        if who.starts_with(LOCAL) && !people::enabled(&*app.auth()?, who)? {
            return Err(Fail::conflict_because(
                "The account of this person is switched off or gone.",
            ));
        }
    }
    let hours = d.hours.unwrap_or(request.hours);
    if d.approve && !(1..=request.hours).contains(&hours) {
        return Err(Fail::invalid_because("The time can only be made shorter."));
    }
    let open = request.clone();
    let now = app.now();
    request.decided_by = Some(req.ctx.actor.display.clone());
    request.decided_at = Some(now);
    request.note = note;
    request.state = AccessState::Refused;
    if d.approve {
        request.state = AccessState::Approved;
        request.hours = hours;
        request.ends_at = Some(now + i64::from(hours) * HOUR);
    }
    let e = event(DECIDE, &request, Outcome::Success)
        .detail("approved", d.approve)
        .reason(Some(request.note.as_str()));
    // First the decision, then the right: stopped in between there is no right that nobody decided.
    app.vault
        .kv_write(&req.ctx, vec![op(&request, Some(revision))?], vec![e])?;
    if !d.approve {
        return ok(&request);
    }
    let input = GrantInput {
        subject_kind: SubjectKind::User,
        subject: request.requester_id.clone(),
        subject_display: request.requester.clone(),
        folder: request.folder.clone(),
        capabilities: request.capabilities.clone(),
        system_role: None,
        expires_at: request.ends_at,
    };
    match grants::give(app, req, input, None) {
        Ok(grant) => {
            request.grant_id = Some(grant.id.clone());
            let e = event("access.grant", &request, Outcome::Success).detail("grant", &grant.id);
            app.vault
                .kv_write(&req.ctx, vec![op(&request, None)?], vec![e])?;
            ok(&request)
        }
        Err(refused) => {
            let e = event(DECIDE, &open, Outcome::Denied);
            app.vault
                .kv_write(&req.ctx, vec![op(&open, None)?], vec![e])?;
            Err(refused)
        }
    }
}

fn withdraw(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let _turn = app.accounts();
    let Kept {
        mut request,
        revision,
    } = find(app, req.param("id"))?;
    if request.requester_id != req.ctx.actor.id {
        return Err(Fail::not_found());
    }
    if request.state != AccessState::Open {
        return Err(Fail::conflict_because(NOT_OPEN));
    }
    request.state = AccessState::Withdrawn;
    let e = event("access.withdraw", &request, Outcome::Success);
    app.vault
        .kv_write(&req.ctx, vec![op(&request, Some(revision))?], vec![e])?;
    ok(&request)
}

/// A damaged record: nobody knows what was set, so the ticket is required.
fn ticket_required(app: &App) -> Result<bool, Fail> {
    match stored::get::<AccessRequestSettings>(&app.vault, SETTINGS) {
        Ok(found) => Ok(found.is_some_and(|s| s.ticket_required)),
        Err(f) if f.damaged() => Ok(true),
        Err(f) => Err(f),
    }
}

fn shown(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    ok(&AccessRequestSettings {
        ticket_required: ticket_required(app)?,
    })
}

fn put_settings(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let new: AccessRequestSettings = req.json()?;
    let _one = app.changes();
    let old = AccessRequestSettings {
        ticket_required: ticket_required(app)?,
    };
    if let Some(held) = save(app, req, SETTINGS, &old, &new)? {
        return Ok(held);
    }
    ok(&new)
}
