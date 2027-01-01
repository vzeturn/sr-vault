//! The periodic review of the access rights. A review takes a picture of every grant; an owner keeps or removes each one.
//! Nobody decides about a right of their own while there is another owner. The finished review stays as evidence.
use super::settings::{CHANGE, save};
use super::{Access, Route, SMALL, grants};
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::people;
use crate::settings as stored;
use crate::state::App;
use crate::way_in::is_lasting_owner;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use sv_core::{AuditEvent, KvOp, SecretBytes};
use sv_types::*;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const READERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Admin, SystemRole::Auditor]);
const OWNER: Access = Access::Roles(&[SystemRole::Owner]);
const COLLECTION: &str = "reviews";
pub const SETTINGS: &str = "reviews";
const DAY: i64 = 86_400_000;
/// A record of the vault holds 1 MiB. The notes come later, so a review starts well below it.
const MAX_START: usize = 600_000;
const MAX_RECORD: usize = 1_000_000;
const TOO_MANY: &str = "There are too many grants for one review.";
const MAX_NOTE: usize = 200;
const KEPT: usize = 500;

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/reviews", READERS, list),
    Route::post("/api/v1/reviews", OWNER, "review.start", start)
        .json(SMALL)
        .step_up(),
    Route::get("/api/v1/reviews/{id}", READERS, |app, req| {
        ok(&load(app, req.param("id"))?)
    }),
    Route::get("/api/v1/reviews/{id}/file", READERS, file),
    Route::post(
        "/api/v1/reviews/{id}/decide",
        OWNER,
        "review.decide",
        decide,
    )
    .json(SMALL)
    .step_up(),
    Route::post(
        "/api/v1/reviews/{id}/finish",
        OWNER,
        "review.finish",
        finish,
    )
    .step_up(),
    Route::put("/api/v1/settings/reviews", OWNER, CHANGE, put_settings)
        .json(SMALL)
        .step_up(),
];

fn read(value: &SecretBytes) -> Result<Review, Fail> {
    serde_json::from_slice(value.expose()).map_err(|_| Fail::internal())
}

fn load(app: &App, id: &str) -> Result<Review, Fail> {
    if id.is_empty() || id.len() > 20 || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Fail::not_found());
    }
    let found = app.vault.kv_get(COLLECTION, id)?;
    read(&found.ok_or_else(Fail::not_found)?.value)
}

/// The newest first.
pub(crate) fn all(app: &App) -> Result<Vec<Review>, Fail> {
    // A page at a time, by rising id: the newest come last.
    let (mut out, mut after) = (Vec::new(), None::<String>);
    loop {
        let rows = app.vault.kv_list(COLLECTION, after.as_deref(), KEPT)?;
        for row in &rows {
            out.push(read(&row.value)?);
        }
        match rows.last() {
            Some(row) if rows.len() >= KEPT => after = Some(row.key.clone()),
            _ => break,
        }
    }
    out.sort_by_key(|r| std::cmp::Reverse(r.started_at));
    Ok(out)
}

fn store(app: &App, req: &Req, r: &Review, event: AuditEvent) -> Result<(), Fail> {
    let value = serde_json::to_vec(r).map_err(|_| Fail::internal())?;
    let op = KvOp::Put {
        collection: COLLECTION.into(),
        key: r.id.clone(),
        value: SecretBytes::new(value),
        expires_at: None,
        expected: None,
    };
    app.vault.kv_write(&req.ctx, vec![op], vec![event])?;
    Ok(())
}

fn event(action: &str, r: &Review) -> AuditEvent {
    AuditEvent::new(action, Outcome::Success).target(&r.id, Some(&r.title))
}

fn count(r: &Review, which: impl Fn(&ReviewLine) -> bool) -> u32 {
    u32::try_from(r.lines.iter().filter(|l| which(l)).count()).unwrap_or(u32::MAX)
}

fn is_open(l: &ReviewLine) -> bool {
    l.answer.is_none() && !l.gone
}

fn settings(app: &App) -> Result<ReviewSettings, Fail> {
    let found = stored::readable(&app.vault, SETTINGS)?;
    Ok(found.unwrap_or(ReviewSettings { every_days: 0 }))
}

/// Counted from the last finished review; without one from the start of the oldest open one, or it is due now.
fn next_due(s: &ReviewSettings, all: &[Review]) -> Option<TimeMs> {
    if let Some(open) = all.iter().find(|r| r.finished_at.is_none()) {
        return Some(open.due_at);
    }
    if s.every_days == 0 {
        return None;
    }
    let last = all.iter().filter_map(|r| r.finished_at).max();
    Some(last.map_or(0, |t| t + i64::from(s.every_days) * DAY))
}

/// For the dashboard: is a review late?
pub fn late(app: &App) -> Result<bool, Fail> {
    let due = next_due(&settings(app)?, &all(app)?);
    Ok(due.is_some_and(|t| t <= app.now()))
}

fn list(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    let (settings, all) = (settings(app)?, all(app)?);
    let next_due = next_due(&settings, &all);
    let items = all
        .into_iter()
        .map(|r| ReviewRow {
            lines: count(&r, |_| true),
            open: count(&r, is_open),
            removed: count(&r, |l| l.answer == Some(ReviewAnswer::Remove)),
            id: r.id,
            title: r.title,
            started_at: r.started_at,
            due_at: r.due_at,
            finished_at: r.finished_at,
            finished_by: r.finished_by,
        })
        .collect();
    ok(&Reviews {
        settings,
        next_due,
        items,
    })
}

fn start(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: ReviewStart = req.json()?;
    let title = input.title.trim().to_owned();
    if title.is_empty() || title.chars().count() > 100 || title.chars().any(char::is_control) {
        return Err(Fail::invalid_because(
            "A review needs a name of at most 100 signs.",
        ));
    }
    if !(1..=90).contains(&input.days) {
        return Err(Fail::invalid_because("A review lasts 1 to 90 days."));
    }
    let _turn = app.accounts();
    if all(app)?.iter().any(|r| r.finished_at.is_none()) {
        return Err(Fail::conflict_because(
            "Another review is still open. Finish it first.",
        ));
    }
    let used = last_used(app)?;
    let lines: Vec<_> = app
        .vault
        .list_grants(&req.ctx)?
        .into_iter()
        .map(|g| fresh(g, &used))
        .collect();
    let now = app.now();
    let r = Review {
        id: now.to_string(),
        title,
        started_at: now,
        started_by: req.ctx.actor.display.clone(),
        due_at: now + i64::from(input.days) * DAY,
        finished_at: None,
        finished_by: None,
        lines,
    };
    if size(&r)? > MAX_START {
        return Err(Fail::conflict_because(TOO_MANY));
    }
    let e = event("review.start", &r).detail("lines", r.lines.len());
    store(app, req, &r, e)?;
    ok(&r)
}

fn fresh(grant: Grant, used: &HashMap<String, TimeMs>) -> ReviewLine {
    ReviewLine {
        last_used: used.get(&grant.subject).copied(),
        grant,
        answer: None,
        decided_by: None,
        decided_at: None,
        note: None,
        own: false,
        gone: false,
    }
}

fn size(r: &Review) -> Result<usize, Fail> {
    Ok(serde_json::to_vec(r).map_err(|_| Fail::internal())?.len())
}

/// By the id that stands in a grant: people and machines.
fn last_used(app: &App) -> Result<HashMap<String, TimeMs>, Fail> {
    let mut out = HashMap::new();
    for k in people::all(&app.vault)? {
        out.extend(k.last_seen.map(|t| (k.id, t)));
    }
    for m in app.auth()?.machines.list()? {
        out.extend(m.last_used.map(|t| (m.id, t)));
    }
    Ok(out)
}

/// Is the right one of the caller: under any of the linked accounts, direct or through a group?
fn is_own(app: &App, req: &Req, g: &Grant) -> Result<bool, Fail> {
    if g.subject_kind != SubjectKind::User {
        let me = &req.ctx.actor;
        return people::reached_by(app, &me.id, Some(me), g);
    }
    let auth = app.auth()?;
    let links = auth.sign_in.people();
    Ok(links.person_of(&g.subject)? == links.person_of(&req.ctx.actor.id)?)
}

/// Is there an owner who can decide about this right of the caller instead? Not one who holds it through the same group:
/// then nobody could. A group of owners that the caller is not in counts as somebody else.
fn another_owner(app: &App, req: &Req, right: &Grant) -> Result<bool, Fail> {
    for g in app.vault.list_grants(&req.ctx)? {
        if !is_lasting_owner(&g) || is_own(app, req, &g)? {
            continue;
        }
        let alike = right.subject_kind != SubjectKind::User
            && g.subject_kind == SubjectKind::User
            && people::reached_by(app, &g.subject, None, right)?;
        if !alike {
            return Ok(true);
        }
    }
    Ok(false)
}

fn decide(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: ReviewDecision = req.json()?;
    let note = input.note.map(|n| n.trim().to_owned());
    let note = note.filter(|n| !n.is_empty());
    if note
        .as_ref()
        .is_some_and(|n| n.chars().count() > MAX_NOTE || n.chars().any(char::is_control))
    {
        return Err(Fail::invalid_because("A note has at most 200 signs."));
    }
    let _turn = app.accounts();
    let mut r = load(app, req.param("id"))?;
    if r.finished_at.is_some() {
        return Err(Fail::conflict_because("This review is finished."));
    }
    let id = &input.grant.id;
    let i = r.lines.iter().position(|l| l.grant.id == *id);
    let i = i.ok_or_else(Fail::not_found)?;
    if r.lines[i].answer == Some(ReviewAnswer::Remove) || r.lines[i].gone {
        return Err(Fail::conflict_because("This right is already gone."));
    }
    // A right that was kept can still be taken away; a second "keep" would put another name under the first decision.
    if r.lines[i].answer.is_some() && input.answer == ReviewAnswer::Keep {
        return Err(Fail::conflict_because("This right is already decided."));
    }
    // The decision is about what the page showed, never about what the grant became since.
    let now = app.vault.list_grants(&req.ctx)?;
    let now = now.into_iter().find(|g| g.id == *id);
    let known = now.as_ref() == Some(&r.lines[i].grant);
    if !known {
        renew(&mut r.lines[i], now);
        let e = event("review.changed_grant", &r).detail("grant", id);
        store(app, req, &r, e)?;
    }
    if !known || input.grant != r.lines[i].grant {
        return Err(Fail::conflict_because(
            "This right has changed since the review began. Look at it again.",
        ));
    }
    let own = is_own(app, req, &r.lines[i].grant)?;
    if own && another_owner(app, req, &r.lines[i].grant)? {
        return Err(Fail::conflict_because(
            "Another owner has to decide about a right of your own.",
        ));
    }
    let l = &mut r.lines[i];
    l.answer = Some(input.answer);
    l.decided_by = Some(req.ctx.actor.display.clone());
    l.decided_at = Some(app.now());
    l.note = note;
    l.own = own;
    let answer = match input.answer {
        ReviewAnswer::Keep => "keep",
        ReviewAnswer::Remove => "remove",
    };
    let subject = r.lines[i].grant.subject_display.clone();
    let e = event("review.decide", &r)
        .detail("grant", id)
        .detail("subject", subject)
        .detail("answer", answer);
    if size(&r)? > MAX_RECORD {
        return Err(Fail::conflict_because(
            "There is no room for this note. Leave it out.",
        ));
    }
    // First the right, then the record: a record that says "removed" while the right stands would be a lie.
    if input.answer == ReviewAnswer::Remove {
        grants::remove(app, &req.ctx, id)?;
    }
    store(app, req, &r, e)?;
    ok(&r)
}

/// The line shows the grant as it is now, and asks again.
fn renew(l: &mut ReviewLine, now: Option<Grant>) {
    l.answer = None;
    l.decided_by = None;
    l.decided_at = None;
    l.note = None;
    l.own = false;
    match now {
        Some(g) => l.grant = g,
        None => l.gone = true,
    }
}

fn finish(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let _turn = app.accounts();
    let mut r = load(app, req.param("id"))?;
    if r.finished_at.is_some() {
        return Err(Fail::conflict_because("This review is finished."));
    }
    let now: HashMap<_, _> = app
        .vault
        .list_grants(&req.ctx)?
        .into_iter()
        .map(|g| (g.id.clone(), g))
        .collect();
    let mut changed = 0;
    for l in &mut r.lines {
        let current = now.get(&l.grant.id);
        if l.answer != Some(ReviewAnswer::Remove) && !l.gone && current != Some(&l.grant) {
            renew(l, current.cloned());
            changed += u32::from(!l.gone);
        }
    }
    // A right given since the review began: taken away and given again it would otherwise pass unseen.
    let seen: HashSet<Id> = r.lines.iter().map(|l| l.grant.id.clone()).collect();
    let mut new: Vec<_> = now
        .into_values()
        .filter(|g| !seen.contains(&g.id))
        .collect();
    new.sort_by(|a, b| a.id.cmp(&b.id));
    if !new.is_empty() {
        let used = last_used(app)?;
        changed += u32::try_from(new.len()).unwrap_or(u32::MAX);
        r.lines.extend(new.into_iter().map(|g| fresh(g, &used)));
        if size(&r)? > MAX_RECORD {
            return Err(Fail::conflict_because(TOO_MANY));
        }
    }
    if changed > 0 {
        let e = event("review.changed_grant", &r).detail("lines", changed);
        store(app, req, &r, e)?;
    }
    if r.lines.iter().any(is_open) {
        return Err(Fail::conflict_because("Some rights are not decided yet."));
    }
    r.finished_at = Some(app.now());
    r.finished_by = Some(req.ctx.actor.display.clone());
    let e = event("review.finish", &r)
        .detail("lines", r.lines.len())
        .detail(
            "removed",
            count(&r, |l| l.answer == Some(ReviewAnswer::Remove)),
        );
    store(app, req, &r, e)?;
    ok(&r)
}

fn put_settings(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let new: ReviewSettings = req.json()?;
    if new.every_days != 0 && !(7..=366).contains(&new.every_days) {
        return Err(Fail::invalid_because(
            "A review is due every 7 to 366 days, or never.",
        ));
    }
    let _one = app.changes();
    if let Some(held) = save(app, req, SETTINGS, &settings(app)?, &new)? {
        return Ok(held);
    }
    ok(&new)
}

/// One field of the table for a spreadsheet: quoted, and never read as a formula, also by one that splits at ";".
pub(crate) fn cell(text: &str) -> String {
    let mut out = String::from("\"");
    let mut first = true;
    for c in text.chars() {
        if first && matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r') {
            out.push('\'');
        }
        if c == '"' {
            out.push('"');
        }
        out.push(c);
        first = matches!(c, ';' | ',' | '\t' | '\r' | '\n' | '"');
    }
    out.push('"');
    out
}

/// Milliseconds as "2027-01-31T08:15:00Z".
pub(crate) fn utc(t: TimeMs) -> String {
    OffsetDateTime::from_unix_timestamp(t.div_euclid(1000))
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_default()
}

pub(super) fn word<T: serde::Serialize>(tag: &T) -> String {
    let v = serde_json::to_value(tag).ok();
    v.and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn table(r: &Review) -> String {
    let mut out = String::from(
        "\u{feff}subject,kind,folder,role,rights,expires,last_used,answer,decided_by,decided_at,own_right,note\r\n",
    );
    let at = |t: Option<TimeMs>| t.map(utc).unwrap_or_default();
    for l in &r.lines {
        let g = &l.grant;
        let rights: Vec<_> = g.capabilities.iter().map(word).collect();
        let answer = match (&l.answer, l.gone) {
            (Some(a), _) => word(a),
            (None, true) => "gone".to_owned(),
            (None, false) => String::new(),
        };
        let cells = [
            g.subject_display.clone(),
            word(&g.subject_kind),
            g.folder.clone(),
            g.system_role.as_ref().map(word).unwrap_or_default(),
            rights.join(" "),
            at(g.expires_at),
            at(l.last_used),
            answer,
            l.decided_by.clone().unwrap_or_default(),
            at(l.decided_at),
            if l.own { "yes" } else { "" }.to_owned(),
            l.note.clone().unwrap_or_default(),
        ];
        out += &cells.iter().map(|c| cell(c)).collect::<Vec<_>>().join(",");
        out += "\r\n";
    }
    out
}

fn file(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let r = load(app, req.param("id"))?;
    let head = [
        (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_owned()),
        (
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"access-review-{}.csv\"", r.id),
        ),
    ];
    Ok((head, table(&r)).into_response())
}
