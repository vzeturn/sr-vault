//! What somebody should look at (docs/tests/watch.md, DR and UR). Who may not see a notice gets no sign of it.
use super::{Access, Route, SMALL};
use crate::dispatch::{Req, done, ok};
use crate::error::Fail;
use crate::state::App;
use axum::response::Response;
use std::sync::Arc;
use sv_types::watch::{Notice, NoticeKind, NoticeSeen};
use sv_types::{Capability, SystemRole};

const MAX_NOTE: usize = 200;

pub static ROUTES: &[Route] = &[
    Route::get(
        "/api/v1/notices",
        Access::Person("everybody gets only the notices of what they may see"),
        list,
    ),
    Route::post(
        "/api/v1/notices/{id}/seen",
        Access::Roles(&[SystemRole::Owner, SystemRole::Admin, SystemRole::Auditor]),
        "notice.seen",
        seen,
    )
    .json(SMALL),
];

/// A deleted secret: for an auditor, and for who administers it. Unusual reading: for owners, administrators and
/// auditors.
fn visible(app: &App, req: &Req) -> Result<Vec<Notice>, Fail> {
    let actor = &req.ctx.actor;
    let roles = app.vault.roles(actor)?;
    let auditor = roles.contains(&SystemRole::Auditor);
    let keeper = roles
        .iter()
        .any(|r| matches!(r, SystemRole::Owner | SystemRole::Admin));
    let mut out = Vec::new();
    for notice in app.vault.watch_notices() {
        let shown = match notice.kind {
            NoticeKind::DeletedRead => {
                let id = notice.secret_id.as_deref().unwrap_or_default();
                // A secret that came back or is gone leaves no notice.
                match app.vault.watch_waiting(id)? {
                    None => false,
                    Some(_) if auditor => true,
                    Some(name) => {
                        let have = app.vault.capabilities(actor, &name)?;
                        have.contains(&Capability::Manage) || (keeper && !have.is_empty())
                    }
                }
            }
            NoticeKind::NewAddress | NoticeKind::ManySecrets => auditor || keeper,
        };
        if shown {
            out.push(notice);
        }
    }
    out.sort_by_key(|n| std::cmp::Reverse(n.last_at));
    Ok(out)
}

fn list(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    ok(&visible(app, req)?)
}

fn seen(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: NoticeSeen = req.json()?;
    let note = input.note.trim();
    if note.chars().count() > MAX_NOTE || note.chars().any(char::is_control) {
        return Err(Fail::invalid_because("A note has at most 200 signs."));
    }
    if note.is_empty() {
        return Err(Fail::invalid());
    }
    let id = req.param("id");
    if !visible(app, req)?.iter().any(|n| n.id == id) {
        return Err(Fail::not_found());
    }
    app.vault.watch_seen(&req.ctx, id, note)?;
    done()
}
