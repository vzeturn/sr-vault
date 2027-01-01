//! The changes of the settings: read them, approve or refuse a waiting one, put an old value back. A change is applied
//! by the route that saves the setting, with all its checks; see [`crate::config_changes`].
use super::approvals::different_people;
use super::settings::{OWNER, READERS, SETTERS, save};
use super::{Access, Route, SMALL};
use crate::config_changes::{self as changes, Order, RESTORE_METHOD, SWITCH};
use crate::dispatch::{Req, ok, page};
use crate::error::Fail;
use crate::identity::LOCAL;
use crate::people;
use crate::state::App;
use axum::http::{Method, StatusCode};
use axum::response::Response;
use std::collections::BTreeSet;
use std::sync::Arc;
use sv_core::AuditEvent;
use sv_types::*;

const DECIDE: &str = "settings.decide";
const RESTORE: &str = "settings.restore";

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/config-changes", READERS, list),
    Route::get("/api/v1/config-changes/waiting", READERS, waiting),
    Route::post(
        "/api/v1/config-changes/waiting/{id}/decide",
        SETTERS,
        DECIDE,
        decide,
    )
    .json(SMALL)
    .step_up(),
    Route::post(
        "/api/v1/config-changes/{id}/restore",
        SETTERS,
        RESTORE,
        restore,
    )
    .step_up(),
    Route::get("/api/v1/settings/second-person", READERS, shown),
    Route::put(
        "/api/v1/settings/second-person",
        OWNER,
        super::settings::CHANGE,
        put_second,
    )
    .json(SMALL)
    .step_up(),
];

/// The newest first.
fn list(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    let found = changes::records(app)?.into_iter().rev();
    page(found.map(|k| k.change).collect())
}

fn waiting(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    let found = changes::waiting(app)?;
    page(found.iter().map(|(w, _)| w.change.clone()).collect())
}

/// The route of a setting and the values of its path.
type Saver = (&'static Route, Vec<(String, String)>);

fn saver(method: &Method, what: &str) -> Result<Saver, Fail> {
    let (path, params) = changes::address(what).ok_or_else(Fail::internal)?;
    let route = super::all().find(|r| r.method == *method && r.path == path);
    Ok((route.ok_or_else(Fail::internal)?, params))
}

fn event(action: &str, outcome: Outcome, what: &str, id: &str) -> AuditEvent {
    AuditEvent::new(action, outcome)
        .target(what, Some(what))
        .detail("config_change", id)
}

fn decide(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: ConfigDecision = req.json()?;
    let id = req.param("id");
    let (w, revision) = changes::one_waiting(app, id)?;
    let what = w.change.what.clone();
    // Anybody who may decide may also refuse, and so take back an own request.
    if !input.approve {
        let e = event(DECIDE, Outcome::Success, &what, id).detail("approved", false);
        changes::drop_waiting(app, req, id, revision, e)?;
        return ok(&w.change);
    }
    let denied = event(DECIDE, Outcome::Denied, &what, id);
    if w.change.who_id == req.ctx.actor.id {
        app.refused(&req.ctx, denied.detail("why", "own_request"));
        return Err(Fail::own_request());
    }
    different_people(app, req, &w.change.who_id, denied)?;
    let method = Method::from_bytes(w.method.as_bytes()).map_err(|_| Fail::internal())?;
    let (route, params) = saver(&method, &what)?;
    if let Access::Roles(need) = route.access {
        let has = people::certain_roles(app, &w.change.who_id)?;
        if !need.iter().any(|r| has.contains(r)) {
            return Err(Fail::conflict_because(changes::NOT_ANY_MORE));
        }
    }
    let order = Order::Approved(id.to_owned());
    let answer = (route.run)(app, &req.replay(method, params, w.body(), order))?;
    let e = event(DECIDE, Outcome::Success, &what, id).detail("approved", true);
    app.vault.record(&req.ctx, e)?;
    Ok(answer)
}

fn restore(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let id = req.param("id");
    let kept = changes::records(app)?
        .into_iter()
        .find(|k| k.change.id == id)
        .ok_or_else(Fail::not_found)?;
    let what = kept.change.what.clone();
    changes::may_come_back(&kept)?;
    let (route, params) = saver(&RESTORE_METHOD, &what)?;
    // What only an owner may save only an owner may put back.
    if let Access::Roles(need) = route.access {
        app.vault.authorize(&req.ctx, need, RESTORE)?;
    }
    let body = zeroize::Zeroizing::new(changes::restore_body(&kept)?);
    let order = Order::Restore(id.to_owned());
    let answer = (route.run)(app, &req.replay(RESTORE_METHOD, params, &body, order))?;
    // It waits for a second person: nothing is put back yet, and that it waits is on record.
    if answer.status() == StatusCode::ACCEPTED {
        return Ok(answer);
    }
    let e = event(RESTORE, Outcome::Success, &what, id);
    app.vault.record(&req.ctx, e)?;
    Ok(answer)
}

fn shown(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    ok(&SecondPerson {
        required: changes::second_person(app)?,
    })
}

/// An owner and one more owner or administrator, with lasting roles and accounts that can sign in, who may approve each
/// other. Without an owner among them nobody could ask to switch it off again.
fn two_who_decide(app: &App, req: &Req) -> Result<bool, Fail> {
    let grants = app.vault.list_grants(&req.ctx)?;
    let auth = app.auth()?;
    let mut with = |role: SystemRole| -> Result<BTreeSet<&str>, Fail> {
        let mut out = BTreeSet::new();
        for g in &grants {
            let lasting = g.subject_kind == SubjectKind::User && g.expires_at.is_none();
            if lasting
                && g.system_role == Some(role)
                && (!g.subject.starts_with(LOCAL) || people::enabled(&auth, &g.subject)?)
            {
                out.insert(g.subject.as_str());
            }
        }
        Ok(out)
    };
    let owners = with(SystemRole::Owner)?;
    let all = &owners | &with(SystemRole::Admin)?;
    let people = auth.sign_in.people();
    for a in &owners {
        for b in all.iter().filter(|b| *b != a) {
            if people.same_or_unlinked_person(a, b)?.refusal().is_none() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn put_second(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let new: SecondPerson = req.json()?;
    let _one = app.changes();
    // Neither of the two goes in this moment.
    let _accounts = app.accounts();
    if new.required && !two_who_decide(app, req)? {
        return Err(Fail::conflict_because(
            "Two people who may decide are needed first: an owner, and one more owner or administrator, whose accounts \
             are known to be of two people.",
        ));
    }
    let old = SecondPerson {
        required: changes::second_person(app)?,
    };
    if let Some(held) = save(app, req, SWITCH, &old, &new)? {
        return Ok(held);
    }
    ok(&new)
}
