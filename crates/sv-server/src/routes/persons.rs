//! Which accounts belong to one person. It decides who may approve for whom (SPEC section 5).
use super::{Access, Route, SMALL};
use crate::authstore::{Change, audited};
use crate::dispatch::{Req, done, ok, page};
use crate::error::Fail;
use crate::people;
use crate::state::App;
use crate::withdrawals::{settle, taking};
use axum::response::Response;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use sv_auth::store::Table;
use sv_core::AuditEvent;
use sv_types::{
    AuthMethod, Identity, LinkInput, LinkSource, Outcome, Person, SubjectKind, SystemRole,
    UnlinkInput,
};

const MANAGERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Admin]);

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/people", MANAGERS, list),
    Route::post("/api/v1/people/link", MANAGERS, "person.link", link)
        .json(SMALL)
        .step_up(),
    Route::post("/api/v1/people/unlink", MANAGERS, "person.unlink", unlink)
        .json(SMALL)
        .step_up(),
];

fn persons(app: &App) -> Result<Vec<Person>, Fail> {
    let auth = app.auth()?;
    let links = auth.sign_in.people();
    let mut source = HashMap::new();
    for l in links.list()? {
        let from = match l.source {
            sv_auth::person::LinkSource::Claim => LinkSource::Claim,
            sv_auth::person::LinkSource::Password => LinkSource::Password,
            sv_auth::person::LinkSource::Administrator => LinkSource::Administrator,
        };
        source.insert(l.linked_to, from);
        source.insert(l.identity, from);
    }
    let mut out: BTreeMap<String, Person> = BTreeMap::new();
    for k in people::all(&app.vault)? {
        let id = links.person_of(&k.id)?;
        let p = out.entry(id.clone()).or_insert_with(|| Person {
            id,
            display: k.display.clone(),
            identities: Vec::new(),
        });
        p.identities.push(Identity {
            linked: source.get(&k.id).copied(),
            id: k.id,
            method: k.method,
            account: k.login,
            last_used: k.last_seen,
        });
    }
    Ok(out.into_values().collect())
}

fn list(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    page(persons(app)?)
}

fn link(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    const ACTION: &str = "person.link";
    let input: LinkInput = req.json()?;
    settle(app)?;
    let find = |id: &str, method: AuthMethod| {
        people::get(&app.vault, id)?
            .filter(|k| k.method == method)
            .ok_or(Fail::invalid_because("Choose one account of each kind."))
    };
    let (a, b) = (
        find(&input.saml, AuthMethod::Saml)?,
        find(&input.ldap, AuthMethod::Ldap)?,
    );
    // Linked accounts share the second factor, so an administrator must not tie one to an owner.
    people::guard(app, &req.ctx, &[&a.id, &b.id], ACTION)?;
    let auth = app.auth()?;
    let (_, token) = req.session()?;
    let event = AuditEvent::new(ACTION, Outcome::Success)
        .target(&a.id, Some(&a.login))
        .detail("with", &b.id);
    taking(app, SubjectKind::User, &[&a.id, &b.id], || {
        audited(app, &req.ctx, Change::Put(Table::PersonLink), event, || {
            auth.sign_in.link_persons(token.expose(), &a.id, &b.id)
        })
    })?;
    let person = auth.sign_in.people().person_of(&a.id)?;
    let all = persons(app)?;
    let found = all.into_iter().find(|p| p.id == person);
    ok(&found.ok_or_else(Fail::internal)?)
}

fn unlink(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    const ACTION: &str = "person.unlink";
    let input: UnlinkInput = req.json()?;
    settle(app)?;
    let auth = app.auth()?;
    let all = auth.sign_in.people().list()?;
    let link = all
        .into_iter()
        .find(|l| l.identity == input.identity || l.linked_to == input.identity)
        .ok_or_else(Fail::not_found)?;
    let who = people::get(&app.vault, &link.identity)?;
    people::guard(app, &req.ctx, &[&link.identity], ACTION)?;
    let (_, token) = req.session()?;
    let event = AuditEvent::new(ACTION, Outcome::Success)
        .target(&link.identity, who.as_ref().map(|w| w.login.as_str()))
        .detail("from", &link.linked_to);
    let both = [link.identity.as_str(), link.linked_to.as_str()];
    let gone = taking(app, SubjectKind::User, &both, || {
        audited(
            app,
            &req.ctx,
            Change::Delete(Table::PersonLink),
            event,
            || auth.sign_in.unlink_person(token.expose(), &link.identity),
        )
    })?;
    if gone { done() } else { Err(Fail::not_found()) }
}
