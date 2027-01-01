//! Every change of a setting is kept with before and after, may need a second person and may be put back. A route that
//! saves a setting asks [`prepare`] after all its checks and right before it writes.
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::settings as stored;
use crate::state::App;
use axum::http::{Method, StatusCode};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use sv_core::{AuditEvent, KvOp, SecretBytes};
use sv_types::*;
use zeroize::{Zeroize, Zeroizing};

const CHANGES: &str = "config_changes";
const WAITING: &str = "config_waiting";
pub const SWITCH: &str = "second_person";
const KEPT: usize = 1_000;
const MAX_WAITING: usize = 50;
const WAITS_FOR: TimeMs = 7 * 24 * 3_600_000;

/// The settings, by the address of their PUT.
const KINDS: &[(&str, &str)] = &[
    ("sign_in", "/api/v1/settings/sign-in"),
    ("saml", "/api/v1/settings/saml"),
    ("sso", "/api/v1/settings/sso"),
    ("ldap", "/api/v1/settings/ldap"),
    ("session", "/api/v1/settings/session"),
    ("syslog", "/api/v1/settings/syslog"),
    ("microsoft", "/api/v1/settings/microsoft"),
    ("backup", "/api/v1/settings/backup"),
    ("brand", "/api/v1/settings/brand"),
    ("reviews", "/api/v1/settings/reviews"),
    ("access_requests", "/api/v1/settings/access-requests"),
    (SWITCH, "/api/v1/settings/second-person"),
];
const SERVICE: &str = "service:";

/// Why a request runs that nobody sent as it is: a second person approved it, or it puts an old value back.
#[derive(Clone)]
pub enum Order {
    Approved(Id),
    Restore(Id),
}

/// A setting as its route sees it, before and after.
pub struct Change<'a, T> {
    pub what: &'a str,
    pub old: &'a T,
    pub new: &'a T,
    /// Fields whose value is never kept.
    pub secrets: &'a [&'a str],
    /// Ids of secrets: kept inside, never shown.
    pub refs: &'a [&'a str],
}

#[derive(Serialize, Deserialize)]
pub struct Kept {
    pub change: ConfigChange,
    /// The values of the id fields before the change.
    refs: BTreeMap<String, String>,
}

/// A change that waits. The body of the request can hold a password: it is only in the encrypted store, until the
/// decision.
#[derive(Serialize, Deserialize)]
pub struct Waiting {
    pub change: ConfigChange,
    pub method: String,
    body: String,
    /// The newest record of this setting when it was asked for.
    base: Option<Id>,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

impl Waiting {
    pub fn body(&self) -> &[u8] {
        self.body.as_bytes()
    }
}

/// What a route does next.
pub enum Step {
    /// A second person has to approve: answer with this and change nothing.
    Held(Response),
    Write(Write),
}

/// The record of the change, to be written in one transaction with the setting.
#[derive(Default)]
pub struct Write {
    pub ops: Vec<KvOp>,
    id: Option<Id>,
    requested_by: Option<String>,
    ticket: String,
}

impl Write {
    #[must_use]
    pub fn mark(&self, event: AuditEvent) -> AuditEvent {
        let Some(id) = &self.id else {
            return event;
        };
        let mut event = event.detail("config_change", id);
        if !self.ticket.is_empty() {
            event = event.detail("ticket", &self.ticket);
        }
        if let Some(who) = &self.requested_by {
            event = event.detail("requested_by", who);
        }
        event
    }
}

/// Where the setting is saved: the address and its parameters.
pub fn address(what: &str) -> Option<(&'static str, Vec<(String, String)>)> {
    if let Some(id) = what.strip_prefix(SERVICE) {
        return Some(("/api/v1/services/{id}", vec![("id".into(), id.into())]));
    }
    let found = KINDS.iter().find(|(k, _)| *k == what);
    found.map(|(_, path)| (*path, Vec::new()))
}

fn read<T: serde::de::DeserializeOwned>(value: &SecretBytes) -> Result<T, Fail> {
    serde_json::from_slice(value.expose()).map_err(|_| Fail::internal())
}

fn put<T: Serialize>(collection: &str, key: &str, value: &T) -> Result<KvOp, Fail> {
    let bytes = serde_json::to_vec(value).map_err(|_| Fail::internal())?;
    Ok(KvOp::Put {
        collection: collection.into(),
        key: key.into(),
        value: SecretBytes::new(bytes),
        expires_at: None,
        expected: None,
    })
}

fn delete(collection: &str, key: &str, expected: Option<u64>) -> KvOp {
    KvOp::Delete {
        collection: collection.into(),
        key: key.into(),
        expected,
    }
}

/// The oldest first.
pub fn records(app: &App) -> Result<Vec<Kept>, Fail> {
    let rows = app.vault.kv_list(CHANGES, None, KEPT)?;
    rows.iter().map(|r| read(&r.value)).collect()
}

/// Every waiting change with its revision; `true`: older than 7 days.
fn all_waiting(app: &App) -> Result<Vec<(Waiting, u64, bool)>, Fail> {
    let rows = app.vault.kv_list(WAITING, None, 4 * MAX_WAITING)?;
    let now = app.now();
    rows.iter()
        .map(|r| {
            let w: Waiting = read(&r.value)?;
            let old = now >= w.change.at + WAITS_FOR;
            Ok((w, r.revision, old))
        })
        .collect()
}

pub fn waiting(app: &App) -> Result<Vec<(Waiting, u64)>, Fail> {
    let all = all_waiting(app)?.into_iter();
    Ok(all.filter(|w| !w.2).map(|(w, r, _)| (w, r)).collect())
}

pub fn one_waiting(app: &App, id: &str) -> Result<(Waiting, u64), Fail> {
    let found = waiting(app)?.into_iter().find(|(w, _)| w.change.id == id);
    found.ok_or(Fail::conflict_because(
        "This change has already been decided or has ended.",
    ))
}

/// A damaged record: nobody knows what was set, so a second person is needed.
pub fn second_person(app: &App) -> Result<bool, Fail> {
    match stored::get::<SecondPerson>(&app.vault, SWITCH) {
        Ok(found) => Ok(found.is_some_and(|s| s.required)),
        Err(f) if f.damaged() => Ok(true),
        Err(f) => Err(f),
    }
}

fn fields<T: Serialize>(value: &T) -> Result<BTreeMap<String, String>, Fail> {
    let value = serde_json::to_value(value).map_err(|_| Fail::internal())?;
    let Value::Object(map) = value else {
        return Err(Fail::internal());
    };
    Ok(map.into_iter().map(|(k, v)| (k, v.to_string())).collect())
}

type View = BTreeMap<String, String>;

/// Before and after without any secret.
fn views(mut old: View, mut new: View, hidden: &[&str]) -> (View, View) {
    for field in hidden {
        let had = old.remove(*field).map(Zeroizing::new);
        let has = new.remove(*field).map(Zeroizing::new);
        let mark = match had.as_deref().map(String::as_str) {
            None | Some("null" | "\"\"") => "none",
            Some(_) => "set",
        };
        old.insert((*field).to_owned(), mark.to_owned());
        let same = had.as_deref() == has.as_deref();
        let after = if same { mark } else { "changed" };
        new.insert((*field).to_owned(), after.to_owned());
    }
    (old, new)
}

/// Equal in all that can be compared: a secret says nothing about its value.
fn same(a: &View, b: &View, hidden: &[&str]) -> bool {
    let open = |v: &View| {
        let mut v = v.clone();
        v.retain(|k, _| !hidden.contains(&k.as_str()));
        v
    };
    open(a) == open(b)
}

fn asked(req: &Req, name: &str, max: usize) -> Result<String, Fail> {
    let value = req.query(name).unwrap_or_default().trim().to_owned();
    if value.chars().count() > max || value.chars().any(char::is_control) {
        return Err(Fail::invalid_because(
            "A ticket has at most 60 signs, a reason at most 500.",
        ));
    }
    Ok(value)
}

/// The keys begin with a number that only grows, so the oldest is first.
fn next_id<'a>(ids: impl Iterator<Item = &'a Id>) -> Id {
    let last = ids
        .filter_map(|id| id.split('-').next()?.parse::<u64>().ok())
        .max();
    let n = last.map_or(1, |n| n.saturating_add(1));
    format!("{n:012}-{}", uuid::Uuid::new_v4().simple())
}

/// How many of the oldest go when one more comes.
const fn overflow(have: usize) -> usize {
    (have + 1).saturating_sub(KEPT)
}

const CHANGED_SINCE: &str = "The setting has been changed since then. Nothing was done.";

/// Call it after every check of the new value, right before the write.
pub fn prepare<T: Serialize>(app: &App, req: &Req, c: Change<'_, T>) -> Result<Step, Fail> {
    let hidden: Vec<&str> = c.secrets.iter().chain(c.refs).copied().collect();
    let old = fields(c.old)?;
    let refs: View = c
        .refs
        .iter()
        .filter_map(|f| Some(((*f).to_owned(), old.get(*f)?.clone())))
        .collect();
    let (before, after) = views(old, fields(c.new)?, &hidden);
    let known = records(app)?;
    let base = known.iter().rev().find(|k| k.change.what == c.what);
    let base = base.map(|k| k.change.id.clone());
    let now = app.now();
    let mut write = Write::default();
    let mut who = (req.ctx.actor.id.clone(), req.ctx.actor.display.clone());
    let mut approved_by = None;
    let (mut ticket, mut reason) = (String::new(), String::new());
    match &req.order {
        Some(Order::Approved(id)) => {
            let (w, revision) = one_waiting(app, id)?;
            if w.change.what != c.what
                || w.base != base
                || !same(&before, &w.change.before, &hidden)
            {
                return Err(Fail::conflict_because(CHANGED_SINCE));
            }
            write.ops.push(delete(WAITING, id, Some(revision)));
            who = (w.change.who_id.clone(), w.change.who.clone());
            approved_by = Some(req.ctx.actor.display.clone());
            write.requested_by = Some(w.change.who.clone());
            ticket.clone_from(&w.change.ticket);
            reason.clone_from(&w.change.reason);
        }
        order => {
            if let Some(Order::Restore(id)) = order {
                let found = known.iter().find(|k| &k.change.id == id);
                let newest = base.as_ref() == Some(id);
                if !newest || !found.is_some_and(|k| same(&before, &k.change.after, &hidden)) {
                    return Err(Fail::conflict_because(CHANGED_SINCE));
                }
            }
            ticket = asked(req, "ticket", 60)?;
            reason = asked(req, "reason", 500)?;
        }
    }
    if before == after {
        return Ok(Step::Write(write));
    }
    let change = ConfigChange {
        id: next_id(known.iter().map(|k| &k.change.id)),
        what: c.what.to_owned(),
        who_id: who.0,
        who: who.1,
        approved_by,
        at: now,
        before,
        after,
        ticket: ticket.clone(),
        reason,
    };
    if !matches!(req.order, Some(Order::Approved(_))) && second_person(app)? {
        return hold(app, req, change, base).map(Step::Held);
    }
    for old in known.iter().take(overflow(known.len())) {
        write.ops.push(delete(CHANGES, &old.change.id, None));
    }
    write.id = Some(change.id.clone());
    write.ticket = ticket;
    let key = change.id.clone();
    write.ops.push(put(CHANGES, &key, &Kept { change, refs })?);
    Ok(Step::Write(write))
}

fn hold(app: &App, req: &Req, change: ConfigChange, base: Option<Id>) -> Result<Response, Fail> {
    let all = all_waiting(app)?;
    let mut ops: Vec<KvOp> = all
        .iter()
        .filter(|w| w.2)
        .map(|w| delete(WAITING, &w.0.change.id, None))
        .collect();
    if all.len() - ops.len() >= MAX_WAITING {
        return Err(Fail::conflict_because("Too many changes are waiting."));
    }
    let w = Waiting {
        change,
        method: req.method.as_str().to_owned(),
        body: String::from_utf8(req.body.to_vec()).map_err(|_| Fail::invalid())?,
        base,
    };
    ops.push(put(WAITING, &w.change.id, &w)?);
    let mut event = AuditEvent::new("settings.waiting", Outcome::Success)
        .target(&w.change.what, Some(&w.change.what))
        .detail("waiting", &w.change.id);
    if !w.change.ticket.is_empty() {
        event = event.detail("ticket", &w.change.ticket);
    }
    app.vault.kv_write(&req.ctx, ops, vec![event])?;
    let mut answer = ok(&w.change)?;
    *answer.status_mut() = StatusCode::ACCEPTED;
    Ok(answer)
}

/// Drops a waiting change.
pub fn drop_waiting(
    app: &App,
    req: &Req,
    id: &str,
    revision: u64,
    event: AuditEvent,
) -> Result<(), Fail> {
    let ops = vec![delete(WAITING, id, Some(revision))];
    app.vault.kv_write(&req.ctx, ops, vec![event])?;
    Ok(())
}

/// The body that puts "before" back, as the route of the setting reads it.
pub fn restore_body(kept: &Kept) -> Result<Vec<u8>, Fail> {
    let c = &kept.change;
    let mut body = serde_json::Map::new();
    for (field, value) in &c.before {
        let after = c.after.get(field).map(String::as_str);
        let value = match kept.refs.get(field) {
            Some(id) => id,
            None if value == "set" && after == Some("changed") => {
                return Err(Fail::conflict_because(
                    "The secret of that time is not known any more. Enter it again on the page of the setting.",
                ));
            }
            None if value == "set" || value == "none" => continue,
            None => value,
        };
        let value = serde_json::from_str(value).map_err(|_| Fail::internal())?;
        body.insert(field.clone(), value);
    }
    serde_json::to_vec(&body).map_err(|_| Fail::internal())
}

/// The method with which a record is put back: always a PUT, also after "back to the delivered look".
pub const RESTORE_METHOD: Method = Method::PUT;

#[cfg(test)]
mod tests {
    use super::*;

    /// CC5
    #[test]
    fn the_newest_thousand_stay() {
        assert_eq!(overflow(0), 0);
        assert_eq!(overflow(KEPT - 1), 0);
        assert_eq!(overflow(KEPT), 1);
        let (a, b) = (next_id(std::iter::empty()), "000000000009-x".to_owned());
        assert!(a.starts_with("000000000001-"));
        assert!(next_id([&a, &b].into_iter()).starts_with("000000000010-"));
    }

    /// CC2
    #[test]
    fn a_secret_is_only_changed() {
        let old = View::from([("p".into(), "\"old-word\"".into())]);
        let new = View::from([("p".into(), "\"new-word\"".into())]);
        let (before, after) = views(old, new, &["p"]);
        assert_eq!(
            (before["p"].as_str(), after["p"].as_str()),
            ("set", "changed")
        );
    }
}
