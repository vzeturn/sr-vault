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
use sv_core::{AuditEvent, KvItem, KvOp, SecretBytes};
use sv_types::*;
use zeroize::{Zeroize, Zeroizing};

const CHANGES: &str = "config_changes";
const WAITING: &str = "config_waiting";
/// The uploaded file of a waiting change, beside its row.
const FILES: &str = "config_waiting_file";
pub const SWITCH: &str = "second_person";
const KEPT: usize = 1_000;
const MAX_WAITING: usize = 50;
const WAITS_FOR: TimeMs = 7 * 24 * 3_600_000;
/// A longer value, such as large metadata of a provider, is kept as its hash: a record has to fit into the store, or
/// the setting could not be saved at all.
const MAX_VALUE: usize = 64 * 1024;
const MAX_ROW: usize = 1_000_000;
const HASH: &str = "sha256:";
/// The pictures of a look, by their hashes.
pub const PICTURES: &str = "pictures";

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
    ("drill", "/api/v1/settings/drill"),
    ("retention", "/api/v1/settings/audit"),
    ("metrics", "/api/v1/settings/metrics"),
    ("outside", "/api/v1/outside"),
    ("directory_check", "/api/v1/directory-check"),
    ("denied_accounts", "/api/v1/rotation/denied"),
    (SWITCH, "/api/v1/settings/second-person"),
];
const SERVICE: &str = "service:";
pub const SERVICE_NEW: &str = "service_new:";
pub const SERVICE_TRUST: &str = "service_trust:";
pub const BRAND_FILE: &str = "brand_file:";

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
    /// The uploaded file. It waits with the change.
    pub file: Option<&'a [u8]>,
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
    let with = |name: &str, value: &str| vec![(name.to_owned(), value.to_owned())];
    if let Some(id) = what.strip_prefix(SERVICE) {
        return Some(("/api/v1/services/{id}", with("id", id)));
    }
    if let Some(id) = what.strip_prefix(SERVICE_TRUST) {
        return Some(("/api/v1/services/{id}/trust", with("id", id)));
    }
    if what.starts_with(SERVICE_NEW) {
        return Some(("/api/v1/services", Vec::new()));
    }
    if let Some(slot) = what.strip_prefix(BRAND_FILE) {
        return Some((
            "/api/v1/settings/brand/assets/{slot}",
            with("slot", &slot.replace('_', "-")),
        ));
    }
    let found = KINDS.iter().find(|(k, _)| *k == what);
    found.map(|(_, path)| (*path, Vec::new()))
}

fn read<T: serde::de::DeserializeOwned>(value: &SecretBytes) -> Result<T, Fail> {
    serde_json::from_slice(value.expose()).map_err(|_| Fail::internal())
}

fn put<T: Serialize>(
    collection: &str,
    key: &str,
    value: &T,
    expires_at: Option<TimeMs>,
) -> Result<KvOp, Fail> {
    let value = SecretBytes::new(serde_json::to_vec(value).map_err(|_| Fail::internal())?);
    if value.expose().len() > MAX_ROW {
        return Err(Fail::conflict_because(
            "This change is too large to wait for a second person.",
        ));
    }
    Ok(KvOp::Put {
        collection: collection.into(),
        key: key.into(),
        value,
        expires_at,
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

/// A row that this version cannot read does not hide the others, and does not stop the next change.
fn readable<T: serde::de::DeserializeOwned>(item: &KvItem) -> Option<T> {
    let found = read(&item.value).ok();
    if found.is_none() {
        tracing::error!(key = item.key, "a record of the changes cannot be read");
    }
    found
}

/// The oldest first.
pub fn records(app: &App) -> Result<Vec<Kept>, Fail> {
    let rows = app.vault.kv_list(CHANGES, None, KEPT)?;
    Ok(rows.iter().filter_map(readable).collect())
}

/// For a new change. `None`: a row is damaged in the file, so nobody can tell what was there. A setting can be saved
/// all the same.
fn records_or_damaged(app: &App) -> Result<Option<Vec<Kept>>, Fail> {
    match records(app) {
        Ok(found) => Ok(Some(found)),
        Err(f) if f.damaged() => {
            tracing::error!(
                "the records of the changes are damaged; a change is saved without them"
            );
            Ok(None)
        }
        Err(f) => Err(f),
    }
}

/// Every waiting change with its revision; `true`: older than 7 days.
fn all_waiting(app: &App) -> Result<Vec<(Waiting, u64, bool)>, Fail> {
    let rows = app.vault.kv_list(WAITING, None, 4 * MAX_WAITING)?;
    let now = app.now();
    let found = rows.iter().filter_map(|r| {
        let w: Waiting = readable(r)?;
        let old = now >= w.change.at + WAITS_FOR;
        Some((w, r.revision, old))
    });
    Ok(found.collect())
}

pub fn waiting(app: &App) -> Result<Vec<(Waiting, u64)>, Fail> {
    let all = all_waiting(app)?.into_iter();
    Ok(all.filter(|w| !w.2).map(|(w, r, _)| (w, r)).collect())
}

/// Also when nobody can tell it now, for example while the directory does not answer.
pub const NOT_ANY_MORE: &str =
    "The person who asked for this change may not make it any more, or that cannot be checked now.";
const OVER: &str = "This change has already been decided or has ended.";

pub fn one_waiting(app: &App, id: &str) -> Result<(Waiting, u64), Fail> {
    let found = waiting(app)?.into_iter().find(|(w, _)| w.change.id == id);
    found.ok_or(Fail::conflict_because(OVER))
}

/// The id of the person who asked for the change that is being applied now. `None`: it did not wait.
pub fn asked_by(app: &App, req: &Req) -> Result<Option<String>, Fail> {
    let Some(Order::Approved(id)) = &req.order else {
        return Ok(None);
    };
    Ok(Some(one_waiting(app, id)?.0.change.who_id.clone()))
}

/// The file of the request, also when it waited.
pub fn file(app: &App, req: &Req) -> Result<Vec<u8>, Fail> {
    if let Some(Order::Approved(id)) = &req.order {
        let found = app.vault.kv_get(FILES, id)?;
        let found = found.ok_or(Fail::conflict_because(OVER))?;
        return Ok(found.value.expose().to_vec());
    }
    std::fs::read(req.file()?).map_err(crate::dispatch::disk)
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

/// Too long to be kept: its hash tells whether it is the same.
fn shortened(mut v: View) -> View {
    for value in v.values_mut().filter(|v| v.len() > MAX_VALUE) {
        *value = format!("\"{}\"", hash(value.as_bytes()));
    }
    v
}

pub fn hash(data: &[u8]) -> String {
    format!("{HASH}{}", sv_auth::crypto::sha256_hex(data))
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
    new_id(last.map_or(1, |n| n.saturating_add(1)))
}

/// With the time as its number when the last one is not known: that is higher than every count.
fn new_id(n: u64) -> Id {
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
    let (before, after) = (shortened(before), shortened(after));
    let known = records_or_damaged(app)?;
    let whole = known.is_some();
    let known = known.unwrap_or_default();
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
                || (whole && w.base != base)
                || !same(&before, &w.change.before, &hidden)
            {
                return Err(Fail::conflict_because(CHANGED_SINCE));
            }
            write.ops.push(delete(WAITING, id, Some(revision)));
            write.ops.push(delete(FILES, id, None));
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
        id: if whole {
            next_id(known.iter().map(|k| &k.change.id))
        } else {
            new_id(u64::try_from(now).unwrap_or_default())
        },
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
        return hold(app, req, change, base, c.file).map(Step::Held);
    }
    for old in known.iter().take(overflow(known.len())) {
        write.ops.push(delete(CHANGES, &old.change.id, None));
    }
    write.id = Some(change.id.clone());
    write.ticket = ticket;
    let key = change.id.clone();
    write
        .ops
        .push(put(CHANGES, &key, &Kept { change, refs }, None)?);
    Ok(Step::Write(write))
}

fn hold(
    app: &App,
    req: &Req,
    change: ConfigChange,
    base: Option<Id>,
    file: Option<&[u8]>,
) -> Result<Response, Fail> {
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
    // The store drops both by itself: a password in the body does not outlive the time in which it can be approved.
    let end = Some(w.change.at + WAITS_FOR);
    ops.push(put(WAITING, &w.change.id, &w, end)?);
    if let Some(file) = file {
        ops.push(KvOp::Put {
            collection: FILES.into(),
            key: w.change.id.clone(),
            value: SecretBytes::new(file.to_vec()),
            expires_at: end,
            expected: None,
        });
    }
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
    let ops = vec![delete(WAITING, id, Some(revision)), delete(FILES, id, None)];
    app.vault.kv_write(&req.ctx, ops, vec![event])?;
    Ok(())
}

/// Some records only tell what was done: nothing of them can be saved again.
pub fn may_come_back(kept: &Kept) -> Result<(), Fail> {
    let c = &kept.change;
    if c.what.starts_with(SERVICE_NEW) || c.what.starts_with(SERVICE_TRUST) {
        return Err(Fail::conflict_because(
            "This cannot be put back. Change or delete the service on its page.",
        ));
    }
    if c.what.starts_with(BRAND_FILE) || c.before.contains_key(PICTURES) {
        return Err(Fail::conflict_because(
            "Pictures are not kept. Upload the picture again.",
        ));
    }
    Ok(())
}

/// The body that puts "before" back, as the route of the setting reads it.
pub fn restore_body(kept: &Kept) -> Result<Vec<u8>, Fail> {
    let c = &kept.change;
    let mut body = serde_json::Map::new();
    for (field, value) in &c.before {
        let after = c.after.get(field).map(String::as_str);
        if value.strip_prefix('"').is_some_and(|v| v.starts_with(HASH)) {
            return Err(Fail::conflict_because(
                "A value of that time was too long to be kept. Enter it again on the page of the setting.",
            ));
        }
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

    /// CC9
    #[test]
    fn every_setting_with_a_put_is_in_the_list() {
        // The documents name what one person may do alone; a file of the brand has a record of its own, and a change
        // of the network has to be confirmed within two minutes, so it cannot wait for somebody else.
        const APART: [&str; 3] = [
            "/api/v1/settings/auto-unseal",
            "/api/v1/settings/network",
            "/api/v1/settings/brand/assets/{slot}",
        ];
        for route in crate::routes::all() {
            let setting = route.path.starts_with("/api/v1/settings/");
            if setting && route.method == Method::PUT && !APART.contains(&route.path) {
                let known = KINDS.iter().any(|(_, path)| *path == route.path);
                assert!(known, "{}", route.path);
            }
        }
    }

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
