//! Requests for access of the made-up vault.
use super::answer::{MISSING, Out, at, body, ok, page};
use super::data::Store;
use crate::api::Verb::{self, Get, Post};
use sv_types::*;

const HOUR: i64 = 3_600_000;

pub fn requests(now: i64) -> Vec<AccessRequest> {
    vec![AccessRequest {
        id: "r-1".into(),
        requester_id: "u-contractor".into(),
        requester: "Trần Thị Bình".into(),
        folder: "infra/database".into(),
        capabilities: vec![Capability::List, Capability::Reveal],
        hours: 8,
        reason: "Nâng cấp máy chủ cơ sở dữ liệu".into(),
        ticket: "INC-1042".into(),
        requested_at: now - HOUR,
        state: AccessState::Open,
        decided_by: None,
        decided_at: None,
        note: String::new(),
        grant_id: None,
        ends_at: None,
    }]
}

fn change(id: &str, now: i64, who: (&str, &str)) -> ConfigChange {
    let values = |minutes: &str| [("idle_minutes".to_owned(), minutes.to_owned())].into();
    ConfigChange {
        id: id.into(),
        what: "session".into(),
        who_id: who.0.into(),
        who: who.1.into(),
        approved_by: None,
        at: now - HOUR,
        before: values("15"),
        after: values("30"),
        ticket: "INC-1042".into(),
        reason: "Ca trực đêm".into(),
    }
}

pub fn changes(now: i64) -> Vec<ConfigChange> {
    vec![change("c-1", now, ("u-contractor", "Trần Thị Bình"))]
}

pub fn waiting(now: i64) -> Vec<ConfigChange> {
    vec![change("c-2", now, ("u-contractor", "Trần Thị Bình"))]
}

impl Store {
    pub fn setting_change_routes(&mut self, verb: Verb, parts: &[&str], json: &str) -> Out {
        match (verb, parts) {
            (Get, []) => page(&self.changes),
            (Get, ["waiting"]) => page(&self.waiting_changes),
            (Post, ["waiting", id, "decide"]) => {
                let approve = body::<ConfigDecision>(json)?.approve;
                let i = self.waiting_changes.iter().position(|c| c.id == *id);
                let c = self.waiting_changes.remove(i.ok_or(MISSING)?);
                if approve {
                    self.changes.insert(0, c);
                }
                ok(&serde_json::json!({}))
            }
            (Post, [id, "restore"]) => {
                let mut c = self
                    .changes
                    .iter()
                    .find(|c| c.id == *id)
                    .cloned()
                    .ok_or(MISSING)?;
                std::mem::swap(&mut c.before, &mut c.after);
                self.changes.insert(0, c);
                ok(&serde_json::json!({}))
            }
            _ => Err(MISSING),
        }
    }

    pub fn request_routes(&mut self, verb: Verb, parts: &[&str], json: &str, now: i64) -> Out {
        let me = self.me.as_ref().map(|m| (m.id.clone(), m.display.clone()));
        let (my_id, name) = me.unwrap_or_default();
        match (verb, parts) {
            (Get, []) => page(&self.access_requests),
            (Post, []) => {
                let r: AccessRequestInput = body(json)?;
                let new = AccessRequest {
                    id: format!("r-{}", self.number() % 100_000),
                    requester_id: my_id,
                    requester: name,
                    folder: r.folder,
                    capabilities: r.capabilities,
                    hours: r.hours,
                    reason: r.reason,
                    ticket: r.ticket,
                    requested_at: now,
                    state: AccessState::Open,
                    decided_by: None,
                    decided_at: None,
                    note: String::new(),
                    grant_id: None,
                    ends_at: None,
                };
                self.access_requests.insert(0, new.clone());
                ok(&new)
            }
            (Post, [id, act @ ("decide" | "withdraw")]) => {
                let i = at(&mut self.access_requests, id, |r| &r.id)?;
                let r = &mut self.access_requests[i];
                if r.state != AccessState::Open {
                    return Err((409, "conflict"));
                }
                if *act == "withdraw" {
                    r.state = AccessState::Withdrawn;
                    return ok(r);
                }
                let d: AccessDecision = body(json)?;
                if r.requester_id == my_id {
                    return Err((403, "own_request"));
                }
                r.state = AccessState::Refused;
                r.decided_by = Some(name);
                r.decided_at = Some(now);
                r.note = d.note;
                if d.approve {
                    r.state = AccessState::Approved;
                    r.hours = d.hours.unwrap_or(r.hours);
                    r.ends_at = Some(now + i64::from(r.hours) * HOUR);
                }
                ok(r)
            }
            _ => Err(MISSING),
        }
    }
}
