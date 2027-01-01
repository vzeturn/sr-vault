//! The notices of the made-up vault.
use super::answer::{MISSING, NONE, Out, body, ok};
use super::data::{HOUR, Store};
use crate::api::Verb::{self, Get, Post, Put};
use sv_types::watch::{MetricsSettings, MetricsToken, Notice, NoticeKind, NoticeSeen};
use sv_types::*;

impl Store {
    pub fn notice_routes(&mut self, verb: Verb, parts: &[&str], json: &str, now: i64) -> Out {
        match (verb, parts) {
            (Get, []) => ok(&self.notices),
            (Post, [id, "seen"]) => {
                let r: NoticeSeen = body(json)?;
                let by = self.me.as_ref().map(|m| m.display.clone());
                let found = self.notices.iter_mut().find(|n| n.id == *id);
                let n = found.ok_or(MISSING)?;
                (n.seen_by, n.seen_at, n.note) = (by, Some(now), Some(r.note));
                NONE
            }
            _ => Err(MISSING),
        }
    }
}

impl Store {
    pub fn metrics_routes(&mut self, verb: Verb, parts: &[&str], json: &str, now: i64) -> Out {
        match (verb, parts) {
            (Get, []) => ok(&self.metrics),
            (Put, []) => {
                self.stepped_up(now)?;
                let new: MetricsSettings = body(json)?;
                if new.networks.len() > 8 || (new.enabled && new.networks.is_empty()) {
                    return Err((400, "invalid"));
                }
                let has_token = self.metrics.has_token;
                self.metrics = MetricsSettings { has_token, ..new };
                ok(&self.metrics)
            }
            (Post, ["token"]) => {
                self.stepped_up(now)?;
                self.metrics.has_token = true;
                ok(&MetricsToken {
                    token: "made-up-token".into(),
                })
            }
            _ => Err(MISSING),
        }
    }
}

pub fn notices(now: i64) -> Vec<Notice> {
    let one = |id: &str, kind, who: &str, who_kind, count| Notice {
        id: id.into(),
        kind,
        who_id: who.into(),
        who: who.into(),
        who_kind,
        address: Some("192.0.2.17".into()),
        secret_id: None,
        secret_name: None,
        count,
        first_at: now - 3 * HOUR,
        last_at: now - HOUR,
        seen_by: None,
        seen_at: None,
        note: None,
    };
    let mut deleted = one(
        "deleted",
        NoticeKind::DeletedRead,
        "erp-worker",
        ActorKind::Machine,
        14,
    );
    deleted.secret_name = Some("erp/old_api_key".into());
    let many = one(
        "many",
        NoticeKind::ManySecrets,
        "report-job",
        ActorKind::Machine,
        27,
    );
    vec![deleted, many]
}
