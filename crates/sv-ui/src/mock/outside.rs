//! Made-up answers about the copies outside and the check of the directory.
use super::answer::{body, ok};
use super::data::Store;
use crate::api::Verb::{self, Get, Post, Put};
use serde_json::json;
use sv_types::outside::{
    GroupSettings, GroupStatus, OutsideCopy, OutsidePut, OutsideSettings, OutsideTest, OutsideView,
};

impl Store {
    pub(super) fn outside(
        &mut self,
        verb: Verb,
        parts: &[&str],
        json: &str,
        now: i64,
    ) -> Option<Result<String, (u16, &'static str)>> {
        let stored = self.settings.get("outside").cloned();
        let mut view: OutsideView = stored
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_else(|| OutsideView {
                settings: OutsideSettings {
                    enabled: true,
                    host: "files.corp.example".into(),
                    port: 22,
                    user: "vault".into(),
                    directory: "backups".into(),
                    by_key: false,
                    host_key: "ssh-ed25519 SHA256:made-up".into(),
                },
                has_password: true,
                copies: vec![OutsideCopy {
                    id: "made-up".into(),
                    at: now - 3_600_000,
                    checked: true,
                }],
                ..OutsideView::default()
            });
        Some(match (verb, parts) {
            (Get, ["outside"]) => ok(&view),
            (Put, ["outside"]) => body::<OutsidePut>(json).and_then(|new| {
                view.settings = new.settings.clone();
                self.settings.insert("outside".into(), json!(view));
                ok(&view)
            }),
            (Post, ["outside", "host-key"]) => {
                ok(&json!({ "host_key": "ssh-ed25519 SHA256:made-up" }))
            }
            (Post, ["outside", "key"]) => {
                ok(&json!({ "public_key": "ssh-ed25519 AAAA-made-up sr-vault" }))
            }
            (Post, ["outside", "test"]) => ok(&OutsideTest {
                ok: true,
                checked: true,
                message: String::new(),
            }),
            (Get | Post | Put, ["directory-check"]) => ok(&GroupStatus {
                settings: self
                    .settings
                    .get("directory-check")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .or_else(|| body::<GroupSettings>(json).ok())
                    .unwrap_or_default(),
                available: true,
                last_at: Some(now - 7_200_000),
                asked: 12,
                ..GroupStatus::default()
            }),
            _ => return None,
        })
    }
}
