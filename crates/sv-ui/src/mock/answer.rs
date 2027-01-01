//! The routes of the made-up API.
use super::data::{DAY, HOUR, MINUTE, Store, hash};
use crate::api::Verb::{self, Delete, Get, Post, Put};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use sv_types::admin::{BackupInfo, LocalAccountMade, RestoreState};
use sv_types::*;

pub type Out = Result<String, (u16, &'static str)>;

pub fn ok<T: Serialize>(v: &T) -> Out {
    serde_json::to_string(v).map_err(|_| (500, "internal"))
}
pub fn page<T: Serialize>(items: &[T]) -> Out {
    ok(&json!({ "items": items, "next_cursor": null }))
}
pub fn body<T: DeserializeOwned>(json: &str) -> Result<T, (u16, &'static str)> {
    serde_json::from_str(json).map_err(|_| (400, "invalid"))
}
pub const NONE: Out = Ok(String::new());
pub const MISSING: (u16, &str) = (404, "not_found");

pub fn at<T>(list: &mut [T], id: &str, key: fn(&T) -> &str) -> Result<usize, (u16, &'static str)> {
    list.iter().position(|x| key(x) == id).ok_or(MISSING)
}

/// Joins what was sent with the fields the server adds.
pub fn merge<T: DeserializeOwned>(json: &str, extra: Value) -> Result<T, (u16, &'static str)> {
    let mut v: Value = body(json)?;
    if let (Some(v), Value::Object(e)) = (v.as_object_mut(), extra) {
        v.extend(e);
    }
    serde_json::from_value(v).map_err(|_| (400, "invalid"))
}

fn plain(text: &str) -> String {
    let mut out = Vec::new();
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hex: Vec<u8> = bytes.by_ref().take(2).collect();
            out.push(
                std::str::from_utf8(&hex)
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                    .unwrap_or(b'%'),
            );
        } else {
            out.push(b);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Store {
    pub fn handle(&mut self, verb: Verb, path: &str, json: &str, now: i64) -> (u16, String) {
        let (route, query) = path.split_once('?').unwrap_or((path, ""));
        let parts: Vec<String> = route.trim_matches('/').split('/').map(plain).collect();
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        let query: BTreeMap<String, String> = query
            .split('&')
            .filter_map(|p| p.split_once('='))
            .map(|(k, v)| (k.to_owned(), plain(v)))
            .collect();
        match self.allowed(verb, &parts).and_then(|()| self.route(verb, &parts, &query, json, now)) {
            Ok(text) => (200, text),
            Err((status, code)) => {
                (status, json!({ "code": code, "message": "made up", "request_id": format!("r-{:06}", self.number() % 1_000_000) }).to_string())
            }
        }
    }

    pub fn stepped_up(&self, now: i64) -> Result<(), (u16, &'static str)> {
        let until = self.me.as_ref().and_then(|m| m.step_up_until);
        if until.is_some_and(|u| u > now) {
            Ok(())
        } else {
            Err((403, "step_up_required"))
        }
    }

    fn allowed(&self, verb: Verb, parts: &[&str]) -> Result<(), (u16, &'static str)> {
        if self.second.blocked && !matches!(parts[0], "status" | "brand" | "init" | "setup") {
            return Err((409, "shares_unconfirmed"));
        }
        let open = matches!(
            parts[0],
            "status" | "brand" | "init" | "unseal" | "auth" | "setup"
        ) || parts.last() == Some(&"confirm")
            // As the server: how far a restore is can be asked before anybody is signed in.
            || (matches!(verb, Get) && parts == ["restore"])
            || (matches!(verb, Post) && matches!(parts, ["restore", "new" | "shares"]));
        if open {
            return Ok(());
        }
        if self.second.setup.open {
            return Err((409, "setup_not_finished"));
        }
        if self.sealed {
            return Err((503, "sealed"));
        }
        if self.me.is_none() {
            return Err((401, "unauthenticated"));
        }
        match self.scene.as_str() {
            "error" => Err((500, "internal")),
            "noperm" if !matches!(parts[0], "audit" | "dashboard") => Err((403, "forbidden")),
            _ => Ok(()),
        }
    }

    fn status(&self, now: i64) -> Status {
        Status {
            initialised: self.initialised,
            sealed: self.sealed,
            version: self.update.current_version.clone(),
            shares_needed: 3,
            shares_given: self.shares_given,
            auto_unseal: self.auto_unseal,
            auto_unseal_possible: true,
            time: now + self.second.setup.skew,
            recovery: None,
            setup_open: self.second.setup.open,
            session: self.me.is_some(),
        }
    }

    /// The last share: the vault of the backup takes the place of this one and the server starts again.
    fn restored(&mut self, away: u8) {
        (self.restore, self.me) = (None, None);
        (self.initialised, self.sealed, self.shares_given) = (true, true, 0);
        self.second.setup.open = false;
        (self.second.blocked, self.second.away) = (false, away);
    }

    fn restore_state(&self) -> RestoreState {
        RestoreState {
            waiting: self.restore.is_some(),
            given: self.restore.unwrap_or(0),
            done: self.second.away > 0,
            drill: false,
        }
    }

    fn route(
        &mut self,
        verb: Verb,
        parts: &[&str],
        query: &BTreeMap<String, String>,
        json: &str,
        now: i64,
    ) -> Out {
        match (verb, parts) {
            (Get, ["status"]) => ok(&self.status(now)),
            (_, ["setup", rest @ ..]) => self.setup_routes(verb, rest, json, now),
            (Get, ["brand"]) => ok(&self.brand),
            (Post, ["init"]) => {
                let r: InitRequest = body(json)?;
                self.initialised = true;
                self.sealed = false;
                self.second.blocked = true;
                self.issue(r.shares, r.threshold)
            }
            (_, ["init" | "rekey", "confirm"]) => self.share_back(verb, json),
            (Post, ["rekey"]) => {
                self.stepped_up(now)?;
                let r: RekeyRequest = body(json)?;
                self.issue(r.shares, r.threshold)
            }
            (_, ["changes", rest @ ..]) => self.change_routes(verb, rest, query, json, now),
            (_, ["notices", rest @ ..]) => self.notice_routes(verb, rest, json, now),
            (_, ["people", rest @ ..]) => {
                if verb != Get {
                    self.stepped_up(now)?;
                }
                self.people_routes(verb, rest, json)
            }
            (Post, ["unseal"]) => {
                if body::<UnsealRequest>(json)?.share.trim().len() < 8 {
                    return Err((400, "bad_share"));
                }
                self.shares_given += 1;
                if self.shares_given >= 3 {
                    (self.sealed, self.shares_given) = (false, 0);
                    self.setup_opened();
                }
                ok(&self.status(now))
            }
            (Post, ["seal"]) => {
                (self.sealed, self.me) = (true, None);
                ok(&self.status(now))
            }
            (_, ["auth", rest @ ..]) => self.auth(verb, rest, json, now),
            (_, ["readiness", rest @ ..]) => self.readiness(verb, rest, json, now),
            (Get, ["dashboard"]) => ok(&self.dashboard()),
            (Get, ["folders"]) => ok(&self.folders()),
            (_, ["secrets", rest @ ..]) => self.secret_routes(verb, rest, query, json, now),
            (_, ["approvals", rest @ ..]) => self.approval_routes(verb, rest, json, now),
            (Post, ["evidence"]) => Ok("made-up evidence file".to_owned()),
            (Get, ["audit", "check"]) => ok(&ChainCheckState {
                last: Some(self.chain_check()),
                stale: false,
            }),
            (Put, ["settings", "drill"]) => ok(&DrillSettings { every_days: 90 }),
            (Get | Put, ["settings", "audit"]) => ok(&Retention { days: 2555 }),
            (_, ["audit", rest @ ..]) => self.audit_routes(verb, rest, query, now),
            (_, ["machines", rest @ ..]) => self.machine_routes(verb, rest, json, now),
            (_, ["services", rest @ ..]) => self.service_routes(verb, rest, json, now),
            (_, ["reviews", rest @ ..]) => self.review_routes(verb, rest, json, now),
            (_, ["config-changes", rest @ ..]) => self.setting_change_routes(verb, rest, json),
            (Get | Put, ["settings", "second-person"]) => {
                if verb == crate::api::Verb::Put {
                    self.second_person = body::<SecondPerson>(json)?.required;
                }
                ok(&SecondPerson {
                    required: self.second_person,
                })
            }
            (_, ["access-requests", rest @ ..]) => self.request_routes(verb, rest, json, now),
            (Get | Put, ["settings", "access-requests"]) => {
                if verb == Put {
                    self.stepped_up(now)?;
                    let s: AccessRequestSettings = body(json)?;
                    self.ticket_required = s.ticket_required;
                }
                ok(&AccessRequestSettings {
                    ticket_required: self.ticket_required,
                })
            }
            (Put, ["settings", "reviews"]) => {
                self.stepped_up(now)?;
                let s: ReviewSettings = body(json)?;
                self.review_days = s.every_days;
                ok(&s)
            }
            (_, ["settings", "metrics", rest @ ..]) => self.metrics_routes(verb, rest, json, now),
            (_, ["settings", rest @ ..]) => self.setting_routes(verb, rest, json, now),
            (Get, ["grants"]) => page(&self.grants),
            (Post | Put, ["grants", rest @ ..]) => {
                let id = rest.first().map_or_else(
                    || format!("g-{}", self.number() % 100_000),
                    |i| (*i).to_owned(),
                );
                let new: Grant = merge(json, json!({ "id": id }))?;
                // Like the vault: "all folders" is said with "/", never by leaving it empty.
                if new.system_role.is_none() && new.folder.is_empty() {
                    return Err((400, "invalid"));
                }
                match at(&mut self.grants, &id, |g| &g.id) {
                    Ok(i) => self.grants[i] = new.clone(),
                    Err(_) => self.grants.push(new.clone()),
                }
                ok(&new)
            }
            (Delete, ["grants", id]) => {
                let i = at(&mut self.grants, id, |g| &g.id)?;
                self.grants.remove(i);
                NONE
            }
            (Get, ["local-accounts"]) => page(&self.accounts),
            (Post | Put, ["local-accounts", rest @ ..]) => {
                let id = rest.first().map_or_else(
                    || format!("l-{}", self.number() % 100_000),
                    |i| (*i).to_owned(),
                );
                let place = at(&mut self.accounts, &id, |a| &a.id).ok();
                let (totp, used) = place.map_or((false, None), |i| {
                    (self.accounts[i].totp_enrolled, self.accounts[i].last_used)
                });
                let new: LocalAccount = merge(
                    json,
                    json!({ "id": id, "totp_enrolled": totp, "last_used": used }),
                )?;
                if let Some(i) = place {
                    self.accounts[i] = new.clone();
                    return ok(&new);
                }
                self.accounts.push(new.clone());
                ok(&LocalAccountMade {
                    id: new.id,
                    username: new.username,
                    enrol_code: self.made_up(12),
                    expires_at: now + 24 * HOUR,
                })
            }
            (Delete, ["local-accounts", id]) => {
                let i = at(&mut self.accounts, id, |a| &a.id)?;
                self.accounts.remove(i);
                NONE
            }
            (Get, ["tls"]) => ok(&self.tls),
            (Get, ["tls", "address"]) => ok(&self.address),
            (Put, ["tls", "address"]) => {
                self.address = body(json)?;
                let host = |a: &str| {
                    let a = a.trim_start_matches("https://");
                    a.split(['/', ':']).next().unwrap_or(a).to_owned()
                };
                if self.tls.self_issued {
                    let mut names = vec![host(&self.address.url)];
                    names.extend(self.address.names.clone());
                    self.tls.subject = format!("CN={}", names[0]);
                    self.tls.names = names;
                    self.tls.not_after = now + 397 * DAY;
                }
                ok(&self.tls)
            }
            (Post, ["tls", "csr"]) => {
                let text = self.made_up(64);
                ok(&CsrAnswer {
                    csr_pem: format!(
                        "-----BEGIN CERTIFICATE REQUEST-----\n{text}\n-----END CERTIFICATE REQUEST-----\n"
                    ),
                })
            }
            (Post, ["tls", "import"]) => self.imported(now),
            (_, ["tls", "acme"]) => self.acme(verb, json, now),
            (Get, ["separation"]) => ok(&self.separation()),
            (Get, ["drills"]) => ok(&self.drills()),
            (Post, ["drills"]) => {
                self.restore = Some(0);
                ok(&self.restore_state())
            }
            (Get, ["backups"]) => ok(&self.backups),
            (Post, ["backup"]) => {
                let id = format!("b-{}", self.number() % 100_000);
                let b = BackupInfo {
                    id,
                    created_at: now,
                    bytes: 48_512_000,
                    sha256: hash(self.seed),
                    created_by: self.my_name(),
                };
                self.backups.insert(0, b.clone());
                ok(&b)
            }
            (Get, ["update"]) => ok(&self.update),
            (Post, ["update"]) => {
                self.update.staged_version = Some("0.1.1".into());
                ok(&self.update)
            }
            (Post, ["restore"]) => NONE,
            (Get, ["restore"]) => ok(&self.restore_state()),
            (Post, ["restore", "new"]) => {
                self.restore = Some(0);
                ok(&self.restore_state())
            }
            (Post, ["restore", "shares"]) => {
                self.restore = Some(self.restore.ok_or(MISSING)?.saturating_add(1));
                if json.contains("the-last-share") {
                    self.restored(super::second::AWAY);
                } else if json.contains("the-lost-share") {
                    self.restored(u8::MAX);
                }
                ok(&self.restore_state())
            }
            _ => Err(MISSING),
        }
    }

    pub fn my_name(&self) -> String {
        self.me
            .as_ref()
            .map(|m| m.display.clone())
            .unwrap_or_default()
    }

    fn dashboard(&self) -> Dashboard {
        let count =
            |f: &dyn Fn(&SecretMeta) -> bool| self.secrets.iter().filter(|s| f(s)).count() as u64;
        let warn = |severity, code: &str| Warning {
            severity,
            code: code.into(),
            message: "made up".into(),
        };
        let empty = self.secrets.is_empty();
        Dashboard {
            secrets: self.secrets.len() as u64,
            machines: Some(self.machines.len() as u64),
            reveals_24h: Some(if empty { 0 } else { 14 }),
            denied_24h: Some(if empty { 0 } else { 2 }),
            rotations_due: Some(if empty { 0 } else { 1 }),
            rotations_failed: Some(count(&|s| {
                s.rotation
                    .as_ref()
                    .is_some_and(|r| r.state == RotationState::Failed)
            })),
            expiring: count(&|s| s.expires_at.is_some()),
            approvals_waiting: self
                .approvals
                .iter()
                .filter(|a| a.state == ApprovalState::Waiting)
                .count() as u64,
            warnings: if empty {
                vec![]
            } else {
                vec![
                    warn(Severity::Critical, "rotation_failed"),
                    warn(Severity::Warning, "tls_expiring"),
                ]
            },
            recent: self.audit.iter().take(8).cloned().collect(),
            chain_check: (!empty).then(|| self.chain_check()),
            rotation: RotationCounts {
                automatic: count(&|s| rotated(s, "auto")),
                manual: count(&|s| rotated(s, "manual")),
                overdue: count(&|s| rotated(s, "overdue")),
                failed: count(&|s| rotated(s, "failed")),
            },
        }
    }

    fn folders(&self) -> Vec<Folder> {
        let mut all: BTreeMap<String, u64> = BTreeMap::new();
        for s in &self.secrets {
            let mut path = String::new();
            let mut parts: Vec<&str> = s.name.split('/').collect();
            parts.pop();
            for p in parts {
                if !path.is_empty() {
                    path.push('/');
                }
                path.push_str(p);
                *all.entry(path.clone()).or_default() += 1;
            }
        }
        all.into_iter()
            .map(|(path, secrets)| Folder { path, secrets })
            .collect()
    }

    fn secret_routes(
        &mut self,
        verb: Verb,
        parts: &[&str],
        query: &BTreeMap<String, String>,
        json: &str,
        now: i64,
    ) -> Out {
        let q = |k: &str| query.get(k).map(String::as_str).unwrap_or_default();
        match (verb, parts) {
            (Get, []) => {
                let needle = q("q").to_lowercase();
                let found: Vec<&SecretMeta> = self
                    .secrets
                    .iter()
                    .filter(|s| s.deleted_at.is_some() == (q("deleted") == "true"))
                    .filter(|s| {
                        let (key, value) = q("tag").split_once('=').unwrap_or((q("tag"), ""));
                        key.is_empty()
                            || s.tags.iter().any(|(k, v)| {
                                k.eq_ignore_ascii_case(key)
                                    && (value.is_empty() || v.eq_ignore_ascii_case(value))
                            })
                    })
                    .filter(|s| {
                        let text = s.description.to_lowercase();
                        q("words")
                            .to_lowercase()
                            .split_whitespace()
                            .all(|w| text.contains(w))
                    })
                    .filter(|s| {
                        q("folder").is_empty() || s.name.starts_with(&format!("{}/", q("folder")))
                    })
                    .filter(|s| {
                        needle.is_empty()
                            || s.name.to_lowercase().contains(&needle)
                            || s.description.to_lowercase().contains(&needle)
                    })
                    .filter(|s| q("kind").is_empty() || json!(s.kind) == json!(q("kind")))
                    .filter(|s| q("rotating").is_empty() || s.rotation.is_some())
                    .filter(|s| q("rotation").is_empty() || rotated(s, q("rotation")))
                    .collect();
                page(&found)
            }
            (Post, []) => {
                let r: SecretInput = body(json)?;
                if self.secrets.iter().any(|s| s.name == r.name) {
                    return Err((409, "conflict"));
                }
                let id = format!("s-{}", self.number() % 100_000);
                let base = self.secrets.first().cloned();
                let mut new = SecretMeta {
                    id,
                    name: String::new(),
                    kind: r.kind,
                    sensitivity: r.sensitivity,
                    description: String::new(),
                    fields: vec![],
                    tags: BTreeMap::new(),
                    current_version: 0,
                    created_at: now,
                    updated_at: now,
                    expires_at: None,
                    deleted_at: None,
                    purge_at: None,
                    require_reason: false,
                    require_approval: false,
                    rotation: None,
                    allowed: base.map(|b| b.allowed).unwrap_or_default(),
                };
                change(&mut new, r, now);
                self.secrets.push(new.clone());
                ok(&new)
            }
            (_, [id, rest @ ..]) => {
                let i = at(&mut self.secrets, id, |s| &s.id)?;
                match (verb, rest) {
                    (Get, []) => ok(&self.secrets[i]),
                    (Put, []) => {
                        let new: SecretInput = body(json)?;
                        let old = self.secrets[i].clone();
                        self.may_edit(&old, &new)?;
                        change(&mut self.secrets[i], new, now);
                        ok(&self.secrets[i])
                    }
                    (Delete, []) => {
                        self.secrets[i].deleted_at = Some(now);
                        let days = crate::secret_logic::wait_days(q("days"));
                        self.secrets[i].purge_at = Some(crate::secret_logic::purge_day(now, days));
                        NONE
                    }
                    (Post, ["restore"]) => {
                        self.secrets[i].deleted_at = None;
                        self.secrets[i].purge_at = None;
                        ok(&self.secrets[i])
                    }
                    (Get, ["sample"]) => self.sample(i, q),
                    (Get, ["uses"]) => self.uses(i),
                    (Get, ["versions"]) => {
                        let top = self.secrets[i].current_version;
                        let who = ["SR Vault", "Trần Quốc Bảo", "Nguyễn Minh Anh"];
                        let all: Vec<VersionInfo> = (1..=top)
                            .rev()
                            .map(|v| VersionInfo {
                                version: v,
                                created_at: self.secrets[i].updated_at
                                    - i64::from(top - v) * 30 * DAY,
                                created_by: who[(v % 3) as usize].into(),
                                stages: match top - v {
                                    0 => vec!["AWSCURRENT".into()],
                                    1 => vec!["AWSPREVIOUS".into()],
                                    _ => vec![],
                                },
                            })
                            .collect();
                        ok(&all)
                    }
                    // The made-up versions do not move; the answer is the secret as it is.
                    (Post, ["versions", _, "current" | "labels"]) => ok(&self.secrets[i]),
                    (_, [what @ ("rotation" | "rotate" | "service")]) => {
                        self.rotation_routes(i, verb, what, json, now)
                    }
                    (Post, ["reveal"]) => self.reveal(i, &body(json)?, now),
                    (_, ["rules" | "who", ..]) => self.rule_routes(i, verb, rest, json, now),
                    _ => Err(MISSING),
                }
            }
            _ => Err(MISSING),
        }
    }

    fn reveal(&mut self, i: usize, r: &RevealRequest, now: i64) -> Out {
        let s = self.secrets[i].clone();
        if !s.allowed.contains(&Capability::Reveal) {
            return Err((403, "forbidden"));
        }
        let me = self.my_name();
        let open = |a: &Approval| {
            a.secret_id == s.id && a.requester == me && a.release_until.is_some_and(|t| t > now)
        };
        if s.require_approval && !self.approvals.iter().any(open) {
            return Err((403, "approval_required"));
        }
        if s.require_reason && r.reason.as_deref().unwrap_or_default().trim().is_empty() {
            return Err((400, "reason_required"));
        }
        if s.sensitivity == Sensitivity::Critical
            && self
                .me
                .as_ref()
                .and_then(|m| m.step_up_until)
                .is_none_or(|t| t < now)
        {
            return Err((403, "step_up_required"));
        }
        let values = r
            .fields
            .iter()
            .map(|f| {
                let v = match f.as_str() {
                    "username" => s.name.rsplit('/').next().unwrap_or_default().to_owned(),
                    "domain" => "CORP".into(),
                    "host" => "pg01.corp.example".into(),
                    "ssid" => "Khach".into(),
                    "note" => "<img src=x onerror=alert(2)>".into(),
                    "private_key" => format!("-----BEGIN MADE-UP KEY-----\n{}\n{}\n-----END MADE-UP KEY-----", self.made_up(64), self.made_up(64)),
                    "connection_string" => {
                        format!("Server=sql-erp.corp.example;Database=ERP;User Id=erp_app;Password={};Encrypt=True", self.made_up(24))
                    }
                    _ => self.made_up(24),
                };
                (f.clone(), v)
            })
            .collect();
        ok(&Revealed {
            version: s.current_version,
            values,
        })
    }

    fn approval_routes(&mut self, verb: Verb, parts: &[&str], json: &str, now: i64) -> Out {
        match (verb, parts) {
            (Get, []) => page(&self.approvals),
            (Post, []) => {
                let r: ApprovalInput = body(json)?;
                let i = at(&mut self.secrets, &r.secret_id, |s| &s.id)?;
                let new = Approval {
                    id: format!("a-{}", self.number() % 100_000),
                    secret_name: self.secrets[i].name.clone(),
                    secret_id: r.secret_id,
                    requester: self.my_name(),
                    reason: r.reason,
                    state: ApprovalState::Waiting,
                    created_at: now,
                    release_until: None,
                    decided_by: None,
                    change: None,
                };
                self.approvals.insert(0, new.clone());
                ok(&new)
            }
            (Post, [id, "decide"]) => {
                let r: ApprovalDecision = body(json)?;
                let me = self.my_name();
                let i = at(&mut self.approvals, id, |a| &a.id)?;
                let a = &mut self.approvals[i];
                if a.requester == me {
                    return Err((403, "own_request"));
                }
                a.state = if r.approve {
                    ApprovalState::Approved
                } else {
                    ApprovalState::Refused
                };
                a.release_until = r.approve.then_some(now + i64::from(r.minutes) * MINUTE);
                a.decided_by = Some(me);
                ok(a)
            }
            _ => Err(MISSING),
        }
    }

    fn audit_routes(
        &mut self,
        verb: Verb,
        parts: &[&str],
        query: &BTreeMap<String, String>,
        now: i64,
    ) -> Out {
        let has = |k: &str, text: &str| {
            query
                .get(k)
                .is_none_or(|v| text.to_lowercase().contains(&v.to_lowercase()))
        };
        match (verb, parts) {
            (Get, []) => {
                let found: Vec<&AuditRecord> = self
                    .audit
                    .iter()
                    .filter(|r| has("actor", &r.actor_display) && has("action", &r.action))
                    .filter(|r| has("target", r.target_name.as_deref().unwrap_or_default()))
                    .filter(|r| {
                        query
                            .get("outcome")
                            .is_none_or(|o| json!(r.outcome) == json!(o))
                    })
                    .collect();
                page(&found)
            }
            (Get, ["verify"]) => {
                let state = match self.scene.as_str() {
                    "damaged" => ChainState::Damaged,
                    "compared" => ChainState::Complete,
                    _ => ChainState::NotCompared,
                };
                ok(&ChainReport {
                    state,
                    checked: 18_255,
                    first_bad_seq: (state == ChainState::Damaged).then_some(9_120),
                    last_checkpoint: Some(now - 12 * MINUTE),
                    compared_at: (state == ChainState::Complete).then_some(now - 3 * MINUTE),
                })
            }
            (Post, ["export"]) => Ok(self
                .audit
                .iter()
                .filter_map(|r| serde_json::to_string(r).ok())
                .collect::<Vec<_>>()
                .join("\n")),
            _ => Err(MISSING),
        }
    }

    fn setting_routes(&mut self, verb: Verb, parts: &[&str], json: &str, now: i64) -> Out {
        match (verb, parts) {
            (Get, ["network"]) => ok(&self.network),
            (Put, ["network"]) => {
                let pending = NetworkPending {
                    settings: body(json)?,
                    confirm_before: now + 120_000,
                };
                self.network.pending = Some(pending.clone());
                ok(&NetworkChange {
                    pending,
                    confirm_token: self.made_up(32),
                })
            }
            (Post, ["network", "confirm"]) => {
                body::<NetworkConfirm>(json)?;
                if let Some(p) = self.network.pending.take() {
                    self.network.current = p.settings;
                }
                NONE
            }
            (Put, ["auto-unseal"]) => {
                self.stepped_up(now)?;
                self.auto_unseal = body::<AutoUnsealChange>(json)?.on;
                ok(&self.status(now))
            }
            (_, ["microsoft", rest @ ..]) => self.microsoft_settings(verb, rest, json, now),
            (_, ["sign-in"]) => self.sign_in_rules(verb, json),
            (Put, ["brand"]) => {
                let r: BrandInput = body(json)?;
                (
                    self.brand.product_name,
                    self.brand.organisation,
                    self.brand.colours,
                ) = (r.product_name, r.organisation, r.colours);
                self.brand.revision += 1;
                ok(&self.brand)
            }
            (Delete, ["brand"]) => {
                self.brand = Brand {
                    revision: self.brand.revision + 1,
                    ..Brand::default()
                };
                ok(&self.brand)
            }
            (Put | Delete, ["brand", "assets", slot]) => {
                let (b, on) = (&mut self.brand, verb == Put);
                match *slot {
                    "logo-light" => b.has_logo_light = on,
                    "logo-dark" => b.has_logo_dark = on,
                    "favicon" => b.has_favicon = on,
                    "font-headline" => b.fonts.headline = on,
                    "font-subhead" => b.fonts.subhead = on,
                    "font-body" => b.fonts.body = on,
                    _ => return Err(MISSING),
                }
                b.revision += 1;
                ok(b)
            }
            (Post, [_, "test"]) => ok(&TestResult {
                ok: true,
                message: "TLS 1.3, 12 ms".into(),
            }),
            (Get, [name]) => ok(self.settings.get(*name).ok_or(MISSING)?),
            (Put, [name]) => {
                let v: Value = body(json)?;
                self.settings.insert((*name).to_owned(), v.clone());
                ok(&v)
            }
            _ => Err(MISSING),
        }
    }
}

pub fn change(s: &mut SecretMeta, r: SecretInput, now: i64) {
    (s.name, s.kind, s.sensitivity, s.description, s.tags) =
        (r.name, r.kind, r.sensitivity, r.description, r.tags);
    (
        s.expires_at,
        s.require_reason,
        s.require_approval,
        s.updated_at,
    ) = (r.expires_at, r.require_reason, r.require_approval, now);
    if let Some(v) = r.values {
        s.fields = v.into_keys().collect();
        s.current_version += 1;
    }
}

/// The four classes of the watch. The sample data has no dates of changes, so a failed change counts as overdue.
fn rotated(s: &SecretMeta, class: &str) -> bool {
    let failed = s
        .rotation
        .as_ref()
        .is_some_and(|r| r.state == RotationState::Failed);
    match class {
        "auto" => s.rotation.is_some(),
        "manual" => s.rotation.is_none(),
        _ => failed,
    }
}
