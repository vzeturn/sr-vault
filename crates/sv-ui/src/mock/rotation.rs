//! Services and automatic rotation as the mock plays them. Only SQL Server, the one kind that ran against a real server.
use super::answer::{NONE, Out, at, body, ok, page};
use super::data::{DAY, HOUR, MINUTE, Store};
use crate::api::Verb;
use std::collections::BTreeMap;
use sv_types::expression::Rule;
use sv_types::*;

#[derive(Default)]
pub struct Rot {
    services: Vec<Service>,
    reports: Vec<(Id, ServiceReport)>,
    configs: BTreeMap<Id, RotationConfig>,
    bound: BTreeMap<Id, Id>,
    history: BTreeMap<Id, Vec<RotationEvent>>,
}

fn event(time: i64, action: &str, by: &str, problem: Option<&str>) -> RotationEvent {
    RotationEvent {
        time,
        action: action.into(),
        outcome: if problem.is_some() {
            Outcome::Failure
        } else {
            Outcome::Success
        },
        by: by.into(),
        problem: problem.map(str::to_owned),
    }
}

fn config(service: &str) -> RotationConfig {
    RotationConfig {
        driver: RotationDriver::Mssql,
        strategy: RotationStrategy::SingleUser,
        target_id: service.into(),
        interval_days: 30,
        window: Some((19, 2)),
        password_length: 32,
        after_reveal: true,
        schedule: None,
        paused: false,
    }
}

impl Rot {
    /// One working service with one secret whose last change failed and one that is linked but off.
    /// The scene "noservice" has none of it.
    pub fn seed(scene: &str, secrets: &mut [SecretMeta], now: i64) -> Rot {
        let mut r = Rot::default();
        if matches!(scene, "empty" | "noservice") {
            return r;
        }
        r.services.push(Service {
            id: "sv-1".into(),
            revision: 1,
            name: "SQL Server ERP".into(),
            driver: RotationDriver::Mssql,
            version: "2022".into(),
            way: PasswordWay::RotationAccount,
            instances: vec![ServiceInstance {
                host: "sql.corp.example".into(),
                port: Some(1433),
                named_instance: None,
            }],
            options: BTreeMap::new(),
            state: ServiceState::Ready,
            state_since: now - 40 * DAY,
            state_reason: None,
            trust: vec![],
            admin_secret: "s-2".into(),
            trial_secret: "s-3".into(),
            last_check: Some(now - 40 * DAY),
            last_trial: Some(now - 40 * DAY),
            credentials: 2,
            waiting: 0,
        });
        for m in secrets.iter_mut() {
            if m.name == "erp/prod/sql-app" {
                r.bound.insert(m.id.clone(), "sv-1".into());
                r.configs.insert(m.id.clone(), config("sv-1"));
                m.rotation = Some(RotationSummary {
                    driver: RotationDriver::Mssql,
                    state: RotationState::Failed,
                    last_success: Some(now - 31 * DAY),
                    next_run: Some(now + 40 * MINUTE),
                    last_error: Some("unreachable".into()),
                    rules: Some(config("sv-1").rules()),
                    paused: false,
                });
                r.history.insert(
                    m.id.clone(),
                    vec![
                        event(now - 20 * MINUTE, "rotation.run", "", Some("unreachable")),
                        event(now - 31 * DAY, "rotation.run", "", None),
                        event(now - 61 * DAY - HOUR, "rotation.on", "Nguyễn Văn An", None),
                    ],
                );
            } else if m.name == "erp/test/sql-app" {
                r.bound.insert(m.id.clone(), "sv-1".into());
            }
        }
        r
    }
}

fn line(code: &str) -> CheckLine {
    CheckLine {
        code: code.into(),
        state: CheckState::Ok,
        message: String::new(),
    }
}

impl Store {
    fn service_report(&mut self, i: usize, kind: ServiceReportKind, now: i64) -> Out {
        let codes: &[&str] = if kind == ServiceReportKind::Check {
            &[
                "reachable",
                "trust",
                "sign_in",
                "version",
                "rights",
                "trial_account",
            ]
        } else {
            &[
                "sign_in",
                "change",
                "sign_in_new",
                "old_refused",
                "change_again",
                "sign_in_again",
            ]
        };
        let by = self.me.as_ref().map(|m| m.display.clone());
        let s = &mut self.rot.services[i];
        if kind == ServiceReportKind::Check {
            s.last_check = Some(now);
            if s.state != ServiceState::Ready {
                s.state = ServiceState::Prepared;
            }
        } else {
            s.last_trial = Some(now);
            s.state = ServiceState::Ready;
        }
        let report = ServiceReport {
            id: format!("rp-{now}"),
            kind,
            passed: true,
            state: s.state,
            by: by.unwrap_or_default(),
            started_at: now,
            finished_at: now,
            instances: vec![InstanceReport {
                instance: s.instances[0].host.clone(),
                server_version: Some("16.0".into()),
                duration_ms: 1200,
                lines: codes.iter().map(|c| line(c)).collect(),
            }],
        };
        let id = s.id.clone();
        self.rot.reports.insert(0, (id, report.clone()));
        ok(&report)
    }

    pub fn service_routes(&mut self, verb: Verb, parts: &[&str], json: &str, now: i64) -> Out {
        use Verb::{Delete, Get, Post, Put};
        match (verb, parts) {
            (Get, []) => page(
                &self
                    .rot
                    .services
                    .iter()
                    .map(|s| ServiceItem {
                        id: s.id.clone(),
                        name: s.name.clone(),
                        driver: s.driver,
                        state: s.state,
                    })
                    .collect::<Vec<_>>(),
            ),
            (Post, []) | (Put, [_]) => {
                self.stepped_up(now)?;
                let r: ServiceInput = body(json)?;
                if r.name.trim().is_empty() || r.instances.iter().any(|i| i.host.is_empty()) {
                    return Err((400, "invalid"));
                }
                let id = parts.first().map_or_else(
                    || format!("sv-{}", self.number() % 100_000),
                    |i| (*i).to_owned(),
                );
                let i = at(&mut self.rot.services, &id, |s| &s.id);
                let s = Service {
                    revision: i.map_or(1, |i| self.rot.services[i].revision + 1),
                    id,
                    name: r.name,
                    driver: r.driver,
                    version: r.version,
                    way: r.way,
                    instances: r.instances,
                    options: r.options,
                    state: ServiceState::Draft,
                    state_since: now,
                    state_reason: None,
                    trust: vec![],
                    admin_secret: r.admin_secret,
                    trial_secret: r.trial_secret,
                    last_check: None,
                    last_trial: None,
                    credentials: 0,
                    waiting: 0,
                };
                match i {
                    Ok(i) => self.rot.services[i] = s.clone(),
                    Err(_) => self.rot.services.push(s.clone()),
                }
                ok(&s)
            }
            (_, [id, rest @ ..]) => {
                let i = at(&mut self.rot.services, id, |s| &s.id)?;
                match (verb, rest) {
                    (Get, []) => ok(&self.rot.services[i]),
                    (Delete, []) => {
                        self.stepped_up(now)?;
                        if self.rot.bound.values().any(|s| s == id) {
                            return Err((409, "conflict"));
                        }
                        self.rot.services.remove(i);
                        NONE
                    }
                    (Get, ["reports"]) => {
                        let of = self.rot.reports.iter().filter(|(s, _)| s == id);
                        page(&of.map(|(_, r)| r.clone()).collect::<Vec<_>>())
                    }
                    (Post, ["probe"]) => ok(&vec![ServiceProbe {
                        instance: self.rot.services[i].instances[0].host.clone(),
                        reachable: true,
                        kind: Some(self.rot.services[i].driver.trust_kind()),
                        fingerprint: Some("3f9a1c0b7d24e8a65b1f".repeat(3)),
                        subject: Some("CN=sql.corp.example".into()),
                        issuer: Some("CN=Corp Internal CA".into()),
                        not_before: Some(now - 100 * DAY),
                        not_after: Some(now + 265 * DAY),
                        known_ca: false,
                        changed: false,
                        problem: None,
                    }]),
                    (Post, ["trust"]) => {
                        self.stepped_up(now)?;
                        let r: ServiceTrustInput = body(json)?;
                        let s = &mut self.rot.services[i];
                        s.trust = vec![ServiceTrust {
                            instance: r.instance,
                            kind: s.driver.trust_kind(),
                            fingerprint: r.fingerprint,
                            ca_subject: r.ca_pem.map(|_| "CN=Corp Internal CA".into()),
                            not_after: Some(now + 265 * DAY),
                            confirmed_by: "Nguyễn Văn An".into(),
                            confirmed_at: now,
                        }];
                        s.state = ServiceState::Reachable;
                        ok(s)
                    }
                    (Post, ["check"]) => self.service_report(i, ServiceReportKind::Check, now),
                    (Post, ["trial"]) => self.service_report(i, ServiceReportKind::Trial, now),
                    _ => Err((404, "not_found")),
                }
            }
            _ => Err((404, "not_found")),
        }
    }

    /// `/secrets/{id}/rotation`, `/rotate` and `/service` of the secret at this index.
    pub fn rotation_routes(
        &mut self,
        i: usize,
        verb: Verb,
        what: &str,
        json: &str,
        now: i64,
    ) -> Out {
        use Verb::{Delete, Get, Post, Put};
        let id = self.secrets[i].id.clone();
        let by = self.me.as_ref().map(|m| m.display.clone());
        let by = by.unwrap_or_default();
        match (verb, what) {
            (Get, "rotation") => {
                let service = self.rot.bound.get(&id).and_then(|b| {
                    let s = self.rot.services.iter().find(|s| &s.id == b)?;
                    Some(SecretServiceInfo {
                        service_id: s.id.clone(),
                        service_name: s.name.clone(),
                        state: s.state,
                        account: "erp_app".into(),
                        checked_at: Some(now - 40 * DAY),
                    })
                });
                let refused = match &service {
                    None => Some("no_service".to_owned()),
                    Some(s) if s.state != ServiceState::Ready => Some("not_ready".to_owned()),
                    Some(_) => None,
                };
                let failed = self.secrets[i].rotation.as_ref();
                let failed = failed.and_then(|r| r.last_error.clone());
                ok(&RotationView {
                    service,
                    config: self.rot.configs.get(&id).cloned(),
                    summary: self.secrets[i].rotation.clone(),
                    refused,
                    waiting: failed.filter(|e| e == "sign_in_limit"),
                    history: self.rot.history.get(&id).cloned().unwrap_or_default(),
                })
            }
            (Post, "service") => {
                let r: AttachService = body(json)?;
                let Some(service) = r.service_id else {
                    self.rot.bound.remove(&id);
                    return NONE;
                };
                self.rot.bound.insert(id, service);
                ok(&CredentialCheck {
                    valid: true,
                    ticket: None,
                    ticket_expires_at: None,
                    checked_at: now,
                    instances: vec![],
                    held_by: None,
                    denied: false,
                })
            }
            (Put, "rotation") => {
                let r: RotationConfig = body(json)?;
                if !self.rot.bound.contains_key(&id) || !(1..=1000).contains(&r.interval_days) {
                    return Err((400, "invalid"));
                }
                let next = match &r.schedule {
                    Some(s) => match Rule::with_window(s) {
                        Ok((rule, _)) => rule.preview(now, 1).first().copied(),
                        Err(_) => return Err((400, "invalid")),
                    },
                    None => Some(now + i64::from(r.interval_days) * DAY),
                };
                self.secrets[i].rotation = Some(RotationSummary {
                    driver: r.driver,
                    state: RotationState::Idle,
                    last_success: None,
                    next_run: next,
                    last_error: None,
                    rules: Some(r.rules()),
                    paused: false,
                });
                self.rot.configs.insert(id.clone(), r.clone());
                let events = self.rot.history.entry(id).or_default();
                events.insert(0, event(now, "rotation.on", &by, None));
                ok(&r)
            }
            (Delete, "rotation") => {
                self.rot.configs.remove(&id);
                self.secrets[i].rotation = None;
                let events = self.rot.history.entry(id).or_default();
                events.insert(0, event(now, "rotation.off", &by, None));
                NONE
            }
            (Post, "rotate") => {
                let Some(r) = self.secrets[i].rotation.as_mut() else {
                    return Err((409, "conflict"));
                };
                (r.state, r.last_error) = (RotationState::Pending, None);
                let events = self.rot.history.entry(id).or_default();
                events.insert(0, event(now, "rotation.request", &by, None));
                NONE
            }
            _ => Err((404, "not_found")),
        }
    }
}
