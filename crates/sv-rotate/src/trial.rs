//! The trial of a service: a real rotation of its trial account on every instance, twice, through
//! the same engine as every other rotation. The report is also the state: a trial that was stopped
//! goes on where it was. Contract: docs/services.md.
use crate::driver::{
    Access, Capabilities, Change, Driver, DriverError, Presented, Target, TestOutcome, blocking,
};
use crate::engine::{Engine, Job, RotateError};
use crate::scrub::Scrubber;
use crate::secret::Login;
use crate::service::Service;
use crate::signin::With;
use crate::store::StoreError;
use crate::tls;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;
use sv_types::{DiscoveredAccount, RotationPrecheck, TimeMs};

/// A run that only finishes an older one does not show every step; then it is repeated.
const MAX_RUNS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrialStepKind {
    /// Sign-in with the stored password.
    SignIn,
    Change,
    SignInNew,
    /// The former password no longer works.
    OldRefused,
    ChangeAgain,
    SignInAgain,
}
const FIRST: [TrialStepKind; 3] = [
    TrialStepKind::SignIn,
    TrialStepKind::Change,
    TrialStepKind::SignInNew,
];
const SECOND: [TrialStepKind; 2] = [TrialStepKind::ChangeAgain, TrialStepKind::SignInAgain];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrialStep {
    pub step: TrialStepKind,
    pub at: TimeMs,
    pub took_ms: u64,
    /// Something to know about a step that passed, for example "old_password_lingers".
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrialInstance {
    pub instance: String,
    pub version: Option<String>,
    pub steps: Vec<TrialStep>,
}

/// Why the trial stopped. It can be started again and goes on from there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrialProblem {
    pub instance: Option<String>,
    pub code: String,
    pub message: String,
    /// The trial account may have a password that is not the current one.
    pub critical: bool,
}

/// Holds no password. Save it whenever `TrialStore` gives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrialReport {
    /// Names what was tried: instances, options and rotation account. With another service the
    /// steps do not count.
    pub service: String,
    pub account: String,
    pub started_at: TimeMs,
    /// Set when every step passed on every instance.
    pub finished_at: Option<TimeMs>,
    pub instances: Vec<TrialInstance>,
    pub problem: Option<TrialProblem>,
}
impl TrialReport {
    pub fn passed(&self) -> bool {
        self.finished_at.is_some()
            && self.problem.is_none()
            && self.all(&FIRST)
            && self.all(&SECOND)
            && self.all(&[TrialStepKind::OldRefused])
    }
    fn all(&self, steps: &[TrialStepKind]) -> bool {
        let has = |i: &TrialInstance| steps.iter().all(|s| i.steps.iter().any(|x| x.step == *s));
        !self.instances.is_empty() && self.instances.iter().all(has)
    }
}

#[async_trait]
pub trait TrialStore: Send + Sync {
    async fn save(&self, report: &TrialReport) -> Result<(), StoreError>;
}

/// Text that is the same as long as the service is the same.
fn name_of(service: &Service, account: &str) -> String {
    let mut text = format!("{account}\0");
    if let Some(admin) = &service.admin {
        text.push_str(&admin.username);
    }
    for t in &service.instances {
        text.push_str(&format!("\0{}", t.instance));
        for (k, v) in &t.options {
            text.push_str(&format!("\0{k}\0{v}"));
        }
    }
    tls::fingerprint(text.as_bytes())
}

/// Changes the password of the trial account twice on every instance and looks after each change
/// which passwords work. `secret_id` is the secret of the trial account in the store of the engine,
/// and `account` the name that a person chose for it: with a secret of another account nothing is
/// touched.
/// `before` is the last report, if there is one; steps of an unfinished trial of the same service
/// are kept.
///
/// `Err` means that no result could be recorded. A trial that did not pass is a report with a
/// `problem`.
pub async fn trial(
    engine: &Engine,
    service: &Service,
    secret_id: &str,
    account: &str,
    before: Option<TrialReport>,
    store: &dyn TrialStore,
) -> Result<TrialReport, RotateError> {
    let stored = engine
        .store
        .load(secret_id)
        .await
        .map_err(RotateError::Store)?;
    let login = stored.current.as_ref().and_then(|c| c.login().ok());
    let held = login.map(|l| l.username).unwrap_or_default();
    let same = |t: &Target| {
        let key = |name: &str| service.driver.account_key(t, name);
        key(&held) == key(account)
    };
    let is_trial = !held.is_empty() && service.instances.iter().all(same);
    let account = if is_trial { held } else { account.to_owned() };
    let name = name_of(service, &account);
    let report = before
        .filter(|r| r.finished_at.is_none() && r.service == name)
        .unwrap_or_else(|| TrialReport {
            service: name,
            account,
            started_at: (engine.clock)(),
            finished_at: None,
            instances: service
                .instances
                .iter()
                .map(|t| TrialInstance {
                    instance: t.instance.clone(),
                    version: None,
                    steps: Vec::new(),
                })
                .collect(),
            problem: None,
        });
    let mut trial = Trial {
        engine,
        service,
        secret_id,
        store,
        report,
    };
    trial.report.problem = None;
    let result = if is_trial {
        trial.steps().await
    } else {
        let text = "the secret does not belong to the trial account; nothing was changed";
        Err(problem(None, "config", text))
    };
    match result {
        Ok(()) => trial.report.finished_at = Some((engine.clock)()),
        Err(Stop::Problem(p)) => trial.report.problem = Some(p),
        Err(Stop::Error(e)) => return Err(e),
    }
    trial.save().await?;
    Ok(trial.report)
}

enum Stop {
    Problem(TrialProblem),
    Error(RotateError),
}
fn problem(instance: Option<&str>, code: &str, message: &str) -> Stop {
    Stop::Problem(TrialProblem {
        instance: instance.map(str::to_owned),
        code: code.to_owned(),
        message: message.to_owned(),
        critical: false,
    })
}

struct Trial<'a> {
    engine: &'a Engine,
    service: &'a Service,
    secret_id: &'a str,
    store: &'a dyn TrialStore,
    report: TrialReport,
}

impl Trial<'_> {
    async fn save(&self) -> Result<(), RotateError> {
        self.store
            .save(&self.report)
            .await
            .map_err(RotateError::Store)
    }

    async fn steps(&mut self) -> Result<(), Stop> {
        if !self.report.all(&FIRST) {
            self.change(&FIRST).await?;
        }
        if !self.report.all(&[TrialStepKind::OldRefused]) {
            self.old_is_refused().await?;
        }
        if !self.report.all(&SECOND) {
            self.change(&SECOND).await?;
        }
        Ok(())
    }

    /// One rotation. Its steps count only when they were seen on every instance.
    async fn change(&mut self, steps: &[TrialStepKind]) -> Result<(), Stop> {
        for _ in 0..MAX_RUNS {
            let watch = Arc::new(Watch {
                inner: self.service.driver.clone(),
                clock: self.engine.clock.clone(),
                seen: Mutex::default(),
            });
            let mut job = Job::new(
                self.secret_id,
                watch.clone(),
                self.service.instances.clone(),
            );
            job.admin = self.service.admin.clone();
            job.admin_version = self.service.admin_version.clone();
            let result = self.engine.run(&job).await;
            let seen = std::mem::take(&mut *watch.lock());
            for i in &mut self.report.instances {
                let version = seen.versions.iter().rev().find(|v| v.0 == i.instance);
                i.version = version.map(|v| v.1.clone()).or(i.version.take());
            }
            match result {
                Ok(_) => {}
                Err(RotateError::Failed(f)) => {
                    return Err(Stop::Problem(TrialProblem {
                        instance: None,
                        code: f.code,
                        message: f.message,
                        critical: f.critical,
                    }));
                }
                Err(e) => return Err(Stop::Error(e)),
            }
            let found: Option<Vec<_>> = self
                .report
                .instances
                .iter()
                .map(|i| seen.steps(&i.instance, steps))
                .collect();
            if let Some(found) = found {
                for (i, new) in self.report.instances.iter_mut().zip(found) {
                    i.steps.retain(|s| !steps.contains(&s.step));
                    i.steps.extend(new);
                }
                return self.save().await.map_err(Stop::Error);
            }
        }
        Err(problem(
            None,
            "not_proven",
            "the trial did not see every step",
        ))
    }

    async fn old_is_refused(&mut self) -> Result<(), Stop> {
        let load = self.engine.store.load(self.secret_id).await;
        let stored = load.map_err(|e| Stop::Error(RotateError::Store(e)))?;
        let old = stored.previous.as_ref().and_then(|p| p.login().ok());
        let Some(old) = old.filter(|l| l.username == self.report.account) else {
            return Err(problem(
                None,
                "not_proven",
                "the former password is not known",
            ));
        };
        let now = stored.current.as_ref().and_then(|c| c.login().ok());
        let logins = [Some(&old), now.as_ref(), self.service.admin.as_ref()];
        let secrets = logins.into_iter().flatten().map(|l| &l.password);
        let scrub = Scrubber::new(secrets);
        let lingers = self.service.driver.capabilities().old_password_lingers;
        let gate = self
            .engine
            .gate(self.service.driver.as_ref(), &self.service.admin_version);
        for at in 0..self.report.instances.len() {
            let instance = self.report.instances[at].instance.clone();
            let done = &self.report.instances[at].steps;
            if done.iter().any(|s| s.step == TrialStepKind::OldRefused) {
                continue;
            }
            let target = self
                .service
                .instances
                .iter()
                .find(|t| t.instance == instance);
            let Some(target) = target else {
                return Err(problem(
                    Some(&instance),
                    "config",
                    "the instance is not in the service",
                ));
            };
            let (at_ms, start) = ((self.engine.clock)(), Instant::now());
            let key = self.service.driver.account_key(target, &old.username);
            let count = gate
                .count(&key)
                .await
                .map_err(|e| Stop::Error(RotateError::Store(e)))?;
            if let (Some(now), false) = (&now, count.is_zero()) {
                // Ends the count of an earlier try, so that this one cannot lock the account.
                gate.test(target, now, With::TYPED).await.ok();
            }
            let mut outcome = gate.test(target, &old, With::TYPED).await;
            if matches!(outcome, Ok(TestOutcome::Unreachable(_))) {
                tokio::time::sleep(self.engine.probe_wait).await;
                outcome = gate.test(target, &old, With::TYPED).await.or(outcome);
            }
            let outcome = match outcome {
                Ok(outcome) => outcome,
                Err(stop) => {
                    let e = DriverError::from(stop);
                    return Err(problem(Some(&instance), e.code, &scrub.clean(&e.message)));
                }
            };
            let note = match outcome {
                TestOutcome::Rejected => None,
                TestOutcome::Accepted if lingers => Some("old_password_lingers".to_owned()),
                TestOutcome::Accepted => {
                    let text = "the password from before the change still works";
                    return Err(problem(Some(&instance), "old_password_works", text));
                }
                TestOutcome::Blocked(m) => {
                    let text = tls::plain(&scrub.clean(&m));
                    return Err(problem(Some(&instance), "account_blocked", &text));
                }
                TestOutcome::Unreachable(m) => {
                    let text = tls::plain(&scrub.clean(&m));
                    return Err(problem(Some(&instance), "unreachable", &text));
                }
            };
            self.report.instances[at].steps.push(TrialStep {
                step: TrialStepKind::OldRefused,
                at: at_ms,
                took_ms: millis(start),
                note,
            });
            self.save().await.map_err(Stop::Error)?;
        }
        Ok(())
    }
}

fn millis(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// The driver of the service with a stop watch. It passes everything on and adds one refusal: an
/// account with administrator rights is no trial account.
struct Watch {
    inner: Arc<dyn Driver>,
    clock: Arc<dyn Fn() -> TimeMs + Send + Sync>,
    seen: Mutex<Seen>,
}
#[derive(Default)]
struct Seen {
    versions: Vec<(String, String)>,
    /// What passed, in order: an accepted sign-in or a change.
    good: Vec<(String, bool, TimeMs, u64)>,
}
impl Seen {
    /// The steps of one rotation at an instance: the last sign-in before the change, the change,
    /// and the last sign-in after it.
    fn steps(&self, instance: &str, kinds: &[TrialStepKind]) -> Option<Vec<TrialStep>> {
        let here: Vec<_> = self.good.iter().filter(|g| g.0 == instance).collect();
        let change = here.iter().rposition(|g| g.1)?;
        let before = here[..change].iter().rev().find(|g| !g.1)?;
        let after = here[change + 1..].last()?;
        let all = [before, &here[change], after];
        let from = all.len().checked_sub(kinds.len())?;
        let step = |(kind, g): (&TrialStepKind, &&&(String, bool, TimeMs, u64))| TrialStep {
            step: *kind,
            at: g.2,
            took_ms: g.3,
            note: None,
        };
        Some(kinds.iter().zip(&all[from..]).map(step).collect())
    }
}
impl Watch {
    fn lock(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn passed(&self, target: &Target, change: bool, at: TimeMs, start: Instant) {
        let entry = (target.instance.clone(), change, at, millis(start));
        self.lock().good.push(entry);
    }
}

#[async_trait]
impl Driver for Watch {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    fn check_target(&self, target: &Target) -> Result<(), DriverError> {
        self.inner.check_target(target)
    }
    fn account_key(&self, target: &Target, account: &str) -> String {
        self.inner.account_key(target, account)
    }
    async fn describe(
        &self,
        target: &Target,
        access: Access<'_>,
        account: &str,
    ) -> RotationPrecheck {
        let mut out = self.inner.describe(target, access, account).await;
        if let Some(v) = &out.server_version {
            self.lock()
                .versions
                .push((target.instance.clone(), v.clone()));
        }
        if out.privileged == Some(true) {
            out.problems.push(blocking(
                "trial_account_privileged",
                "the trial account has administrator rights; use an account without any right",
            ));
        }
        out
    }
    async fn set(&self, target: &Target, change: Change<'_>) -> Result<(), DriverError> {
        let (at, start) = ((self.clock)(), Instant::now());
        let result = self.inner.set(target, change).await;
        if result.is_ok() {
            self.passed(target, true, at, start);
        }
        result
    }
    async fn test(&self, target: &Target, login: &Login) -> TestOutcome {
        let (at, start) = ((self.clock)(), Instant::now());
        let result = self.inner.test(target, login).await;
        if result == TestOutcome::Accepted {
            self.passed(target, false, at, start);
        }
        result
    }
    async fn probe(&self, target: &Target) -> Result<Presented, DriverError> {
        self.inner.probe(target).await
    }
    async fn clock(&self, target: &Target, login: &Login) -> Result<Option<TimeMs>, DriverError> {
        self.inner.clock(target, login).await
    }
    async fn discover(
        &self,
        target: &Target,
        admin: &Login,
    ) -> Result<Vec<DiscoveredAccount>, DriverError> {
        self.inner.discover(target, admin).await
    }
}
