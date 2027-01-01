//! Runs trials and rotations beside the requests, and looks every minute for what is due.
use super::accounts::{self, VaultStore};
use super::again::Again;
use super::check::{ReportRow, Tickets, report_key};
use super::link::{self, Link};
use super::{LINK, REPORT, SERVICE, ServiceRow, all, change, instance_name};
use super::{not_ready, put, read, refuse, service};
use crate::error::Fail;
use crate::state::App;
use async_trait::async_trait;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use sv_auth::Clock;
use sv_core::{AuditEvent, Context, SecretRef, Vault};
use sv_rotate::engine::{Engine, Job, RotateError};
use sv_rotate::schedule::Decision;
use sv_rotate::service as real;
use sv_rotate::store::{StageChange, StoreError};
use sv_rotate::trial::{TrialReport, TrialStepKind, TrialStore, trial};
use sv_types::*;
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval, sleep};

const EVERY: Duration = Duration::from_secs(60);
/// After a start the servers around may still be starting too.
const FIRST: Duration = Duration::from_secs(300);
/// How soon after the vault opens a run that was stopped is said.
const SOON: Duration = Duration::from_secs(2);
/// The reason code of what the end of the process cut off. The page says it in the reader's language.
const INTERRUPTED: &str = "interrupted";
const MOST_AT_ONCE: usize = 4;
const PROBE_EVERY: TimeMs = 86_400_000;
const ALONE: usize = usize::MAX;

type Names = Arc<Mutex<HashMap<String, usize>>>;

pub struct Runner {
    pub engine: Engine,
    pub store: VaultStore,
    pub tickets: Tickets,
    names: Names,
    probed: Mutex<HashMap<String, TimeMs>>,
}
/// Ends with the work, also when the work panics.
pub struct Hold {
    names: Names,
    key: String,
}
impl Drop for Hold {
    fn drop(&mut self) {
        let mut all = self.names.lock().unwrap_or_else(PoisonError::into_inner);
        match all.get(&self.key).copied() {
            Some(n) if n != ALONE && n > 1 => {
                all.insert(self.key.clone(), n - 1);
            }
            _ => {
                all.remove(&self.key);
            }
        }
    }
}
impl Runner {
    pub fn new(vault: &Arc<Vault>, clock: &Arc<dyn Clock>) -> Self {
        let store = VaultStore {
            vault: Arc::clone(vault),
        };
        let mut engine = Engine::new(Arc::new(store.clone()));
        let clock = Arc::clone(clock);
        engine.clock = Arc::new(move || clock.now_ms());
        Self {
            engine,
            store,
            tickets: Tickets::default(),
            names: Names::default(),
            probed: Mutex::default(),
        }
    }
    fn enter(&self, key: String, alone: bool) -> Option<Hold> {
        let mut all = self.names.lock().unwrap_or_else(PoisonError::into_inner);
        let n = all.get(&key).copied().unwrap_or(0);
        if n == ALONE || (alone && n > 0) {
            return None;
        }
        all.insert(key.clone(), if alone { ALONE } else { n + 1 });
        Some(Hold {
            names: Arc::clone(&self.names),
            key,
        })
    }
    /// Nobody else works with this name.
    pub fn alone(&self, key: &str) -> Option<Hold> {
        self.enter(key.to_owned(), true)
    }
    /// Somebody works with this name now.
    pub fn at_work(&self, key: &str) -> bool {
        let all = self.names.lock().unwrap_or_else(PoisonError::into_inner);
        all.contains_key(key)
    }
    /// Many may use a service at once, but not while its settings or its rotation account change.
    pub fn shared(&self, service: &str) -> Option<Hold> {
        self.enter(format!("service:{service}"), false)
    }
    pub fn service_alone(&self, service: &str) -> Option<Hold> {
        self.enter(format!("service:{service}"), true)
    }
    fn runs(&self) -> usize {
        let all = self.names.lock().unwrap_or_else(PoisonError::into_inner);
        all.keys().filter(|k| k.starts_with("secret:")).count()
    }
}
pub fn busy() -> Fail {
    refuse(
        "service_busy",
        "The vault is working with this service. Try again shortly.",
    )
}
fn system() -> Context {
    Context::system("rotation")
}

/// The service as the engine wants it. The login that changes the others comes from the present value of its secret.
pub fn target(
    app: &App,
    row: &ServiceRow,
    options: &BTreeMap<String, String>,
) -> Result<real::Service, Fail> {
    let admin = link::stored(app, &row.admin_secret)?;
    Ok(real::Service {
        driver: row.driver(app)?,
        instances: row.targets(app, true, options)?,
        admin_version: admin.version.to_string(),
        admin: Some(admin.login),
        allow_privileged: row.flag("privileged_accounts"),
    })
}

fn code_of(e: &RotateError) -> String {
    match e {
        RotateError::Busy => "busy".into(),
        RotateError::Store(_) => "store".into(),
        RotateError::Failed(f) => f.code.clone(),
    }
}

/// Starts a rotation and does not wait for its end. Every way to a rotation comes through here.
pub fn start(app: &Arc<App>, ctx: &Context, secret: &str) -> Result<(), Fail> {
    start_as(app, ctx, secret, false)
}
/// The same for a run that stands still: the person says that the servers are right again. `repair`: an
/// administrator has a new password set although the servers refuse the stored one.
pub fn start_as(app: &Arc<App>, ctx: &Context, secret: &str, repair: bool) -> Result<(), Fail> {
    begin(app, secret, |on, name| {
        let again = Again::new(app, ctx, secret, on, repair)?;
        // Who asked; the run records its own end.
        let event = AuditEvent::new("rotation.request", Outcome::Success);
        let mut event = event.target(secret, Some(name));
        if let Some(again) = &again {
            event = event.detail("way", if again.repair { "repair" } else { "again" });
        }
        if let Err(e) = app.vault.record(ctx, event) {
            again.iter().for_each(|a| a.undo(app));
            return Err(e.into());
        }
        Ok(again)
    })
}
/// `asked` notes who wants it before anything starts: when that fails, nothing runs.
fn begin(
    app: &Arc<App>,
    secret: &str,
    asked: impl FnOnce((&Link, &ServiceRow), &str) -> Result<Option<Again>, Fail>,
) -> Result<(), Fail> {
    let hold = app
        .services
        .alone(&format!("secret:{secret}"))
        .ok_or_else(link::running)?;
    let (link, row, meta) = link::may_rotate(app, secret)?;
    if link.config.is_none() {
        return Err(refuse("rotation_off", "Rotation is off for this secret."));
    }
    let shared = app.services.shared(&row.id).ok_or_else(busy)?;
    // Before this run writes over it.
    say_cut(app, secret)?;
    let again = asked((&link, &row), &meta.name)?;
    let app = Arc::clone(app);
    Handle::current().spawn_blocking(move || {
        let (_hold, _shared) = (hold, shared);
        let result = rotate(&app, &meta.id, &link, &row, again.as_ref());
        let event = match &result {
            Ok(()) => AuditEvent::new("rotation.run", Outcome::Success),
            Err(code) => AuditEvent::new("rotation.run", Outcome::Failure).detail("problem", code),
        };
        let event = event
            .target(&meta.id, Some(&meta.name))
            .detail("service", &row.name);
        if let Err(e) = app.vault.record(&system(), event) {
            tracing::error!(code = e.code(), "the end of a rotation is not in the audit");
        }
    });
    Ok(())
}
fn rotate(
    app: &App,
    secret: &str,
    link: &Link,
    row: &ServiceRow,
    again: Option<&Again>,
) -> Result<(), String> {
    let text = |f: Fail| f.code.to_string();
    let config = link.config.as_ref().ok_or("rotation_off")?;
    let t = target(app, row, &link.options()).map_err(text)?;
    let mut job = Job::new(secret, Arc::clone(&t.driver), t.instances.clone());
    job.strategy = config.strategy;
    job.password_length = config.password_length;
    job.admin = t.admin.clone();
    job.admin_version = t.admin_version.clone();
    if let Some(again) = again {
        // Two accounts in turn: not `force`, which would also change an account that is still in use.
        job.force = job.strategy == RotationStrategy::SingleUser;
        job.repair = again.repair;
        Handle::current().block_on(again.clear(app, &t))?;
    }
    let run = Handle::current().block_on(app.services.engine.run(&job));
    if let Some(again) = again {
        again.settle(app, &t);
    }
    run.map_err(|e| code_of(&e))?;
    link::proven(app, secret).map_err(text)
}

struct Saver<'a> {
    app: &'a App,
    key: String,
    row: Mutex<ReportRow>,
}
#[async_trait]
impl TrialStore for Saver<'_> {
    async fn save(&self, report: &TrialReport) -> Result<(), StoreError> {
        let mut row = self.row.lock().unwrap_or_else(PoisonError::into_inner);
        row.trial = Some(report.clone());
        row.shown.instances = lines(&row.shown.instances, report);
        let bad = |_| StoreError::Unavailable("store".into());
        let op = put(REPORT, &self.key, &*row, None).map_err(bad)?;
        let done = self.app.vault.kv_write(&system(), vec![op], Vec::new());
        done.map(|_| ())
            .map_err(|e| StoreError::Unavailable(e.code().to_string()))
    }
}
const STEPS: [(TrialStepKind, &str); 6] = [
    (TrialStepKind::SignIn, "sign_in"),
    (TrialStepKind::Change, "change"),
    (TrialStepKind::SignInNew, "sign_in_new"),
    (TrialStepKind::OldRefused, "old_refused"),
    (TrialStepKind::ChangeAgain, "change_again"),
    (TrialStepKind::SignInAgain, "sign_in_again"),
];
fn empty(row: &ServiceRow) -> Vec<InstanceReport> {
    let line = |(_, code): (TrialStepKind, &str)| CheckLine {
        code: code.into(),
        state: CheckState::NotTested,
        message: String::new(),
    };
    row.instances
        .iter()
        .map(|i| InstanceReport {
            instance: instance_name(i),
            server_version: None,
            duration_ms: 0,
            lines: STEPS.map(line).into(),
        })
        .collect()
}
/// A step that is not in the report was not done: it stays "not tested".
fn lines(shown: &[InstanceReport], report: &TrialReport) -> Vec<InstanceReport> {
    let mut out = shown.to_vec();
    for i in &mut out {
        let Some(real) = report.instances.iter().find(|r| r.instance == i.instance) else {
            continue;
        };
        i.server_version = real.version.clone();
        i.duration_ms = real.steps.iter().map(|s| s.took_ms).sum();
        for (line, (kind, _)) in i.lines.iter_mut().zip(STEPS) {
            if let Some(s) = real.steps.iter().find(|s| s.step == kind) {
                line.state = CheckState::Ok;
                line.message = s.note.clone().unwrap_or_default();
            }
        }
        if let Some(p) = report
            .problem
            .as_ref()
            .filter(|p| p.instance.as_ref() == Some(&i.instance))
            && let Some(line) = i
                .lines
                .iter_mut()
                .find(|l| l.state == CheckState::NotTested)
        {
            line.state = CheckState::Failed;
            line.message = p.code.clone();
        }
    }
    out
}

/// Changes the password of the trial account twice, for real. Answers at once; the page asks for the report.
pub fn start_trial(app: &Arc<App>, ctx: &Context, id: &str) -> Result<ServiceReport, Fail> {
    let hold = app.services.service_alone(id).ok_or_else(|| {
        refuse(
            "trial_running",
            "A trial or another change of this service is running.",
        )
    })?;
    let (row, _) = service(app, id)?;
    if !row.checked() || !matches!(row.state, ServiceState::Prepared | ServiceState::Ready) {
        return Err(not_ready());
    }
    let now = app.now();
    let old = match &row.open_trial {
        Some(open) => read::<ReportRow>(app, REPORT, &report_key(id, open))?.map(|r| r.0),
        None => None,
    };
    let settings = row.settings();
    let report = match old.filter(|r| r.settings == settings) {
        Some(r) => r,
        None => ReportRow {
            shown: ServiceReport {
                id: uuid::Uuid::now_v7().to_string(),
                kind: ServiceReportKind::Trial,
                passed: false,
                state: row.state,
                by: ctx.actor.display.clone(),
                started_at: now,
                finished_at: 0,
                instances: empty(&row),
            },
            trial: None,
            settings,
        },
    };
    let op = put(REPORT, &report_key(id, &report.shown.id), &report, None)?;
    app.vault.kv_write(ctx, vec![op], Vec::new())?;
    let event = AuditEvent::new("service.trial", Outcome::Success).target(id, Some(&row.name));
    let open = report.shown.id.clone();
    let (row, _, ()) = change(app, ctx, id, Some(event), |r| {
        r.open_trial = Some(open.clone());
        Ok(())
    })?;
    let shown = report.shown.clone();
    let app = Arc::clone(app);
    Handle::current().spawn_blocking(move || {
        let _hold = hold;
        if let Err(f) = run_trial(&app, &row, report) {
            tracing::error!(code = f.code, "a trial did not end");
        }
    });
    Ok(shown)
}
fn run_trial(app: &App, row: &ServiceRow, report: ReportRow) -> Result<(), Fail> {
    let key = report_key(&row.id, &report.shown.id);
    let (before, settings) = (report.trial.clone(), report.settings.clone());
    let saver = Saver {
        app,
        key: key.clone(),
        row: Mutex::new(report),
    };
    let result = (|| {
        // The trial changes the password of its secret: no rotation of that secret runs beside it.
        let _secret = app
            .services
            .alone(&format!("secret:{}", row.trial_secret))
            .ok_or("running")?;
        let text = |f: Fail| f.code.to_string();
        let account = link::for_trial(app, row).map_err(text)?;
        let t = target(app, row, &BTreeMap::new()).map_err(text)?;
        let engine = &app.services.engine;
        let run = trial(engine, &t, &row.trial_secret, &account, before, &saver);
        let seen = Handle::current().block_on(run).map_err(|e| code_of(&e))?;
        if !seen.passed() {
            return Err(seen.problem.map_or("failed".into(), |p| p.code));
        }
        Ok(())
    })();
    let now = app.now();
    let passed = result.is_ok();
    let event = match &result {
        Ok(()) => AuditEvent::new("service.trial.end", Outcome::Success),
        Err(code) => AuditEvent::new("service.trial.end", Outcome::Failure).detail("problem", code),
    };
    let event = event.target(&row.id, Some(&row.name));
    let (row, _, ()) = change(app, &system(), &row.id, Some(event), |r| {
        r.open_trial = None;
        if r.settings() != settings {
            return Ok(());
        }
        if passed {
            r.last_trial = Some(now);
            r.ready_for = Some(settings.clone());
            r.to(ServiceState::Ready, None, now);
        } else {
            r.ready_for = None;
            r.to(ServiceState::NeedsCheck, Some("trial"), now);
        }
        Ok(())
    })?;
    let mut last = saver
        .row
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    if let Err(code) = &result {
        for i in &mut last.shown.instances {
            let failed = i.lines.iter().any(|l| l.state == CheckState::Failed);
            if !failed
                && let Some(l) = i
                    .lines
                    .iter_mut()
                    .find(|l| l.state == CheckState::NotTested)
            {
                l.message = code.clone();
            }
        }
    }
    last.shown.passed = passed && row.ready();
    last.shown.finished_at = now;
    last.shown.state = row.state;
    let op = put(REPORT, &key, &last, None)?;
    app.vault.kv_write(&system(), vec![op], Vec::new())?;
    Ok(())
}

pub async fn run(app: Arc<App>, mut stopped: watch::Receiver<bool>) {
    let first = sleep(FIRST);
    tokio::pin!(first);
    let mut said = false;
    loop {
        tokio::select! {
            _ = stopped.wait_for(|s| *s) => return,
            () = &mut first => break,
            () = sleep(SOON), if !said => {}
        }
        if !said && !app.vault.status().sealed && !app.backups.replaced() {
            said = true;
            let app = Arc::clone(&app);
            let told = tokio::task::spawn_blocking(move || interrupted(&app)).await;
            if !matches!(told, Ok(Ok(()))) {
                tracing::error!("stopped rotations are not said yet");
            }
        }
    }
    let mut clock = interval(EVERY);
    clock.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stopped.wait_for(|s| *s) => return,
            _ = clock.tick() => {}
        }
        let app = Arc::clone(&app);
        match tokio::task::spawn_blocking(move || look(&app)).await {
            Ok(Ok(())) => {}
            Ok(Err(f)) => tracing::error!(code = f.code, "the look for due rotations failed"),
            Err(_) => tracing::error!("the look for due rotations stopped"),
        }
    }
}

/// An open run without an error and without a worker was stopped with the process, and so was a
/// trial that nobody holds. The page and the audit say it once; the schedule goes on with both.
fn interrupted(app: &App) -> Result<(), Fail> {
    let links: Vec<(String, Link, u64)> = all(app, LINK)?;
    for (id, link, _) in links {
        if link.config.is_none() || !cut(app, &id)? {
            continue;
        }
        // A run that is at work holds this; look again once it is ours.
        let Some(_hold) = app.services.alone(&format!("secret:{id}")) else {
            continue;
        };
        // One that cannot be read does not keep the timer from the others.
        if let Err(f) = say_cut(app, &id) {
            tracing::error!(secret = %id, code = f.code, "a stopped rotation is not said");
        }
    }
    let services: Vec<(String, ServiceRow, u64)> = all(app, SERVICE)?;
    for (id, row, _) in services {
        if row.open_trial.is_none() {
            continue;
        }
        let Some(_hold) = app.services.service_alone(&id) else {
            continue;
        };
        say_cut_trial(app, &id)?;
    }
    Ok(())
}

fn cut(app: &App, secret: &str) -> Result<bool, Fail> {
    let run = link::run_of(app, secret)?;
    // The end of a failed run is known, also when it is still open.
    Ok(run.open() && run.record.state != RotationState::Failed && run.record.last_error.is_none())
}

fn deleted(app: &App, id: &str) -> Result<bool, Fail> {
    match app.vault.get_secret(&system(), &SecretRef::Id(id.into())) {
        Ok(s) => Ok(s.meta.deleted_at.is_some()),
        Err(sv_core::Error::NotFound) => Ok(true),
        Err(e) => Err(e.into()),
    }
}
/// The caller holds the secret, so no run of it is at work.
pub(super) fn say_cut(app: &App, id: &str) -> Result<(), Fail> {
    if !cut(app, id)? {
        return Ok(());
    }
    let mut stored = match app.services.store.load_secret(id) {
        Ok(stored) => stored,
        // A deleted secret is left as it is.
        Err(_) if deleted(app, id)? => return Ok(()),
        Err(e) => {
            tracing::error!(secret = %id, error = %e, "a stopped rotation cannot be read");
            return Err(Fail::internal());
        }
    };
    stored.run.last_error = Some(INTERRUPTED.into());
    // As the engine does it: this commit is no edit by a person. One that was made since stays to be seen, else
    // the next run would not start its count of wrong passwords anew.
    if stored.run.revision == stored.revision {
        stored.run.revision += 1;
    }
    let (at, run, keep) = (stored.revision, &stored.run, StageChange::Keep);
    match app.services.store.commit_secret(id, at, run, keep) {
        Ok(_) => {}
        Err(StoreError::Conflict) => {
            tracing::warn!("a stopped rotation is marked at the next look");
            return Ok(());
        }
        Err(e) => {
            tracing::error!(secret = %id, error = %e, "a stopped rotation is not marked");
            return Err(Fail::internal());
        }
    }
    let secret = app.vault.get_secret(&system(), &SecretRef::Id(id.into()));
    let name = secret.as_ref().ok().map(|s| s.meta.name.as_str());
    let event = AuditEvent::new("rotation.run", Outcome::Failure)
        .target(id, name)
        .detail("problem", INTERRUPTED);
    app.vault.record(&system(), event)?;
    Ok(())
}

/// The caller holds the service. The mark is a line of the report, which stays when the trial goes on.
fn say_cut_trial(app: &App, id: &str) -> Result<(), Fail> {
    let (row, _) = service(app, id)?;
    let Some(open) = &row.open_trial else {
        return Ok(());
    };
    let key = report_key(id, open);
    let Some((mut report, _)) = read::<ReportRow>(app, REPORT, &key)? else {
        return Ok(());
    };
    let mut new = false;
    for i in &mut report.shown.instances {
        if i.lines.iter().all(|l| l.code != INTERRUPTED) {
            new = true;
            i.lines.push(CheckLine {
                code: INTERRUPTED.into(),
                state: CheckState::Warning,
                message: String::new(),
            });
        }
    }
    if !new {
        return Ok(());
    }
    let event = AuditEvent::new("service.trial", Outcome::Failure)
        .target(id, Some(&row.name))
        .detail("problem", INTERRUPTED);
    let op = put(REPORT, &key, &report, None)?;
    app.vault.kv_write(&system(), vec![op], vec![event])?;
    Ok(())
}

/// One look: goes on with what was stopped and starts what is due.
pub fn look(app: &Arc<App>) -> Result<(), Fail> {
    let now = app.vault.status();
    if now.sealed || app.backups.replaced() {
        return Ok(());
    }
    interrupted(app)?;
    let services: Vec<(String, ServiceRow, u64)> = all(app, SERVICE)?;
    for (id, row, _) in services {
        if row.open_trial.is_some() && row.checked() {
            // Running already is the usual answer.
            if let Err(f) = start_trial(app, &system(), &id)
                && f.code != "trial_running"
            {
                tracing::warn!(code = f.code, "an open trial does not go on");
            }
        } else if row.ready() {
            presented(app, &row)?;
        }
    }
    for (id, due) in due(app)? {
        if due && app.services.runs() < MOST_AT_ONCE {
            match begin(app, &id, |_, _| Ok(None)) {
                Ok(()) => {}
                Err(f) => tracing::info!(code = f.code, "a due rotation waits"),
            }
        }
    }
    Ok(())
}
/// Once a day: a server that shows another certificate or key gets no password until a person has looked.
fn presented(app: &Arc<App>, row: &ServiceRow) -> Result<(), Fail> {
    {
        let mut all = app
            .services
            .probed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = app.now();
        if all.get(&row.id).is_some_and(|at| now - at < PROBE_EVERY) {
            return Ok(());
        }
        all.insert(row.id.clone(), now);
    }
    let pinned = |name: &str| {
        let t = row.trust.iter().find(|t| t.shown.instance == name);
        t.is_some_and(|t| t.ca_pem.is_none())
    };
    let seen = super::check::probe(app, row)?;
    if !seen.iter().any(|p| p.changed && pinned(&p.instance)) {
        return Ok(());
    }
    let event =
        AuditEvent::new("service.trust.changed", Outcome::Failure).target(&row.id, Some(&row.name));
    let now = app.now();
    change(app, &system(), &row.id, Some(event), |r| {
        r.to(ServiceState::NeedsCheck, Some("trust"), now);
        Ok(())
    })?;
    Ok(())
}
/// Every credential with rotation on, and whether it is its time.
fn due(app: &App) -> Result<Vec<(Id, bool)>, Fail> {
    let links: Vec<(String, Link, u64)> = all(app, LINK)?;
    let mut out = Vec::new();
    for (id, link, _) in links {
        if link.config.is_none() {
            continue;
        }
        let run = link::run_of(app, &id)?;
        let next = accounts::schedule(&id, &link, &run, run.open(), app.now());
        let due = matches!(next, Some(Decision::Due(_)));
        out.push((id, due));
    }
    Ok(out)
}
/// Every credential with rotation on whose secret is there, with whether it is its time.
fn standing(app: &App) -> Result<Vec<(SecretMeta, bool)>, Fail> {
    let mut out = Vec::new();
    for (id, due) in due(app)? {
        let meta = match app.vault.get_secret(&system(), &SecretRef::Id(id)) {
            Ok(s) => s.meta,
            Err(sv_core::Error::NotFound) => continue,
            Err(e) => return Err(e.into()),
        };
        if meta.deleted_at.is_none() {
            out.push((meta, due));
        }
    }
    Ok(out)
}
/// For the first page: due or waiting, and failed.
pub fn counts(app: &App) -> Result<(u64, u64), Fail> {
    let (mut waiting, mut failed) = (0, 0);
    for (meta, due) in standing(app)? {
        waiting += u64::from(due);
        let s = meta.rotation;
        failed += u64::from(s.is_some_and(|s| s.last_error.is_some()));
    }
    Ok((waiting, failed))
}
/// For the evidence file: the names that are due or waiting now, with the last failure.
pub fn overdue(app: &App) -> Result<Vec<(String, Option<String>)>, Fail> {
    let due = standing(app)?.into_iter().filter(|(_, due)| *due);
    Ok(due
        .map(|(m, _)| (m.name, m.rotation.and_then(|r| r.last_error)))
        .collect())
}
