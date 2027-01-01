//! A fake target with the traps of real ones, and stores that fail. No network.
#![allow(dead_code)]
use async_trait::async_trait;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::Duration;
use sv_rotate::driver::{Access, Capabilities, Change, Driver, DriverError, Target, TestOutcome};
use sv_rotate::engine::{Engine, Failure, Job, RotateError};
use sv_rotate::password::{PasswordRules, generate};
use sv_rotate::secret::{Login, Secret, SecretFields};
use sv_rotate::signin::{Answer, SignInStep, SignIns, mark};
use sv_rotate::store::{
    MemoryStore, RotationStore, RunRecord, StageChange, StoreError, StoredRotation,
};
use sv_types::{
    RotationPrecheck, RotationProblem, RotationState, RotationStrategy, Severity, TimeMs,
};
use tokio::time::Instant;

pub const ID: &str = "secret-1";
pub static OLD: LazyLock<String> = LazyLock::new(random);
pub static ALT: LazyLock<String> = LazyLock::new(random);
pub static ROTATOR: LazyLock<String> = LazyLock::new(random);

pub fn random() -> String {
    generate(&PasswordRules::MSSQL, 24, "")
        .unwrap()
        .expose()
        .to_owned()
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Fault {
    None,
    LostApplied,
    LostNotApplied,
    /// The answer is lost and the change arrives after this time.
    Late(Duration),
    Refuse,
    /// Applied, and no login is answered for the next n tries.
    AppliedThenSilent(usize),
    /// The target takes a different value than asked (somebody else changed it).
    Scrambled,
    /// The target says yes and does nothing.
    NotTrue,
    /// The error text holds the statement.
    LeakyRefuse,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum SignIn {
    Accepted,
    Rejected,
    /// The target has counted it, the answer is lost. True: the password was right.
    Lost(bool),
    Blocked,
}

#[derive(Clone, Debug)]
pub enum Event {
    SignIn(usize, String, String, SignIn),
    /// Instance, account, value, change id.
    Set(usize, String, String, String),
}

#[derive(Default)]
pub struct Server {
    pub live: HashMap<String, String>,
    /// Refuses every value the account had before.
    pub history: bool,
    pub used: Vec<String>,
    pub faults: VecDeque<Fault>,
    pub down: bool,
    /// So many sign-ins get no answer.
    pub silent: usize,
    pub sets: usize,
    /// Refused sign-ins in a row. The account is locked at `lock_after`; 0 = never.
    pub wrong: HashMap<String, usize>,
    pub lock_after: usize,
    /// The account exists and may not sign in here (logon trigger, database, host rule).
    pub blocked: HashSet<String>,
    pub refused_value: Option<String>,
    pub refuse_all: bool,
    pub open_sessions: Option<u32>,
    /// Remembers change ids as docs/rotation.md asks of a webhook: a known one changes nothing.
    pub done: Option<HashSet<String>>,
    late: Vec<(Instant, String, String)>,
}

impl Server {
    fn arrive(&mut self) {
        let now = Instant::now();
        let (due, wait): (Vec<_>, _) = std::mem::take(&mut self.late)
            .into_iter()
            .partition(|l| l.0 <= now);
        self.late = wait;
        for (_, account, value) in due {
            self.used.push(value.clone());
            self.live.insert(account, value);
        }
    }
    fn sign_in(&mut self, l: &Login) -> SignIn {
        let wrong = self.wrong.entry(l.username.clone()).or_default();
        if self.blocked.contains(&l.username) || self.lock_after > 0 && *wrong >= self.lock_after {
            return SignIn::Blocked;
        }
        let right = self.live.get(&l.username).map(String::as_str) == Some(l.password.expose());
        *wrong = if right { 0 } else { *wrong + 1 };
        if self.silent > 0 {
            self.silent -= 1;
            SignIn::Lost(right)
        } else if right {
            SignIn::Accepted
        } else {
            SignIn::Rejected
        }
    }
}

#[derive(Default)]
struct State {
    servers: BTreeMap<String, Server>,
    log: Vec<Event>,
}

#[derive(Default)]
pub struct Fake(Mutex<State>);

fn number(t: &Target) -> usize {
    t.host.trim_start_matches("db").parse().unwrap()
}

impl Fake {
    pub fn new(instances: usize) -> Arc<Self> {
        let f = Self::default();
        for n in 0..instances {
            f.add(n);
        }
        Arc::new(f)
    }
    pub fn add(&self, n: usize) {
        let mut s = Server {
            history: true,
            ..Server::default()
        };
        s.live.insert("app".into(), OLD.clone());
        s.live.insert("app_b".into(), ALT.clone());
        self.state().servers.insert(format!("db{n}:1433"), s);
    }
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }
    pub fn with<T>(&self, n: usize, f: impl FnOnce(&mut Server) -> T) -> T {
        f(self
            .state()
            .servers
            .get_mut(&format!("db{n}:1433"))
            .unwrap())
    }
    pub fn live(&self, n: usize, user: &str) -> String {
        self.with(n, |s| {
            s.arrive();
            s.live[user].clone()
        })
    }
    pub fn sets(&self) -> usize {
        self.state().servers.values().map(|s| s.sets).sum()
    }
    pub fn take_log(&self) -> Vec<Event> {
        std::mem::take(&mut self.state().log)
    }
    pub fn sign_in(&self, t: &Target, l: &Login) -> SignIn {
        let mut state = self.state();
        let s = state.servers.get_mut(&t.instance).unwrap();
        s.arrive();
        let answer = s.sign_in(l);
        let value = l.password.expose().to_owned();
        state
            .log
            .push(Event::SignIn(number(t), l.username.clone(), value, answer));
        answer
    }
}

#[async_trait]
impl Driver for Fake {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            own_change: true,
            admin_change: true,
            discovery: false,
            multi_instance: true,
            rules: PasswordRules::MSSQL,
            tested: &["16."],
            describe_signs_in: true,
            old_password_lingers: false,
        }
    }
    fn check_target(&self, _: &Target) -> Result<(), DriverError> {
        Ok(())
    }
    /// Like a server that compares names without case.
    fn account_key(&self, t: &Target, account: &str) -> String {
        format!("{}/{}", t.instance, account.trim().to_lowercase())
    }
    async fn describe(&self, t: &Target, access: Access<'_>, _: &str) -> RotationPrecheck {
        let (down, open_sessions) = self.with(number(t), |s| (s.down, s.open_sessions));
        let problem = if down {
            mark::nothing_sent();
            Some(("unreachable", "down"))
        } else if access.is_own() && self.sign_in(t, access.login()) != SignIn::Accepted {
            Some(("password_rejected", "the present password is refused"))
        } else {
            None
        };
        RotationPrecheck {
            instance: t.instance.clone(),
            reachable: !down,
            encryption: None,
            server_version: None,
            right_present: None,
            account_exists: None,
            account_enabled: None,
            privileged: None,
            policy_checked: None,
            open_sessions,
            problems: problem
                .into_iter()
                .map(|(code, m)| RotationProblem {
                    severity: Severity::Critical,
                    blocking: true,
                    code: code.into(),
                    message: m.into(),
                })
                .collect(),
        }
    }
    async fn set(&self, t: &Target, c: Change<'_>) -> Result<(), DriverError> {
        tokio::task::yield_now().await;
        if self.with(number(t), |s| s.down) {
            mark::nothing_sent();
            return Err(DriverError::unreachable("down"));
        }
        if c.access.is_own() && self.sign_in(t, c.access.login()) != SignIn::Accepted {
            return Err(DriverError::refused("password_rejected", "login failed"));
        }
        mark::accepted();
        let value = c.new.expose().to_owned();
        let account = c.account.to_owned();
        self.state().log.push(Event::Set(
            number(t),
            account.clone(),
            value.clone(),
            c.change_id.to_owned(),
        ));
        self.with(number(t), |s| {
            s.sets += 1;
            let fault = s.faults.pop_front().unwrap_or(Fault::None);
            let refuse = |m: &str| Err(DriverError::refused("password_policy", m));
            match fault {
                Fault::Refuse => return refuse("too weak"),
                Fault::LeakyRefuse => {
                    return Err(DriverError::refused(
                        "syntax",
                        format!("Incorrect syntax near 'WITH PASSWORD = N'{value}'"),
                    ));
                }
                Fault::LostNotApplied => return Err(DriverError::unknown("connection closed")),
                Fault::NotTrue => return Ok(()),
                Fault::Scrambled => {
                    s.live.insert(account, "something-else".into());
                    return Ok(());
                }
                _ => {}
            }
            if s.refuse_all || s.refused_value.as_ref() == Some(&value) {
                return refuse("not this value");
            }
            if let Some(done) = &mut s.done
                && !done.insert(c.change_id.to_owned())
            {
                return Ok(());
            }
            if s.history && (s.used.contains(&value) || s.live.get(&account) == Some(&value)) {
                return refuse("used before");
            }
            if let Fault::Late(after) = fault {
                s.late.push((Instant::now() + after, account, value));
                return Err(DriverError::unknown("connection closed"));
            }
            s.used.push(value.clone());
            s.live.insert(account, value);
            match fault {
                Fault::LostApplied => return Err(DriverError::unknown("connection closed")),
                Fault::AppliedThenSilent(n) => s.silent = n,
                _ => {}
            }
            Ok(())
        })
    }
    async fn test(&self, t: &Target, l: &Login) -> TestOutcome {
        if self.with(number(t), |s| s.down) {
            mark::nothing_sent();
            return TestOutcome::Unreachable("down".into());
        }
        match self.sign_in(t, l) {
            SignIn::Accepted => TestOutcome::Accepted,
            SignIn::Rejected => TestOutcome::Rejected,
            SignIn::Lost(_) => TestOutcome::Unreachable("time-out".into()),
            SignIn::Blocked => TestOutcome::Blocked("locked or not allowed here".into()),
        }
    }
}

/// Fails at the n-th save, before or after it is written, and at every one after it: a crash as
/// the engine sees it.
pub struct Crashing {
    inner: Arc<MemoryStore>,
    pub at: usize,
    after: bool,
    /// So many saves fail; then the store is back.
    pub times: usize,
    count: AtomicUsize,
    pub states: Mutex<Vec<RotationState>>,
}
impl Crashing {
    pub fn new(inner: &Arc<MemoryStore>, at: usize, after: bool) -> Arc<Self> {
        Self::for_times(inner, at, after, usize::MAX)
    }
    /// Between two saves that fail nothing else can be saved either.
    fn is_up(&self) -> Result<(), StoreError> {
        let n = self.count.load(SeqCst);
        if n > self.at && n - self.at < self.times {
            self.count.fetch_add(1, SeqCst);
            return Err(StoreError::Unavailable(format!("disk of {}", *OLD)));
        }
        Ok(())
    }
    pub fn for_times(inner: &Arc<MemoryStore>, at: usize, after: bool, times: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: inner.clone(),
            at,
            after,
            times,
            count: AtomicUsize::new(0),
            states: Mutex::default(),
        })
    }
}
#[async_trait]
impl RotationStore for Crashing {
    async fn load(&self, id: &str) -> Result<StoredRotation, StoreError> {
        self.inner.load(id).await
    }
    async fn commit(
        &self,
        id: &str,
        rev: u64,
        run: &RunRecord,
        change: StageChange,
    ) -> Result<u64, StoreError> {
        let n = self.count.fetch_add(1, SeqCst);
        let crash = Err(StoreError::Unavailable(format!("disk of {}", *OLD)));
        let failing = n >= self.at && n - self.at < self.times;
        if failing && !(self.after && n == self.at) {
            return crash;
        }
        let r = self.inner.commit(id, rev, run, change).await?;
        self.states.lock().unwrap().push(run.state);
        if failing { crash } else { Ok(r) }
    }
    async fn claim(&self, id: &str, accounts: &[String]) -> Result<(), StoreError> {
        self.inner.claim(id, accounts).await
    }
    async fn sign_in(
        &self,
        account: &str,
        step: &SignInStep,
        now: TimeMs,
    ) -> Result<Answer, StoreError> {
        self.is_up()?;
        self.inner.sign_in(account, step, now).await
    }
    async fn sign_ins(&self, account: &str) -> Result<SignIns, StoreError> {
        self.is_up()?;
        self.inner.sign_ins(account).await
    }
}

pub fn fields() -> SecretFields {
    SecretFields::new()
        .with("username", "app")
        .with("password", OLD.as_str())
        .with("alternate_username", "app_b")
        .with("host", "db0")
        .with(
            "connection_string",
            format!("Server=db;User ID=app;Password={};Encrypt=true", *OLD),
        )
}
pub fn store() -> Arc<MemoryStore> {
    let s = MemoryStore::new();
    s.put_current(ID, fields());
    Arc::new(s)
}
/// An engine without real waits.
pub fn engine(store: Arc<dyn RotationStore>) -> Engine {
    let mut e = Engine::new(store);
    e.probe_wait = Duration::ZERO;
    e.store_waits = vec![];
    e.settle = Duration::ZERO;
    e
}
/// The same after the time in which a target counts refusals.
pub fn later(store: Arc<dyn RotationStore>) -> Engine {
    let mut e = engine(store);
    let clock = e.clock.clone();
    e.clock = Arc::new(move || clock() + 32 * 60_000);
    e
}
pub fn job(fake: &Arc<Fake>, instances: usize) -> Job {
    let targets = (0..instances)
        .map(|n| Target::one(&format!("db{n}"), 1433, &BTreeMap::new()).unwrap())
        .collect();
    Job::new(ID, fake.clone(), targets)
}
pub fn admin(mut job: Job) -> Job {
    job.admin = Some(Login::new("rotator", Secret::new(ROTATOR.as_str())));
    job
}
pub fn repair(job: Job) -> Job {
    Job {
        repair: true,
        ..admin(job)
    }
}
pub fn alternating(job: Job) -> Job {
    Job {
        strategy: RotationStrategy::AlternatingUsers,
        overlap: Duration::ZERO,
        ..job
    }
}
pub fn failed<T: std::fmt::Debug>(r: Result<T, RotateError>) -> Failure {
    match r {
        Err(RotateError::Failed(f)) => *f,
        other => panic!("expected a failed run, got {other:?}"),
    }
}
pub fn password(f: &Option<SecretFields>) -> Option<String> {
    f.as_ref()
        .map(|f| f.login().unwrap().password.expose().to_owned())
}
