//! The rotation state machine. It acts only on what it has seen at the target in this run, never on
//! an assumption or a stored state. Rules it keeps; tests/invariants.rs checks them with random
//! faults:
//!
//! 1. Nothing is changed on any instance before every instance accepted a real sign-in of the
//!    account itself, with the options of the target, with the current value. On an instance that
//!    an earlier run has changed, the value of that run takes its place. Refused: only an explicit
//!    repair goes on. Blocked, locked or not reachable: the run stops and changes nothing. With
//!    alternating users the account in use must pass, and the idle account too when a password of
//!    it is known.
//! 2. The new value becomes current only after a sign-in with it on all instances in this same run.
//! 3. A value that may be live anywhere stays stored until it is proved dead.
//! 4. At most two sign-ins of an account that were refused, not answered or cut off follow each
//!    other, over all runs, checks and instances of the vault: new once, then old at once. Each one
//!    is in the store before it is made; without the store there is none (signin.rs).
//! 5. When a target has or may have a value that is neither promoted nor put back, the result is
//!    critical and reaches the caller, also when the store fails.
//! 6. One account on one instance has one lock and one owner secret.
//! 7. Promote puts only the login into the document as it is then. No field may hold the old
//!    password afterwards; that is checked before a target is touched.
//! 8. Every new change has a new change_id. Only a repeat of a change that got no answer has the
//!    same one.
mod book;
mod run;

use crate::driver::{Driver, DriverError, Target};
use crate::password::{self, PasswordError};
use crate::scrub::Scrubber;
use crate::secret::{FieldError, Login, SecretFields};
use crate::signin::{Gate, SignInCount, Stop};
use crate::store::{RotationStore, StoreError, StoredRotation, ValueId};
use book::Book;
use run::Run;
use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use sv_types::{DiscoveredAccount, RotationInstance, RotationPrecheck, RotationStrategy, TimeMs};

/// One rotation of one secret.
#[derive(Clone)]
pub struct Job {
    pub secret_id: String,
    pub strategy: RotationStrategy,
    pub password_length: u16,
    pub driver: Arc<dyn Driver>,
    /// One or more; the value becomes current only after a login on every one of them.
    pub instances: Vec<Target>,
    /// The rotation account. Without it the account changes its own password.
    pub admin: Option<Login>,
    /// Names the present value of the secret of the rotation account, for example its version
    /// number. After a refusal the account is not used until this changes. Empty: not known.
    pub admin_version: String,
    /// A person decided to set a new password although the target refuses the stored one. Needs a
    /// rotation account.
    pub repair: bool,
    /// A person started this run and knows its risk. The count of sign-ins of the accounts of this
    /// secret starts again at zero: the person says that they are not locked and that the target
    /// counts nothing. With alternating users the idle account is changed although sessions are
    /// open on it or the last rotation is not `overlap` ago.
    pub force: bool,
    /// Alternating users: how long the former account keeps its password after a rotation.
    pub overlap: Duration,
}

impl Job {
    pub const DEFAULT_OVERLAP: Duration = Duration::from_secs(12 * 3600);

    /// A job with the usual settings: the account changes its own password.
    pub fn new(
        secret_id: impl Into<String>,
        driver: Arc<dyn Driver>,
        instances: Vec<Target>,
    ) -> Self {
        Self {
            secret_id: secret_id.into(),
            strategy: RotationStrategy::SingleUser,
            password_length: 32,
            driver,
            instances,
            admin: None,
            admin_version: String::new(),
            repair: false,
            force: false,
            overlap: Self::DEFAULT_OVERLAP,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RunReport {
    pub account: String,
    pub finished_at: TimeMs,
    pub instances: Vec<RotationInstance>,
}

/// A run that did not finish. All texts are free of secret values.
#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    pub code: String,
    pub message: String,
    /// The current value does not work, or a target has or may have another one. A person must
    /// look now.
    pub critical: bool,
    /// A new value is stored and may be live on a target; the next run finishes it.
    pub pending_kept: bool,
    pub instances: Vec<RotationInstance>,
    /// Set when the store failed as well: then this failure is not recorded there and only the
    /// caller knows it.
    pub store_error: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum RotateError {
    #[error("a rotation of this secret or account is already running")]
    Busy,
    /// The store failed and no target has or may have a new value.
    #[error(transparent)]
    Store(StoreError),
    /// Raise an alert.
    #[error("rotation failed: {}", .0.message)]
    Failed(Box<Failure>),
}

pub struct Engine {
    pub(crate) store: Arc<dyn RotationStore>,
    running: Arc<Mutex<HashSet<String>>>,
    /// Wait before a sign-in that got no answer is repeated, and after a change without an answer.
    pub probe_wait: Duration,
    /// Waits between tries to save, when the store is not available for a moment.
    pub store_waits: Vec<Duration>,
    /// So long a change without an answer may still arrive at the target. A run that finds one
    /// waits for the rest of this time. Must be longer than all time-outs of one change.
    pub settle: Duration,
    /// So long a target may remember a refused sign-in: the reset time of its lockout policy, the
    /// longest one of all targets.
    pub remembers: Duration,
    /// Milliseconds since 1970. Tests replace it.
    pub clock: Arc<dyn Fn() -> TimeMs + Send + Sync>,
}

struct Running {
    set: Arc<Mutex<HashSet<String>>>,
    keys: Vec<String>,
}
impl Drop for Running {
    fn drop(&mut self) {
        let mut set = self.set.lock().unwrap_or_else(PoisonError::into_inner);
        for key in &self.keys {
            set.remove(key);
        }
    }
}

struct Trouble {
    code: String,
    message: String,
    critical: bool,
    /// The target said no to this value for good: another value is needed.
    refused: bool,
}
impl Trouble {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
            critical: false,
            refused: false,
        }
    }
    fn config(message: &str) -> Self {
        Self::new("config", message)
    }
    fn critical(mut self, yes: bool) -> Self {
        self.critical |= yes;
        self
    }
}
impl From<FieldError> for Trouble {
    fn from(e: FieldError) -> Self {
        Self::new("config", e.to_string())
    }
}
impl From<PasswordError> for Trouble {
    fn from(e: PasswordError) -> Self {
        Self::new("config", e.to_string())
    }
}
impl From<DriverError> for Trouble {
    fn from(e: DriverError) -> Self {
        Self::new(e.code, e.message)
    }
}

/// What this run does.
struct Plan {
    /// Also the id of the new value.
    run_id: String,
    /// The login the target will have afterwards.
    new: Login,
    /// The value of the same account that worked before, if one is known.
    old: Option<Login>,
    /// Values of the same account from former runs that may be live, the newest first.
    retained: Vec<(String, Login)>,
    /// The login that applications use now.
    current: Login,
    /// The new value is not stored yet.
    fresh: bool,
    /// The account that applications use now is the one that changes.
    in_use: bool,
    /// The accounts of this secret on all instances.
    keys: Vec<String>,
}
impl Plan {
    fn new_id(&self) -> ValueId {
        Some(self.run_id.clone())
    }
    fn login(&self, id: &ValueId) -> Option<&Login> {
        match id {
            None => self.old.as_ref(),
            Some(id) if *id == self.run_id => Some(&self.new),
            Some(id) => self.retained.iter().find(|r| r.0 == *id).map(|r| &r.1),
        }
    }
}

impl Engine {
    /// One engine per process. The revision check of the store protects against a second one.
    pub fn new(store: Arc<dyn RotationStore>) -> Self {
        Self {
            store,
            running: Arc::default(),
            probe_wait: Duration::from_millis(500),
            store_waits: [100, 400, 1500].map(Duration::from_millis).to_vec(),
            settle: Duration::from_secs(60),
            remembers: Duration::from_secs(30 * 60),
            clock: Arc::new(now_ms),
        }
    }

    fn now(&self) -> TimeMs {
        (self.clock)()
    }

    /// Read-only check of every instance: the same sign-ins as a rotation makes before its first
    /// change, then the rights and the account.
    pub async fn precheck(&self, job: &Job) -> Result<Vec<RotationPrecheck>, RotateError> {
        let _secret = self.enter(vec![format!("secret:{}", job.secret_id)])?;
        let stored = self.load(job).await?;
        let book = Book::new(self, job, &stored);
        match self.plan(job, &stored) {
            Ok(plan) => {
                let _accounts = self.enter(plan.keys.clone())?;
                Ok(Run::new(self, job, plan, book).precheck().await)
            }
            Err(t) => Err(RotateError::Failed(Box::new(book.failure(&t)))),
        }
    }

    /// Runs or resumes the rotation of one secret.
    pub async fn run(&self, job: &Job) -> Result<RunReport, RotateError> {
        let _secret = self.enter(vec![format!("secret:{}", job.secret_id)])?;
        let stored = self.load(job).await?;
        let mut book = Book::new(self, job, &stored);
        let plan = match self.plan(job, &stored) {
            Ok(plan) => plan,
            Err(t) => return Err(book.fail(t).await),
        };
        let _accounts = self.enter(plan.keys.clone())?;
        if let Err(e) = self.store.claim(&job.secret_id, &plan.keys).await {
            let t = match e {
                StoreError::Taken => Trouble::new(
                    "account_taken",
                    "another secret already changes this account; one account belongs to one secret",
                ),
                e => book.store_trouble(e),
            };
            return Err(book.fail(t).await);
        }
        Run::new(self, job, plan, book).go().await
    }

    /// The sign-ins of an account that were not accepted. Reads only the store.
    pub async fn sign_ins(
        &self,
        driver: &dyn Driver,
        target: &Target,
        account: &str,
    ) -> Result<SignInCount, StoreError> {
        let key = driver.account_key(target, account);
        self.gate(driver, "").count(&key).await
    }

    /// A person has unlocked the account at the target, or knows that its count is zero there.
    pub async fn clear_sign_ins(
        &self,
        driver: &dyn Driver,
        target: &Target,
        account: &str,
    ) -> Result<(), StoreError> {
        let key = driver.account_key(target, account);
        match self.gate(driver, "").clear(&key).await {
            Err(Stop::Store(e)) => Err(e),
            _ => Ok(()),
        }
    }

    /// Lists the accounts of a target with the rotation account. Counted like every sign-in.
    pub async fn discover(
        &self,
        driver: &dyn Driver,
        target: &Target,
        admin: &Login,
        admin_version: &str,
    ) -> Result<Vec<DiscoveredAccount>, DriverError> {
        self.gate(driver, admin_version)
            .discover(target, admin)
            .await
    }

    pub(crate) fn gate<'a>(&'a self, driver: &'a dyn Driver, admin_version: &'a str) -> Gate<'a> {
        Gate {
            engine: self,
            driver,
            admin_version,
        }
    }

    async fn load(&self, job: &Job) -> Result<StoredRotation, RotateError> {
        let scrub = scrubber(job, &StoredRotation::default());
        let stored = self.store.load(&job.secret_id).await;
        stored.map_err(|e| RotateError::Store(clean_store(e, &scrub)))
    }

    fn enter(&self, keys: Vec<String>) -> Result<Running, RotateError> {
        let mut set = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        if keys.iter().any(|k| set.contains(k)) {
            return Err(RotateError::Busy);
        }
        set.extend(keys.iter().cloned());
        Ok(Running {
            set: self.running.clone(),
            keys,
        })
    }

    /// Everything that can be decided without touching a target.
    fn plan(&self, job: &Job, stored: &StoredRotation) -> Result<Plan, Trouble> {
        let config = Trouble::config;
        let first = job
            .instances
            .first()
            .ok_or_else(|| config("the target has no instance"))?;
        for target in &job.instances {
            job.driver.check_target(target)?;
        }
        let caps = job.driver.capabilities();
        if job.instances.len() > 1 && !caps.multi_instance {
            return Err(config("this driver takes one instance per target"));
        }
        if job.admin.is_some() && !caps.admin_change || job.admin.is_none() && !caps.own_change {
            return Err(config("this driver cannot change a password in this way"));
        }
        if job.repair && job.admin.is_none() {
            return Err(config("a repair needs a rotation account"));
        }
        let fields = stored
            .current
            .as_ref()
            .ok_or_else(|| config("the secret has no current value"))?;
        let current = fields.login()?;

        let (run_id, new) = if let Some(pending) = &stored.pending {
            // Finish what was started, also when the settings changed since then.
            (stored.run.run_id.clone(), pending.login()?)
        } else {
            let account = match job.strategy {
                RotationStrategy::SingleUser => current.username.as_str(),
                RotationStrategy::AlternatingUsers => fields
                    .alternate_username()
                    .ok_or_else(|| config("the secret has no field alternate_username"))?,
            };
            let password = password::generate(&caps.rules, job.password_length, account)?;
            let id = uuid::Uuid::now_v7().to_string();
            (id, Login::new(account, password))
        };
        // Also for a stored value: the document may have changed since.
        fields.with_login(&new)?;
        let in_use = new.username == current.username;
        let same =
            |a: &str, b: &str| job.driver.account_key(first, a) == job.driver.account_key(first, b);
        if !in_use {
            if same(&new.username, &current.username) {
                return Err(config("both user names mean the same account"));
            }
            if fields.alternate_username() != Some(new.username.as_str()) {
                return Err(config(
                    "the stored new value belongs to an account that is no longer in this secret",
                ));
            }
        }
        let mut accounts = vec![current.username.as_str(), new.username.as_str()];
        accounts.extend(fields.alternate_username());
        if let Some(admin) = &job.admin
            && accounts.iter().any(|a| same(a, &admin.username))
        {
            return Err(config(
                "the rotation account is the account that is changed; use a separate one or none",
            ));
        }
        let mut keys: Vec<_> = job
            .instances
            .iter()
            .flat_map(|t| accounts.iter().map(|a| job.driver.account_key(t, a)))
            .collect();
        keys.sort_unstable();
        keys.dedup();

        let same_user = |f: &SecretFields| f.login().ok().filter(|l| l.username == new.username);
        let old = if in_use {
            Some(current.clone())
        } else {
            stored.previous.as_ref().and_then(same_user)
        };
        if job.admin.is_none() && old.is_none() {
            return Err(config(
                "no working password of the second user is known: a rotation account is needed",
            ));
        }
        let retained = stored
            .retained
            .iter()
            .rev()
            .filter_map(|r| Some((r.id.clone(), same_user(&r.fields)?)))
            .collect();
        Ok(Plan {
            run_id,
            new,
            old,
            retained,
            current,
            fresh: stored.pending.is_none(),
            in_use,
            keys,
        })
    }
}

/// The text of a store can come from a database driver and hold anything.
fn clean_store(e: StoreError, scrub: &Scrubber) -> StoreError {
    match e {
        StoreError::Unavailable(text) => StoreError::Unavailable(scrub.clean(&text)),
        other => other,
    }
}

fn scrubber(job: &Job, stored: &StoredRotation) -> Scrubber {
    let stages: Vec<_> = [&stored.current, &stored.pending, &stored.previous]
        .into_iter()
        .flatten()
        .chain(stored.retained.iter().map(|r| &r.fields))
        .collect();
    let logins: Vec<_> = stages.iter().filter_map(|f| f.login().ok()).collect();
    Scrubber::new(
        stages
            .iter()
            .flat_map(|f| f.sensitive())
            .chain(logins.iter().chain(&job.admin).map(|l| &l.password)),
    )
}

pub(crate) fn now_ms() -> TimeMs {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
