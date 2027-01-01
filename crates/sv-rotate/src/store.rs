//! Storage as the rotation needs it. The server implements it over sv-core.
use crate::secret::SecretFields;
use crate::signin::{Answer, SignInStep, SignIns};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use sv_types::{RotationInstance, RotationState, TimeMs};

/// Which stored value: the id of the run that made it, or `None` for the old one, the value
/// that was in force when the run started.
pub type ValueId = Option<String>;

/// What the last look at an instance has shown about the account that is changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Held {
    /// Never seen.
    #[default]
    Unseen,
    /// The old value works there.
    Old,
    /// A value of the rotation is there: accepted by the target or proved by a sign-in.
    New(String),
    /// A change was sent and nobody knows what is there.
    Unknown,
}

/// The last change that was sent to an instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sent {
    pub change_id: String,
    pub value: ValueId,
    pub at: TimeMs,
    /// The target said yes or no. Without an answer the statement may still arrive.
    pub answered: bool,
    /// The call of the engine that sent it.
    pub attempt: String,
    /// A later call waited long enough and saw which value works.
    pub settled: bool,
}

/// What the engine knows about one instance. Holds no secret value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InstanceMemo {
    pub instance: String,
    pub held: Held,
    pub sent: Option<Sent>,
    /// Values that were sent and once got no answer. Kept until another value is promoted.
    pub doubt: Vec<String>,
    /// Values refused since the last accepted sign-in, the latest last. They are tried after all
    /// others, the longest refused one first, so that no value is left out for ever.
    pub rejected: Vec<ValueId>,
}

/// State of the running or last rotation of one secret. Holds no secret value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RunRecord {
    /// Also the id of the new value.
    pub run_id: String,
    pub state: RotationState,
    pub started_at: TimeMs,
    pub updated_at: TimeMs,
    pub last_attempt: Option<TimeMs>,
    pub last_success: Option<TimeMs>,
    /// Failed runs in a row.
    pub failures: u32,
    /// A reason code, never a sentence.
    pub last_error: Option<String>,
    pub instances: Vec<RotationInstance>,
    /// Which call of the engine writes this record, and its running number: so a call sees that
    /// its own commit has arrived although the answer was lost, and that another one took over.
    pub attempt: String,
    pub seq: u64,
    /// The revision this commit makes. A higher one means that someone edited the secret since.
    pub revision: u64,
    pub memos: Vec<InstanceMemo>,
    /// Names the stored login in the count of sign-ins: the revision with the last edit by a person.
    pub value_version: u64,
}
impl Default for RunRecord {
    fn default() -> Self {
        Self {
            run_id: String::new(),
            state: RotationState::Idle,
            started_at: 0,
            updated_at: 0,
            last_attempt: None,
            last_success: None,
            failures: 0,
            last_error: None,
            instances: Vec::new(),
            attempt: String::new(),
            seq: 0,
            revision: 0,
            memos: Vec::new(),
            value_version: 0,
        }
    }
}

/// A value that lost its stage and may still be live on a target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retained {
    /// The run that made it.
    pub id: String,
    pub fields: SecretFields,
}

/// Everything the store knows about one secret under rotation.
#[derive(Debug, Clone, Default)]
pub struct StoredRotation {
    /// Goes up by one on every change of the record or of a stage, also changes made by people.
    pub revision: u64,
    pub run: RunRecord,
    /// AWSCURRENT
    pub current: Option<SecretFields>,
    /// AWSPENDING
    pub pending: Option<SecretFields>,
    /// AWSPREVIOUS
    pub previous: Option<SecretFields>,
    /// Oldest first.
    pub retained: Vec<Retained>,
}

#[derive(Debug, Clone)]
pub enum StageChange {
    Keep,
    PutPending(SecretFields),
    /// This document becomes current and pending ends: the document as it is now with the login of
    /// pending. Current becomes previous. The former previous and all retained values go to the
    /// version history and MUST stay readable there.
    Promote(SecretFields),
    /// No target has the value: pending goes to the version history.
    AbandonPending,
    /// A target may have the value: pending joins the retained values under this id. The listed
    /// ones are proved dead and go to the version history.
    RetainPending {
        id: String,
        dead: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("the secret does not exist")]
    NotFound,
    #[error("the secret was changed by someone else")]
    Conflict,
    #[error("another secret already changes this account")]
    Taken,
    #[error("the store is not available: {0}")]
    Unavailable(String),
}

/// Contract: `commit` is atomic and durable when it returns, writes the record and the stages in
/// one transaction, raises the revision by one, and gives `Conflict` when `expected_revision` is
/// not the stored revision. A value that loses its stage stays readable in the version history.
#[async_trait]
pub trait RotationStore: Send + Sync {
    async fn load(&self, secret_id: &str) -> Result<StoredRotation, StoreError>;
    async fn commit(
        &self,
        secret_id: &str,
        expected_revision: u64,
        run: &RunRecord,
        change: StageChange,
    ) -> Result<u64, StoreError>;
    /// Makes this secret the only one that may change these accounts, durably and atomically, in
    /// place of its former list. Changes nothing and gives `Taken` when another secret has one of
    /// them. The server ends the claim when rotation is switched off or the secret is deleted.
    async fn claim(&self, secret_id: &str, accounts: &[String]) -> Result<(), StoreError>;
    /// Reads the record of this account (an empty one when there is none), calls
    /// `SignIns::apply`, saves the record and gives the answer: durably, in one transaction that no
    /// other call for the same account can come between. Two calls at the same time must never both
    /// see the count from before the other one.
    async fn sign_in(
        &self,
        account: &str,
        step: &SignInStep,
        now: TimeMs,
    ) -> Result<Answer, StoreError>;
    async fn sign_ins(&self, account: &str) -> Result<SignIns, StoreError>;
}

#[derive(Debug, Clone, Default)]
struct Entry {
    stored: StoredRotation,
    history: Vec<SecretFields>,
}

/// For tests and as the reference for the contract.
#[derive(Default)]
pub struct MemoryStore(
    Mutex<HashMap<String, Entry>>,
    Mutex<HashMap<String, String>>,
    Mutex<HashMap<String, SignIns>>,
);

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Sets the current value, as a person would.
    pub fn put_current(&self, secret_id: &str, value: SecretFields) {
        let mut map = self.lock();
        let entry = map.entry(secret_id.to_owned()).or_default();
        if let Some(old) = entry.stored.current.replace(value) {
            entry.history.push(old);
        }
        entry.stored.revision += 1;
    }
    pub fn put_previous(&self, secret_id: &str, value: SecretFields) {
        let mut map = self.lock();
        let entry = map.entry(secret_id.to_owned()).or_default();
        entry.stored.previous = Some(value);
        entry.stored.revision += 1;
    }
    /// Ends the claims of a secret, as switching rotation off does.
    pub fn release(&self, secret_id: &str) {
        self.owners().retain(|_, owner| owner != secret_id);
    }
    fn owners(&self) -> MutexGuard<'_, HashMap<String, String>> {
        self.1.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Versions without a stage.
    pub fn history(&self, secret_id: &str) -> Vec<SecretFields> {
        self.lock()
            .get(secret_id)
            .map(|e| e.history.clone())
            .unwrap_or_default()
    }
}

/// Applies a stage change; for implementations that keep a `StoredRotation` as a whole.
/// Returns the values that lost their stage and go to the history.
pub fn apply(stored: &mut StoredRotation, change: StageChange) -> Vec<SecretFields> {
    let mut out = Vec::new();
    match change {
        StageChange::Keep => {}
        StageChange::PutPending(value) => out.extend(stored.pending.replace(value)),
        StageChange::Promote(value) => {
            out.extend(stored.pending.take());
            out.extend(stored.retained.drain(..).map(|r| r.fields));
            let old = stored.current.replace(value);
            out.extend(std::mem::replace(&mut stored.previous, old));
        }
        StageChange::AbandonPending => out.extend(stored.pending.take()),
        StageChange::RetainPending { id, dead } => {
            let all = std::mem::take(&mut stored.retained);
            let (gone, keep): (Vec<_>, Vec<_>) =
                all.into_iter().partition(|r| dead.contains(&r.id));
            out.extend(gone.into_iter().map(|r| r.fields));
            stored.retained = keep;
            if let Some(fields) = stored.pending.take() {
                stored.retained.push(Retained { id, fields });
            }
        }
    }
    out
}

#[async_trait]
impl RotationStore for MemoryStore {
    async fn load(&self, secret_id: &str) -> Result<StoredRotation, StoreError> {
        self.lock()
            .get(secret_id)
            .map(|e| e.stored.clone())
            .ok_or(StoreError::NotFound)
    }
    async fn commit(
        &self,
        secret_id: &str,
        expected_revision: u64,
        run: &RunRecord,
        change: StageChange,
    ) -> Result<u64, StoreError> {
        let mut map = self.lock();
        let entry = map.get_mut(secret_id).ok_or(StoreError::NotFound)?;
        if entry.stored.revision != expected_revision {
            return Err(StoreError::Conflict);
        }
        let gone = apply(&mut entry.stored, change);
        entry.history.extend(gone);
        entry.stored.run = run.clone();
        entry.stored.revision += 1;
        Ok(entry.stored.revision)
    }
    async fn claim(&self, secret_id: &str, accounts: &[String]) -> Result<(), StoreError> {
        let mut owners = self.owners();
        if accounts
            .iter()
            .any(|a| owners.get(a).is_some_and(|o| o != secret_id))
        {
            return Err(StoreError::Taken);
        }
        owners.retain(|_, owner| owner != secret_id);
        owners.extend(accounts.iter().map(|a| (a.clone(), secret_id.to_owned())));
        Ok(())
    }
    async fn sign_in(
        &self,
        account: &str,
        step: &SignInStep,
        now: TimeMs,
    ) -> Result<Answer, StoreError> {
        let mut all = self.2.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(all.entry(account.to_owned()).or_default().apply(step, now))
    }
    async fn sign_ins(&self, account: &str) -> Result<SignIns, StoreError> {
        let all = self.2.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(all.get(account).cloned().unwrap_or_default())
    }
}
