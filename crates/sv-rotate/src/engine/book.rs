//! The stored side of a run: saves every step, sees whether a save arrived, and decides what
//! happens to the values when a run fails.
use super::{Engine, Failure, Job, Plan, RotateError, Trouble, clean_store, scrubber};
use crate::scrub::Scrubber;
use crate::secret::{Login, SecretFields};
use crate::store::{Held, RunRecord, StageChange, StoreError, StoredRotation};
use sv_types::{RotationInstanceState as Phase, RotationState};

/// More edits by people than this while one step is saved: something is wrong.
const MAX_EDITS: usize = 20;

pub(super) enum Step<'a> {
    /// Saves what was seen.
    Note,
    /// Must be stored before a target is touched. Fails when the login in the secret changed.
    Before,
    Put(&'a Login),
    Promote(&'a Login),
    Abandon,
    Retain,
}

pub(super) struct Book<'a> {
    engine: &'a Engine,
    job: &'a Job,
    pub scrub: Scrubber,
    pub record: RunRecord,
    /// Someone edited the secret since the last run.
    pub edited: bool,
    /// The store failed and has saved nothing since then.
    pub store_error: Option<StoreError>,
    revision: u64,
    /// Call and number of the record that is stored now.
    saved: (String, u64),
    current: Option<SecretFields>,
    pending: Option<SecretFields>,
    retained: Vec<String>,
    /// The login or the second user in the secret changed during this run.
    moved: bool,
    /// Number of the last save; no other save of this run has the same one.
    number: u64,
    /// Saves without an answer. They can have arrived.
    unsure: Vec<Unsure>,
    /// The promotion got no answer, and it has arrived.
    pub promoted_late: bool,
}

#[derive(Clone)]
struct Unsure {
    number: u64,
    pending: Option<SecretFields>,
    promotes: bool,
}

type Who = (Option<Login>, Option<String>);
fn who(fields: &Option<SecretFields>) -> Who {
    fields.as_ref().map_or((None, None), |f| {
        (f.login().ok(), f.alternate_username().map(str::to_owned))
    })
}

impl<'a> Book<'a> {
    pub fn new(engine: &'a Engine, job: &'a Job, stored: &StoredRotation) -> Self {
        let mut record = stored.run.clone();
        let saved = (record.attempt.clone(), record.seq);
        record.attempt = uuid::Uuid::now_v7().to_string();
        record.last_attempt = Some(engine.now());
        let edited = stored.run.revision != stored.revision;
        if edited {
            record.value_version = stored.revision;
        }
        Self {
            engine,
            job,
            scrub: scrubber(job, stored),
            edited,
            record,
            store_error: None,
            revision: stored.revision,
            number: saved.1,
            unsure: Vec::new(),
            promoted_late: false,
            saved,
            current: stored.current.clone(),
            pending: stored.pending.clone(),
            retained: stored.retained.iter().map(|r| r.id.clone()).collect(),
            moved: false,
        }
    }

    pub fn use_plan(&mut self, plan: &Plan) {
        let extra = plan.retained.iter().map(|r| &r.1.password);
        let extra = extra.chain(plan.old.iter().chain([&plan.new]).map(|l| &l.password));
        // Added to what the scrubber hides already: the previous value may still be in a message.
        self.scrub = std::mem::take(&mut self.scrub).with(extra);
    }

    pub fn store_trouble(&mut self, e: StoreError) -> Trouble {
        let e = clean_store(e, &self.scrub);
        let t = Trouble::new("store", e.to_string());
        self.store_error.get_or_insert(e);
        t
    }

    /// Saves the record together with a change of the stages. A store that is not available for a
    /// moment is asked again, and edits by people are taken over.
    pub async fn commit(&mut self, step: Step<'_>) -> Result<(), Trouble> {
        let store = self.engine.store.clone();
        let id = &self.job.secret_id;
        self.record.updated_at = self.engine.now();
        self.number += 1;
        self.record.seq = self.number;
        let mine = (self.record.attempt.clone(), self.record.seq);
        let mut waits = self.engine.store_waits.iter();
        let mut edits = 0;
        loop {
            self.record.revision = self.revision + 1;
            let change = self.change(&step)?;
            let pending = match &change {
                StageChange::Keep => self.pending.clone(),
                StageChange::PutPending(new) => Some(new.clone()),
                _ => None,
            };
            let result = store.commit(id, self.revision, &self.record, change).await;
            let error = match result {
                Ok(revision) => {
                    self.revision = revision;
                    self.pending = pending;
                    self.saved = mine;
                    self.store_error = None;
                    return Ok(());
                }
                Err(e) => e,
            };
            match (&error, waits.as_slice().first()) {
                (StoreError::Conflict, _) if edits < MAX_EDITS => edits += 1,
                (StoreError::Unavailable(_), Some(wait)) => {
                    waits.next();
                    tokio::time::sleep(*wait).await;
                }
                _ => {
                    self.unsure.push(Unsure {
                        number: mine.1,
                        pending,
                        promotes: matches!(step, Step::Promote(_)),
                    });
                    return Err(self.store_trouble(error));
                }
            }
            let now = match store.load(id).await {
                Ok(now) => now,
                Err(StoreError::Unavailable(_)) => continue,
                Err(e) => return Err(self.store_trouble(e)),
            };
            let found = (now.run.attempt, now.run.seq);
            let arrived = found == mine;
            // An earlier save of this run that got no answer.
            let same = |u: &&Unsure| found.0 == mine.0 && found.1 == u.number;
            let late = self.unsure.iter().find(same).cloned();
            let expected = match &late {
                _ if arrived => &pending,
                Some(late) => &late.pending,
                None => &self.pending,
            };
            let ours = arrived || late.is_some() || found == self.saved;
            if !ours || who(&now.pending).0 != who(expected).0 {
                // Another run took over.
                return Err(self.store_trouble(StoreError::Conflict));
            }
            let promoted = matches!(step, Step::Promote(_)) && arrived
                || late.as_ref().is_some_and(|l| l.promotes);
            self.moved |= !promoted && who(&now.current) != who(&self.current);
            self.revision = now.revision;
            self.current = now.current;
            if arrived {
                self.pending = pending;
                self.saved = mine;
                self.store_error = None;
                return Ok(());
            }
            if let Some(late) = late {
                self.pending = late.pending;
                self.saved = found;
                if late.promotes {
                    // The run has succeeded and its record is saved. Nothing else is written.
                    self.promoted_late = true;
                    self.store_error = None;
                    return Ok(());
                }
            }
        }
    }

    fn change(&self, step: &Step<'_>) -> Result<StageChange, Trouble> {
        if self.moved && matches!(step, Step::Before | Step::Put(_) | Step::Promote(_)) {
            return Err(Trouble::new(
                "changed_meanwhile",
                "the login in the secret was changed during the rotation",
            ));
        }
        // The document as it is now, with nothing but the login changed.
        let document = |login: &Login| {
            let fields = self.current.as_ref();
            let fields =
                fields.ok_or_else(|| Trouble::config("the secret has no current value"))?;
            fields.with_login(login).map_err(Trouble::from)
        };
        Ok(match step {
            Step::Note | Step::Before => StageChange::Keep,
            Step::Put(login) => StageChange::PutPending(document(login)?),
            Step::Promote(login) => StageChange::Promote(document(login)?),
            Step::Abandon => StageChange::AbandonPending,
            Step::Retain => StageChange::RetainPending {
                id: self.record.run_id.clone(),
                dead: self
                    .retained
                    .iter()
                    .filter(|id| !self.may_live(id))
                    .cloned()
                    .collect(),
            },
        })
    }

    /// An instance has this value, may have it, or may still get it.
    fn may_live(&self, id: &str) -> bool {
        self.record.memos.iter().any(|m| {
            m.held == Held::Unknown
                || matches!(&m.held, Held::New(v) if v == id)
                || m.doubt.iter().any(|v| v == id)
        })
    }

    /// Instances that have or may have a value which is not in force.
    fn astray(&self) -> Vec<&str> {
        let memos = self.record.memos.iter();
        memos
            .filter(|m| {
                // A change of an earlier call without an answer: only a sign-in now shows whether
                // it has arrived since.
                let late = m
                    .sent
                    .as_ref()
                    .is_some_and(|s| !s.answered && !s.settled && s.attempt != self.record.attempt);
                late || matches!(m.held, Held::New(_) | Held::Unknown)
            })
            .map(|m| m.instance.as_str())
            .collect()
    }

    pub fn failure(&self, trouble: &Trouble) -> Failure {
        let astray = self.astray();
        let mut message = self.scrub.clean(&trouble.message);
        if !astray.is_empty() {
            let list = self.scrub.clean(&astray.join(", "));
            message.push_str("; a value that is not in force is or may be live on ");
            message.push_str(&list);
        }
        Failure {
            code: trouble.code.clone(),
            message,
            critical: trouble.critical || !astray.is_empty(),
            pending_kept: self.pending.is_some(),
            instances: self.record.instances.clone(),
            store_error: self.store_error.as_ref().map(ToString::to_string),
        }
    }

    /// Records a failed run and keeps every value that may be live. The failure reaches the caller
    /// also when it cannot be recorded.
    pub async fn fail(&mut self, trouble: Trouble) -> RotateError {
        let mut failure = self.failure(&trouble);
        self.record.state = RotationState::Failed;
        self.record.failures = self.record.failures.saturating_add(1);
        // The code only: the page says it, and a message of a server may name an address.
        self.record.last_error = Some(failure.code.clone());
        let step = match trouble.refused && self.pending.is_some() {
            false => Step::Note,
            true if self.may_live(&self.record.run_id) => Step::Retain,
            true => Step::Abandon,
        };
        // An error is kept in store_error.
        self.commit(step).await.ok();
        failure.pending_kept = self.pending.is_some();
        failure.store_error = self.store_error.as_ref().map(ToString::to_string);
        if let (Some(e), "store", false) =
            (&self.store_error, trouble.code.as_str(), failure.critical)
        {
            return RotateError::Store(e.clone());
        }
        if !self.promoted_late {
            tracing::warn!(secret = %self.job.secret_id, code = %failure.code, critical = failure.critical, "rotation failed");
        }
        RotateError::Failed(Box::new(failure))
    }

    pub fn mark(&mut self, at: usize, state: Phase, message: Option<&str>) {
        let message = message.map(|m| self.scrub.clean(m));
        let now = self.engine.now();
        if let Some(i) = self.record.instances.get_mut(at) {
            i.state = state;
            i.message = message;
            i.updated_at = now;
        }
    }
}
