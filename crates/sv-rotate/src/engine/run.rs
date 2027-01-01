//! One run: look at every instance, change one after the other, prove, promote or put back.
use super::book::{Book, Step};
use super::{Engine, Job, Plan, RotateError, RunReport, Trouble};
use crate::driver::{
    Access, Certainty, Change, DriverError, TestOutcome, blocking, empty_precheck,
};
use crate::secret::Login;
use crate::signin::{Gate, Limit, Stop, Ticket, With};
use crate::store::{Held, InstanceMemo, Sent, ValueId};
use std::time::Duration;
use sv_types::{
    RotationInstance, RotationInstanceState as Phase, RotationPrecheck, RotationState, TimeMs,
};

/// Codes about the rotation account, not about the account that is changed.
const ADMIN_REFUSED: &str = "rotation_account_refused";
const ADMIN_STOPPED: &str = "rotation_account_stopped";
const NEITHER: &str = "no stored password works: check the account now, all values are kept";

/// The answer to a few sign-ins at one instance.
enum Seen {
    /// This value works.
    Value(ValueId),
    /// Every value that was asked for is refused.
    Rejected,
    /// No more sign-ins are allowed, and no value was accepted.
    Limit(DriverError),
    /// The store did not take the reservation, so there was no sign-in.
    Store(String),
    /// No value of this account is known.
    Nothing,
    Blocked(String),
    Unreachable(String),
}

pub(super) struct Run<'a> {
    engine: &'a Engine,
    job: &'a Job,
    plan: Plan,
    book: Book<'a>,
    here: Vec<Here>,
    gate: Gate<'a>,
    /// A person has looked at the accounts: values that were refused may be tried again.
    forget: bool,
}

/// What this run has done and seen at one instance. Never comes from a stored state.
#[derive(Default)]
struct Here {
    /// The value that worked before the change.
    found: Option<ValueId>,
    /// A sign-in with the new value was accepted.
    proved: bool,
}

fn held(id: &ValueId) -> Held {
    id.clone().map_or(Held::Old, Held::New)
}

impl<'a> Run<'a> {
    pub fn new(engine: &'a Engine, job: &'a Job, plan: Plan, mut book: Book<'a>) -> Self {
        book.use_plan(&plan);
        let here = job.instances.iter().map(|_| Here::default()).collect();
        let mut run = Self {
            gate: engine.gate(job.driver.as_ref(), &job.admin_version),
            forget: book.edited || job.repair || job.force,
            engine,
            job,
            plan,
            book,
            here,
        };
        run.align_instances();
        run
    }

    pub async fn go(mut self) -> Result<RunReport, RotateError> {
        if let Err(trouble) = self.steps().await {
            let error = self.book.fail(trouble).await;
            if !self.book.promoted_late {
                return Err(error);
            }
        }
        Ok(RunReport {
            account: self.plan.new.username.clone(),
            finished_at: self.book.record.updated_at,
            instances: self.book.record.instances,
        })
    }

    async fn steps(&mut self) -> Result<(), Trouble> {
        self.overlap_is_over()?;
        // From here on another run sees that this one has taken over.
        self.book.commit(Step::Before).await?;
        if self.job.force {
            for key in &self.plan.keys {
                if let Err(Stop::Store(e)) = self.gate.clear(key).await {
                    return Err(self.book.store_trouble(e));
                }
            }
        }
        for key in &self.plan.keys {
            if let Err(e) = self.gate.quiet(key).await {
                return Err(self.book.store_trouble(e));
            }
        }
        self.wait_for_late_changes().await;
        self.look().await?;
        self.rights().await?;

        // The new value is durable before any target is touched.
        self.book.record.state = RotationState::Pending;
        let new = self.plan.new.clone();
        if self.plan.fresh {
            self.book.record.run_id = self.plan.run_id.clone();
            self.book.record.started_at = self.engine.now();
            self.book.commit(Step::Put(&new)).await?;
        } else {
            self.book.commit(Step::Before).await?;
        }
        for at in 0..self.here.len() {
            if self.here[at].proved {
                continue;
            }
            if let Err(trouble) = self.change(at).await {
                self.put_back(at).await;
                return Err(trouble);
            }
        }
        if !self.here.iter().all(|h| h.proved) {
            return Err(Trouble::new("not_proven", "an instance is not proved"));
        }
        self.book.record.state = RotationState::Tested;
        self.book.commit(Step::Note).await?;
        self.promote(&new).await
    }

    async fn promote(&mut self, new: &Login) -> Result<(), Trouble> {
        let before = self.book.record.clone();
        let record = &mut self.book.record;
        record.state = RotationState::Finished;
        record.last_success = Some(self.engine.now());
        record.failures = 0;
        record.last_error = None;
        record.memos.clear();
        let result = self.book.commit(Step::Promote(new)).await;
        if result.is_err() {
            // Nothing is promoted: what is known about the instances counts on.
            let record = &mut self.book.record;
            record.memos = before.memos;
            record.last_success = before.last_success;
            record.failures = before.failures;
        }
        result
    }

    /// One line and one memo per instance of the job, then the instances that are no longer in the
    /// target and may still have a value of a rotation.
    fn align_instances(&mut self) {
        let record = &mut self.book.record;
        let now = self.engine.now();
        let mut memos = std::mem::take(&mut record.memos);
        let lines = std::mem::take(&mut record.instances);
        let line = |instance: &str, state, message: Option<&str>| {
            let known = lines.iter().find(|l| l.instance == instance);
            RotationInstance {
                instance: instance.to_owned(),
                state,
                message: message
                    .map(str::to_owned)
                    .or(known.and_then(|l| l.message.clone())),
                updated_at: known.map_or(now, |l| l.updated_at),
            }
        };
        for target in &self.job.instances {
            let known = memos.iter().position(|m| m.instance == target.instance);
            let mut memo = known.map(|i| memos.remove(i)).unwrap_or_default();
            memo.instance = target.instance.clone();
            let state = match memo.held {
                Held::Unseen | Held::Old => Phase::Waiting,
                Held::New(_) => Phase::Set,
                Held::Unknown => Phase::Unknown,
            };
            record.instances.push(line(&target.instance, state, None));
            record.memos.push(memo);
        }
        for memo in memos {
            if matches!(memo.held, Held::New(_) | Held::Unknown) {
                let message = "no longer in the target; it may have a value of a rotation";
                record
                    .instances
                    .push(line(&memo.instance, Phase::Unknown, Some(message)));
                record.memos.push(memo);
            }
        }
    }

    /// Applications that still use the former account must have changed over before its password
    /// changes.
    fn overlap_is_over(&self) -> Result<(), Trouble> {
        if self.plan.in_use || !self.plan.fresh || self.job.force {
            return Ok(());
        }
        let overlap = TimeMs::try_from(self.job.overlap.as_millis()).unwrap_or(TimeMs::MAX);
        let last = self.book.record.last_success.map(|t| self.engine.now() - t);
        if last.is_some_and(|ago| (0..overlap).contains(&ago)) {
            return Err(Trouble::new(
                "too_recent",
                "the last rotation is too recent: applications may still use the second user",
            ));
        }
        Ok(())
    }

    /// A change without an answer may still arrive. After this wait a sign-in shows the truth.
    async fn wait_for_late_changes(&self) {
        let settle = TimeMs::try_from(self.engine.settle.as_millis()).unwrap_or(TimeMs::MAX);
        let now = self.engine.now();
        let left = self.book.record.memos[..self.here.len()]
            .iter()
            .filter_map(|m| m.sent.as_ref().filter(|s| !s.answered))
            .map(|s| settle.saturating_sub((now - s.at).max(0)).max(0))
            .max()
            .unwrap_or(0);
        if left > 0 {
            tokio::time::sleep(Duration::from_millis(left.unsigned_abs())).await;
        }
    }

    /// The name of a value in the count of sign-ins. It changes when a person saves the secret.
    fn name(&self, id: &ValueId) -> String {
        let version = self.book.record.value_version;
        id.clone().unwrap_or_else(|| format!("saved {version}"))
    }

    /// Why there was no sign-in.
    fn stopped(&mut self, stop: Stop) -> (&'static str, String) {
        match stop {
            Stop::Limit(e) => (e.code, e.message),
            Stop::Store(e) => ("store", self.book.store_trouble(e).message),
        }
    }

    /// One sign-in, repeated once when it got no answer.
    async fn sign_in(
        &self,
        at: usize,
        login: &Login,
        with: With<'_>,
        ticket: Option<Ticket>,
    ) -> Result<TestOutcome, Stop> {
        let target = &self.job.instances[at];
        let first = match ticket {
            Some(t) => self.gate.test_with(t, target, login, with).await?,
            None => self.gate.test(target, login, with).await?,
        };
        if !matches!(first, TestOutcome::Unreachable(_)) {
            return Ok(first);
        }
        tokio::time::sleep(self.engine.probe_wait).await;
        // When a second one is not allowed the first answer stands.
        let second = self.gate.test(target, login, with).await;
        Ok(second.unwrap_or(first))
    }

    /// Signs in with these values in this order until one is accepted. A refusal is followed by
    /// the next value at once: a good sign-in resets the counter of the target.
    async fn see(
        &mut self,
        at: usize,
        order: &[ValueId],
        limit: Limit,
        mut ticket: Option<Ticket>,
    ) -> Seen {
        let seen = self.try_values(at, order, limit, &mut ticket).await;
        if let Some(unused) = ticket {
            self.gate.release(unused).await;
        }
        seen
    }

    async fn try_values(
        &mut self,
        at: usize,
        order: &[ValueId],
        limit: Limit,
        ticket: &mut Option<Ticket>,
    ) -> Seen {
        let mut seen = Seen::Nothing;
        for id in order {
            let Some(login) = self.plan.login(id).cloned() else {
                continue;
            };
            let name = self.name(id);
            let with = With::of(&name, limit);
            let outcome = match self.sign_in(at, &login, with, ticket.take()).await {
                Ok(outcome) => outcome,
                Err(Stop::Limit(e)) => return Seen::Limit(e),
                Err(stop) => return Seen::Store(self.stopped(stop).1),
            };
            let attempt = self.book.record.attempt.clone();
            let memo = &mut self.book.record.memos[at];
            match outcome {
                TestOutcome::Accepted => {
                    if let Some(sent) = &mut memo.sent {
                        sent.settled |= sent.attempt != attempt;
                    }
                    memo.rejected.clear();
                    memo.held = held(id);
                    self.here[at].proved = *id == self.plan.new_id();
                    return Seen::Value(id.clone());
                }
                TestOutcome::Rejected => {
                    memo.rejected.retain(|v| v != id);
                    memo.rejected.push(id.clone());
                    seen = Seen::Rejected;
                }
                TestOutcome::Blocked(m) => return Seen::Blocked(m),
                TestOutcome::Unreachable(m) => return Seen::Unreachable(m),
            }
        }
        seen
    }

    /// The values to try at an instance: first what is most likely there, last what was refused
    /// there in the run before.
    fn order(&self, at: usize) -> Vec<ValueId> {
        let memo = &self.book.record.memos[at];
        let new = self.plan.new_id();
        let mut all = Vec::new();
        match (&memo.held, &memo.sent) {
            (Held::Unknown, Some(sent)) => all.push(sent.value.clone()),
            (Held::New(id), _) => all.push(Some(id.clone())),
            _ => all.push(None),
        }
        // A change without an answer may have arrived since the last look.
        all.extend(
            memo.sent
                .iter()
                .filter(|s| !s.answered)
                .map(|s| s.value.clone()),
        );
        all.push(None);
        all.extend(self.plan.retained.iter().map(|r| Some(r.0.clone())));
        if !self.plan.fresh {
            all.push(new);
        }
        let mut order: Vec<ValueId> = Vec::new();
        for id in all {
            if !order.contains(&id) && self.plan.login(&id).is_some() {
                order.push(id);
            }
        }
        if self.plan.old.is_none() {
            // The password of a new second user is not known. Only what was sent here can be live,
            // and one refusal is enough, because the next change does not need the old value.
            order.retain(|id| {
                let sent = memo.sent.as_ref().is_some_and(|s| s.value == *id);
                let here =
                    held(id) == memo.held || memo.doubt.iter().any(|d| Some(d) == id.as_ref());
                (sent || here) && (self.forget || !memo.rejected.contains(id))
            });
        }
        order.sort_by_key(|id| memo.rejected.iter().position(|r| r == id));
        order
    }

    /// Finds the value that works on every instance; changes nothing. The first instance that
    /// gives no clear answer stops the run.
    async fn look(&mut self) -> Result<(), Trouble> {
        for at in 0..self.here.len() {
            if let Err((code, message)) = self.look_at(at).await {
                let critical = matches!(code, "password_rejected" | "sign_in_limit");
                self.book.mark(at, self.phase(at), Some(&message));
                return Err(self
                    .at_instance(at, code, &message)
                    .critical(critical && self.plan.in_use));
            }
            let state = if self.here[at].proved {
                Phase::Tested
            } else {
                Phase::Waiting
            };
            self.book.mark(at, state, None);
        }
        Ok(())
    }

    fn phase(&self, at: usize) -> Phase {
        self.book.record.instances[at].state
    }

    async fn look_at(&mut self, at: usize) -> Result<(), (&'static str, String)> {
        if !self.plan.in_use {
            self.look_in_use(at).await?;
        }
        // Without a value that works one sign-in is left for the proof.
        let may_miss = self.job.repair || self.plan.old.is_none();
        let limit = if may_miss { Limit::ONE } else { Limit::ACCOUNT };
        let order = self.order(at);
        match self.see(at, &order, limit, None).await {
            Seen::Value(id) => self.here[at].found = Some(id),
            // The first rotation of a second user. Its password is not in use and not known.
            Seen::Nothing => {}
            Seen::Rejected | Seen::Limit(_) if may_miss => {}
            Seen::Rejected => return Err(refused()),
            Seen::Limit(e) => return Err((e.code, e.message)),
            Seen::Store(m) => return Err(("store", m)),
            Seen::Blocked(m) => return Err(("account_blocked", m)),
            Seen::Unreachable(m) => return Err(("unreachable", m)),
        }
        Ok(())
    }

    /// Alternating users: the account that applications use must work before the other changes.
    async fn look_in_use(&mut self, at: usize) -> Result<(), (&'static str, String)> {
        let login = self.plan.current.clone();
        let name = self.name(&None);
        let with = With::of(&name, Limit::ACCOUNT);
        let outcome = match self.sign_in(at, &login, with, None).await {
            Ok(outcome) => outcome,
            Err(Stop::Limit(_)) if self.job.repair => return Ok(()),
            Err(stop) => return Err(self.stopped(stop)),
        };
        match outcome {
            TestOutcome::Accepted => {}
            TestOutcome::Rejected if self.job.repair => {}
            TestOutcome::Rejected => return Err(refused()),
            TestOutcome::Blocked(m) => return Err(("account_blocked", m)),
            TestOutcome::Unreachable(m) => return Err(("unreachable", m)),
        }
        Ok(())
    }

    /// Who may change this instance. An account signs in with the value that was accepted now.
    fn access(&self, at: usize) -> Option<(Login, bool)> {
        match &self.job.admin {
            Some(admin) => Some((admin.clone(), false)),
            None => {
                let id = self.here[at].found.as_ref()?;
                Some((self.plan.login(id)?.clone(), true))
            }
        }
    }

    async fn describe(&mut self, at: usize) -> RotationPrecheck {
        let target = &self.job.instances[at];
        let Some((login, own)) = self.access(at) else {
            let mut out = empty_precheck(target);
            out.problems.push(blocking("config", "no way to sign in"));
            return out;
        };
        let access = as_access(&login, own);
        let account = &self.plan.new.username;
        let name = self.name(self.here[at].found.as_ref().unwrap_or(&None));
        let own_with = With::of(&name, Limit::ACCOUNT);
        let seen = self.gate.describe(target, access, account, own_with).await;
        let mut out = match seen {
            Ok(seen) => seen,
            Err(stop) => {
                let (code, message) = self.stopped(stop);
                let mut out = empty_precheck(target);
                out.problems.push(blocking(code, message));
                return out;
            }
        };
        for p in &mut out.problems {
            if !own && p.code == "password_rejected" {
                p.code = ADMIN_REFUSED.to_owned();
            }
            // Without a sign-in of the account itself nothing else shows that it is locked.
            p.blocking |= p.code == "account_locked" && self.here[at].found.is_none();
        }
        let sessions = out.open_sessions.unwrap_or(0);
        if !self.plan.in_use && self.plan.fresh && !self.job.force && sessions > 0 {
            out.problems.push(blocking(
                "open_sessions",
                format!("the second user still has {sessions} open sessions; it is not idle"),
            ));
        }
        out
    }

    /// The rights and the account, on every instance that needs a change.
    async fn rights(&mut self) -> Result<(), Trouble> {
        for at in 0..self.here.len() {
            if self.here[at].proved {
                continue;
            }
            if self.here[at].found.is_none() {
                // No change without room for the sign-in that proves it.
                let new = self.plan.new.clone();
                let ticket = self.ticket(at, &self.plan.new_id(), &new).await?;
                self.gate.release(ticket).await;
            }
            let check = self.describe(at).await;
            for p in check.problems.iter().filter(|p| !p.blocking) {
                tracing::info!(instance = %check.instance, code = %p.code, "rotation pre-check notice");
            }
            if let Some(p) = check.problems.iter().find(|p| p.blocking) {
                self.book.mark(at, Phase::Waiting, Some(&p.message));
                return Err(self.at_instance(at, &p.code, &p.message));
            }
        }
        Ok(())
    }

    pub async fn precheck(mut self) -> Vec<RotationPrecheck> {
        let mut out = Vec::new();
        for at in 0..self.here.len() {
            let mut check = match self.look_at(at).await {
                Ok(()) if self.here[at].proved => empty_precheck(&self.job.instances[at]),
                Ok(()) => self.describe(at).await,
                Err((code, message)) => {
                    let mut check = empty_precheck(&self.job.instances[at]);
                    check.reachable = code != "unreachable";
                    check.problems.push(blocking(code, message));
                    check
                }
            };
            check.reachable |= self.here[at].proved;
            for p in &mut check.problems {
                p.message = self.book.scrub.clean(&p.message);
            }
            let version = check.server_version.take();
            check.server_version = version.map(|v| self.book.scrub.clean(&v));
            out.push(check);
        }
        out
    }

    fn at_instance(&self, at: usize, code: &str, message: &str) -> Trouble {
        let instance = &self.job.instances[at].instance;
        Trouble::new(code, format!("{instance}: {message}"))
    }

    /// The sign-in after a change, reserved before it.
    async fn ticket(
        &mut self,
        at: usize,
        value: &ValueId,
        login: &Login,
    ) -> Result<Ticket, Trouble> {
        let name = self.name(value);
        let with = With::of(&name, Limit::ACCOUNT);
        let target = &self.job.instances[at];
        match self.gate.ticket(target, login, with).await {
            Ok(ticket) => Ok(ticket),
            Err(stop) => {
                let (code, message) = self.stopped(stop);
                let nothing_works = self.plan.in_use && self.here[at].found.is_none();
                Err(self.at_instance(at, code, &message).critical(nothing_works))
            }
        }
    }

    /// Records a change, sends it and records the answer. Gives the reservation for the sign-in
    /// after it. An error means that nothing was sent.
    async fn send(
        &mut self,
        at: usize,
        value: &ValueId,
    ) -> Result<(Result<(), DriverError>, Ticket), Trouble> {
        let ready = self.access(at).zip(self.plan.login(value).cloned());
        let Some(((login, own), new)) = ready else {
            return Err(self.at_instance(at, "config", "no way to sign in for the change"));
        };
        let ticket = self.ticket(at, value, &new).await?;
        let before = self.book.record.memos[at].clone();
        let line = self.book.record.instances[at].clone();
        let change_id = match &before.sent {
            Some(s) if !s.answered && s.value == *value => s.change_id.clone(),
            _ => uuid::Uuid::now_v7().to_string(),
        };
        let mut memo = before.clone();
        memo.held = Held::Unknown;
        memo.doubt
            .extend(value.iter().filter(|v| !before.doubt.contains(v)).cloned());
        memo.sent = Some(Sent {
            change_id: change_id.clone(),
            value: value.clone(),
            at: self.engine.now(),
            answered: false,
            attempt: self.book.record.attempt.clone(),
            settled: false,
        });
        self.book.record.memos[at] = memo;
        self.book
            .mark(at, Phase::Unknown, Some("a change is being sent"));
        if let Err(trouble) = self.book.commit(Step::Before).await {
            self.book.record.memos[at] = before;
            self.book.record.instances[at] = line;
            self.gate.release(ticket).await;
            return Err(trouble);
        }
        let change = Change {
            access: as_access(&login, own),
            account: &new.username,
            new: &new.password,
            change_id: &change_id,
        };
        let target = &self.job.instances[at];
        let name = self.name(self.here[at].found.as_ref().unwrap_or(&None));
        let own_with = With::of(&name, Limit::ACCOUNT);
        let sent = match self.gate.set(target, change, own_with).await {
            Ok(sent) => sent,
            Err(stop) => {
                self.gate.release(ticket).await;
                self.book.record.memos[at] = before;
                self.book.record.instances[at] = line;
                let (code, message) = self.stopped(stop);
                // Without this record the next run waits for a change that was never sent.
                self.book.commit(Step::Note).await.ok();
                return Err(self.at_instance(at, code, &message));
            }
        };
        let sent = sent.map_err(|mut e| {
            if !own && e.code == "password_rejected" {
                e.code = ADMIN_REFUSED;
            }
            e
        });
        let memo: &mut InstanceMemo = &mut self.book.record.memos[at];
        if matches!(&sent, Err(e) if e.certainty == Certainty::Unknown) {
            tokio::time::sleep(self.engine.probe_wait).await;
            return Ok((sent, ticket));
        }
        if let Some(s) = &mut memo.sent {
            s.answered = true;
        }
        memo.doubt = before.doubt;
        memo.held = if sent.is_ok() {
            held(value)
        } else {
            before.held
        };
        Ok((sent, ticket))
    }

    /// Changes one instance and proves it by a sign-in.
    async fn change(&mut self, at: usize) -> Result<(), Trouble> {
        let new = self.plan.new_id();
        let found = self.here[at].found.clone();
        let doubt = self.book.record.memos[at].doubt.contains(&self.plan.run_id);
        let (sent, ticket) = self.send(at, &new).await?;
        if sent.is_ok() {
            self.book.record.state = RotationState::Set;
            self.book.mark(at, Phase::Set, None);
            // An error is kept; the sign-in comes first, so that the caller learns what is live.
            self.book.commit(Step::Note).await.ok();
        }
        // After a refusal the value that worked before is the likely one, otherwise the new one.
        let refused = matches!(&sent, Err(e) if e.certainty == Certainty::NotApplied);
        let mut order = vec![new.clone()];
        match &found {
            Some(old) if refused => order.insert(0, old.clone()),
            Some(old) => order.push(old.clone()),
            // Refused, perhaps because an earlier try has arrived after all.
            None if refused && !doubt => order.clear(),
            None => {}
        }
        let limit = Limit::ACCOUNT;
        let mut seen = self.see(at, &order, limit, Some(ticket)).await;
        if refused && found.is_none() && matches!(seen, Seen::Rejected) {
            seen = Seen::Nothing; // it did not arrive, and what was there before is there now
        }
        if self.here[at].proved {
            self.book.mark(at, Phase::Tested, None);
            return self.book.commit(Step::Note).await;
        }
        let detail = match &seen {
            Seen::Blocked(m) => format!("the account cannot sign in: {m}"),
            Seen::Unreachable(m) => format!("the sign-in got no answer: {m}"),
            Seen::Value(_) => "the old password still works".to_owned(),
            Seen::Rejected => NEITHER.to_owned(),
            Seen::Store(m) => format!("no sign-in could be made: {m}"),
            Seen::Limit(_) => {
                "the new password is refused; no more sign-ins, so that the account is not locked"
                    .to_owned()
            }
            Seen::Nothing => String::new(),
        };
        let undecided = matches!(seen, Seen::Rejected | Seen::Limit(_));
        if undecided {
            self.book.record.memos[at].held = Held::Unknown;
        }
        let mut trouble = match &sent {
            Ok(()) => {
                let message = format!("the target accepted the change, but {detail}");
                self.at_instance(at, "not_proven", &message)
            }
            Err(e) if e.certainty == Certainty::Unknown => {
                self.at_instance(at, e.code, &format!("{}; {detail}", e.message))
            }
            Err(e) => {
                let mut t = self.at_instance(at, e.code, &e.message);
                let clear = matches!(seen, Seen::Value(_) | Seen::Nothing);
                t.refused = clear && !e.is_temporary();
                if undecided {
                    t.message = format!("{}; {detail}", t.message);
                }
                t
            }
        };
        if matches!(seen, Seen::Rejected) && self.plan.in_use {
            trouble.code = "no_working_password".to_owned();
        }
        let nothing_works = self.plan.in_use && found.is_none();
        trouble.critical = undecided || nothing_works;
        let state = match (&seen, trouble.refused) {
            (_, true) => Phase::Refused,
            _ if matches!(self.book.record.memos[at].held, Held::New(_)) => Phase::Set,
            _ => Phase::Unknown,
        };
        self.book.mark(at, state, Some(&trouble.message));
        Err(trouble)
    }

    /// After a failure on one of several instances: applications still use the old value, so it is
    /// set again where the new one works. A refusal leaves the new value there and is critical.
    async fn put_back(&mut self, failed: usize) {
        if self.here.len() < 2 || self.plan.old.is_none() {
            return;
        }
        let new = self.plan.new_id();
        for at in 0..self.here.len() {
            let here = &mut self.here[at];
            if at == failed || !here.proved || here.found.is_none() {
                continue;
            }
            // What works there now makes the change.
            here.found = Some(new.clone());
            here.proved = false;
            let (sent, ticket) = match self.send(at, &None).await {
                Ok(sent) => sent,
                Err(trouble) => {
                    self.here[at].proved = true;
                    if !matches!(trouble.code.as_str(), "sign_in_limit" | ADMIN_STOPPED) {
                        // The store failed or the secret changed; the record says what is live.
                        return;
                    }
                    self.book.mark(at, Phase::Set, Some(&trouble.message));
                    continue;
                }
            };
            let refused = matches!(&sent, Err(e) if e.certainty == Certainty::NotApplied);
            let order = if refused {
                [new.clone(), None]
            } else {
                [None, new.clone()]
            };
            let limit = Limit::ACCOUNT;
            let seen = self.see(at, &order, limit, Some(ticket)).await;
            if !refused && !matches!(seen, Seen::Value(_))
                || matches!(seen, Seen::Rejected | Seen::Limit(_))
            {
                self.book.record.memos[at].held = Held::Unknown;
            }
            let why = match &sent {
                Err(e) => format!("the old password could not be put back: {}", e.message),
                Ok(()) => "the old password was set again and does not work".to_owned(),
            };
            match self.book.record.memos[at].held {
                Held::Old => self.book.mark(at, Phase::PutBack, None),
                Held::Unknown => self.book.mark(at, Phase::Unknown, Some(&why)),
                _ => self.book.mark(at, Phase::Set, Some(&why)),
            }
            if self.book.commit(Step::Note).await.is_err() {
                return;
            }
        }
    }
}

fn as_access(login: &Login, own: bool) -> Access<'_> {
    if own {
        Access::Own(login)
    } else {
        Access::Admin(login)
    }
}

fn refused() -> (&'static str, String) {
    let text = "the present password is refused; save the right one or start a repair";
    ("password_rejected", text.to_owned())
}
