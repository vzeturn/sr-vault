//! The only way to a sign-in. Every one is written to the store before it is made and settled after
//! it, in one record per account (`Driver::account_key`). The engine, the checklist, the check of a
//! credential, the trial and the rotation account share it, so together they do not lock an account.
//!
//! An attempt that was never settled, because the process was killed or the store failed, counts
//! like a refusal. When the store does not take the reservation there is no sign-in.
use crate::driver::{
    Access, Change, Driver, DriverError, Target, TestOutcome, blocking, empty_precheck,
};
use crate::engine::Engine;
use crate::secret::Login;
use crate::store::StoreError;
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::time::Duration;
use sv_types::{DiscoveredAccount, RotationPrecheck, TimeMs};

/// Many more than can be left over from one success to the next.
const TRIES: usize = 32;
const WAIT: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TryState {
    /// Room for a sign-in that comes later. No password has been sent. Counts only for a while.
    Held,
    /// Under way, or its end was never recorded.
    Open,
    /// The password was sent and no answer came.
    NoAnswer,
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Try {
    pub id: String,
    /// Order of the last step of this attempt.
    pub seq: u64,
    pub at: TimeMs,
    pub state: TryState,
    /// Name of the stored value, never anything made from its content. None: somebody typed it.
    pub value: Option<String>,
    /// The target has forgotten it since. It is still a reason not to try the same value again.
    pub forgotten: bool,
}

/// All sign-ins of one account that were not accepted. Holds no secret value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SignIns {
    seq: u64,
    tries: Vec<Try>,
}

/// How many attempts may be without success.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limit {
    /// Refused, not answered or never settled: with this value ever, with other ones as long as
    /// the target remembers them.
    pub total: u32,
    /// Refused with this value.
    pub refused: u32,
}
impl Limit {
    pub const ACCOUNT: Self = Self {
        total: 2,
        refused: 2,
    };
    /// Leaves one for the sign-in after the change.
    pub(crate) const ONE: Self = Self {
        total: 1,
        refused: 1,
    };
    /// Many rotations depend on this account.
    pub const ROTATION: Self = Self {
        total: 2,
        refused: 1,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Accepted,
    Refused,
    NoAnswer,
    /// No password was sent, or the target did not judge it (account disabled, locked).
    NotJudged,
}

/// One step of the record. A step that is repeated because its answer was lost changes nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignInStep {
    /// Comes before every sign-in. With `hold` it only keeps room, and the same step without
    /// `hold` follows before the sign-in.
    Reserve {
        id: String,
        hold: bool,
        limit: Limit,
        /// Name of the stored value, None for a typed one.
        value: Option<String>,
        /// So long after the last refusal a target may still count it.
        remembers_ms: TimeMs,
        /// After this time an attempt cannot be under way any more.
        in_flight_ms: TimeMs,
    },
    Settle {
        id: String,
        outcome: Outcome,
        in_flight_ms: TimeMs,
    },
    /// A person says that the count at the target is zero again.
    Clear,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Go,
    /// Others sign in to this account at this moment.
    Wait,
    /// No sign-in. `next`: when time alone allows one again.
    Stop {
        next: Option<TimeMs>,
    },
}

impl SignInCount {
    pub fn is_zero(&self) -> bool {
        self.refused + self.no_answer + self.open == 0
    }
}

impl SignIns {
    /// Sign-ins for which a password was sent and not accepted. What the target may have forgotten counts too.
    pub fn unaccepted(&self) -> u32 {
        let sent = self.tries.iter().filter(|t| t.state != TryState::Held);
        u32::try_from(sent.count()).unwrap_or(u32::MAX)
    }

    /// Applies one step. The store does this and saves the record in one transaction, also when
    /// the answer is not `Go`.
    pub fn apply(&mut self, step: &SignInStep, now: TimeMs) -> Answer {
        match step {
            SignInStep::Reserve {
                id,
                hold,
                limit,
                value,
                remembers_ms,
                in_flight_ms,
            } => {
                let known = self.tries.iter().find(|t| t.id == *id).map(|t| t.state);
                if known.is_some_and(|state| *hold || state != TryState::Held) {
                    return Answer::Go;
                }
                self.tries.retain(|t| t.id != *id);
                let time = self.times(now, *remembers_ms, *in_flight_ms);
                let answer = self.allows(value.as_deref(), *limit, time);
                if answer == Answer::Go {
                    self.forget(time);
                    let state = if *hold {
                        TryState::Held
                    } else {
                        TryState::Open
                    };
                    self.push(id, state, value.clone(), now);
                }
                answer
            }
            SignInStep::Settle {
                id,
                outcome,
                in_flight_ms,
            } => {
                self.settle(id, *outcome, *in_flight_ms, now);
                Answer::Go
            }
            SignInStep::Clear => {
                self.tries.clear();
                Answer::Go
            }
        }
    }

    fn times(&self, now: TimeMs, remembers: TimeMs, in_flight: TimeMs) -> Times {
        let sent = |t: &&Try| t.state != TryState::Held && !t.forgotten;
        // Targets start this time again at every refusal.
        let last = self.tries.iter().filter(sent).map(|t| match t.state {
            TryState::Open => t.at.saturating_add(in_flight),
            _ => t.at,
        });
        Times {
            now,
            in_flight,
            forgets: last.max().unwrap_or(0).saturating_add(remembers),
        }
    }

    /// Only what says something about a stored value is kept when the target has forgotten.
    fn forget(&mut self, time: Times) {
        self.tries.retain(|t| match t.state {
            TryState::Held => t.is_under_way(time),
            TryState::NoAnswer => time.now < time.forgets,
            _ => t.value.is_some() || time.now < time.forgets,
        });
        if time.now >= time.forgets {
            for t in &mut self.tries {
                t.forgotten |= t.state != TryState::Held;
            }
        }
    }

    fn push(&mut self, id: &str, state: TryState, value: Option<String>, at: TimeMs) {
        self.seq += 1;
        self.tries.push(Try {
            id: id.to_owned(),
            seq: self.seq,
            at,
            state,
            value,
            forgotten: false,
        });
        if self.tries.len() > TRIES {
            self.tries.remove(0);
        }
    }

    fn settle(&mut self, id: &str, outcome: Outcome, in_flight: TimeMs, now: TimeMs) {
        let at = self.tries.iter().position(|t| t.id == id);
        let state = match outcome {
            Outcome::Refused => TryState::Refused,
            Outcome::NoAnswer => TryState::NoAnswer,
            Outcome::NotJudged => {
                self.tries.retain(|t| t.id != id);
                return;
            }
            Outcome::Accepted => {
                let Some(at) = at else { return };
                let accepted = self.tries.remove(at).seq;
                // The count of the target is zero again, except for what came after this one or
                // may still be on its way.
                let time = self.times(now, 0, in_flight);
                self.tries
                    .retain(|t| t.seq > accepted || t.is_under_way(time));
                return;
            }
        };
        match at.and_then(|at| self.tries.get_mut(at)) {
            Some(t) if matches!(t.state, TryState::Open | TryState::Held) => {
                self.seq += 1;
                t.seq = self.seq;
                t.at = now;
                t.state = state;
            }
            Some(_) => {}
            // Cleared in between, and refused after that.
            None => self.push(id, state, None, now),
        }
    }

    fn allows(&self, value: Option<&str>, limit: Limit, time: Times) -> Answer {
        let (mut total, mut refused, mut under_way, mut for_good) = (0, 0, 0, 0);
        for t in &self.tries {
            let same = value.is_some() && t.value.as_deref() == value;
            let for_ever = same && matches!(t.state, TryState::Open | TryState::Refused);
            let counts = match t.state {
                TryState::Held => t.is_under_way(time),
                _ => for_ever || !t.forgotten && time.now < time.forgets,
            };
            if counts {
                total += 1;
                for_good += u32::from(for_ever);
                refused += u32::from(same && t.state == TryState::Refused);
                under_way += u32::from(t.is_under_way(time));
            }
        }
        if total < limit.total && refused < limit.refused {
            Answer::Go
        } else if total - under_way < limit.total && refused < limit.refused {
            Answer::Wait
        } else {
            let time_helps = for_good < limit.total && refused < limit.refused;
            Answer::Stop {
                next: time_helps.then_some(time.forgets),
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Times {
    now: TimeMs,
    in_flight: TimeMs,
    /// From then on the target counts nothing of what was before.
    forgets: TimeMs,
}

impl Try {
    fn is_under_way(&self, time: Times) -> bool {
        let open = matches!(self.state, TryState::Open | TryState::Held);
        open && time.now < self.at.saturating_add(time.in_flight)
    }
}

/// The count of one account, for people. When it is 2 there is no sign-in with the same value any
/// more, and none of a rotation account when `refused` is 1.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignInCount {
    pub refused: u32,
    pub no_answer: u32,
    /// Under way, or never settled.
    pub open: u32,
    pub last_at: Option<TimeMs>,
    /// From then on a new value may be tried, when it is not allowed now.
    pub next_with_new_value: Option<TimeMs>,
}

/// What a driver tells about the sign-in it makes, in the task of the call. Without a word every
/// failure counts as a password that was sent.
pub mod mark {
    use super::{STAGE, Stage};

    fn set(stage: Stage) {
        STAGE.try_with(|s| s.set(stage)).ok(); // outside of a counted call nobody asks
    }
    /// No password has left; a failure from here on is no sign-in.
    pub fn nothing_sent() {
        set(Stage::NothingSent);
    }
    /// The next step can send the password.
    pub fn password_next() {
        set(Stage::MayBeSent);
    }
    /// The target has accepted the sign-in; later failures have another reason.
    pub fn accepted() {
        set(Stage::Accepted);
    }
}
#[derive(Clone, Copy, PartialEq)]
enum Stage {
    MayBeSent,
    NothingSent,
    Accepted,
}
tokio::task_local! {
    static STAGE: Cell<Stage>;
}
async fn watched<T>(call: impl Future<Output = T>) -> (T, Stage) {
    let work = async {
        let result = call.await;
        (result, STAGE.with(Cell::get))
    };
    STAGE.scope(Cell::new(Stage::MayBeSent), work).await
}

fn judge(stage: Stage, code: Option<&str>, good: bool) -> Outcome {
    match (code, stage) {
        (Some("password_rejected"), _) => Outcome::Refused,
        _ if good => Outcome::Accepted,
        (_, Stage::Accepted) => Outcome::Accepted,
        (_, Stage::NothingSent) => Outcome::NotJudged,
        (
            Some(
                "account_blocked"
                | "password_not_checked"
                | "config"
                | "denied_account"
                | "not_supported"
                | "tls_not_trusted"
                | "tls_not_offered"
                | "host_key_not_trusted",
            ),
            _,
        ) => Outcome::NotJudged,
        _ => Outcome::NoAnswer,
    }
}

/// Was the session of this check open, as far as its result shows?
pub(crate) fn signed_in(p: &RotationPrecheck) -> bool {
    p.server_version.is_some()
        || p.account_exists.is_some()
        || p.right_present.is_some()
        || !p.problems.iter().any(|x| x.blocking)
}

/// No sign-in was made.
#[derive(Debug)]
pub(crate) enum Stop {
    /// "sign_in_limit" or "rotation_account_stopped".
    Limit(DriverError),
    Store(StoreError),
}
impl From<Stop> for DriverError {
    fn from(stop: Stop) -> Self {
        match stop {
            Stop::Limit(e) => e,
            Stop::Store(e) => Self::refused("store", e.to_string()),
        }
    }
}

/// What the count must know about a login.
#[derive(Clone, Copy)]
pub(crate) struct With<'a> {
    /// Name of the stored value. None: somebody typed it.
    pub value: Option<&'a str>,
    pub limit: Limit,
}
impl<'a> With<'a> {
    pub fn of(value: &'a str, limit: Limit) -> Self {
        Self {
            value: Some(value),
            limit,
        }
    }
    pub const TYPED: Self = Self {
        value: None,
        limit: Limit::ACCOUNT,
    };
}

#[derive(Clone, Copy)]
pub(crate) struct Gate<'a> {
    pub engine: &'a Engine,
    pub driver: &'a dyn Driver,
    /// Version of the secret of the rotation account.
    pub admin_version: &'a str,
}

/// Room that is kept before a change for the sign-in that proves it: nothing is changed when that
/// sign-in would not be allowed.
pub(crate) struct Ticket {
    key: String,
    id: String,
}

fn ms(d: Duration) -> TimeMs {
    TimeMs::try_from(d.as_millis()).unwrap_or(TimeMs::MAX)
}

impl Gate<'_> {
    async fn save(&self, key: &str, step: &SignInStep) -> Result<Answer, Stop> {
        let mut waits = self.engine.store_waits.iter();
        loop {
            let now = (self.engine.clock)();
            match self.engine.store.sign_in(key, step, now).await {
                Ok(answer) => return Ok(answer),
                Err(e @ StoreError::Unavailable(_)) => match waits.next() {
                    Some(wait) => tokio::time::sleep(*wait).await,
                    None => return Err(Stop::Store(e)),
                },
                Err(e) => return Err(Stop::Store(e)),
            }
        }
    }

    async fn reserve(&self, key: &str, with: With<'_>) -> Result<String, Stop> {
        let id = uuid::Uuid::now_v7().to_string();
        self.reserve_as(&id, false, key, with).await?;
        Ok(id)
    }

    async fn reserve_as(
        &self,
        id: &str,
        hold: bool,
        key: &str,
        with: With<'_>,
    ) -> Result<(), Stop> {
        let start = tokio::time::Instant::now();
        let step = SignInStep::Reserve {
            id: id.to_owned(),
            hold,
            limit: with.limit,
            value: with.value.map(str::to_owned),
            remembers_ms: ms(self.engine.remembers),
            in_flight_ms: ms(self.engine.settle),
        };
        loop {
            match self.save(key, &step).await? {
                Answer::Go => return Ok(()),
                Answer::Wait if start.elapsed() < self.engine.settle => {
                    tokio::time::sleep(WAIT).await;
                }
                Answer::Wait => return Err(self.stopped(with.limit, None)),
                Answer::Stop { next } => return Err(self.stopped(with.limit, next)),
            }
        }
    }

    fn stopped(&self, limit: Limit, next: Option<TimeMs>) -> Stop {
        let next = next.map_or(String::new(), |t| {
            let minutes = (t - (self.engine.clock)()).max(0) / 60_000 + 1;
            format!("; time allows the next one in {minutes} min")
        });
        Stop::Limit(if limit == Limit::ROTATION {
            DriverError::refused(
                "rotation_account_stopped",
                format!(
                    "the rotation account was refused or got no answer; it is not used again, so \
                     that it is not locked; save its right password{next}"
                ),
            )
        } else {
            DriverError::refused(
                "sign_in_limit",
                format!(
                    "too many sign-ins without success; no more tries, so that the account is not \
                     locked; save the right password, or unlock the account and start the rotation \
                     by hand{next}"
                ),
            )
        })
    }

    /// When this cannot be saved the attempt stays open and counts.
    async fn settle(&self, key: &str, id: String, outcome: Outcome) {
        let step = SignInStep::Settle {
            id,
            outcome,
            in_flight_ms: ms(self.engine.settle),
        };
        if self.save(key, &step).await.is_err() {
            tracing::warn!("the result of a sign-in could not be saved; it counts as refused");
        }
    }

    fn key(&self, target: &Target, login: &Login) -> String {
        self.driver.account_key(target, &login.username)
    }

    fn with<'b>(&'b self, access: Access<'_>, own: With<'b>) -> With<'b> {
        if access.is_own() {
            return own;
        }
        With {
            value: Some(self.admin_version),
            limit: Limit::ROTATION,
        }
    }

    pub async fn test(
        &self,
        target: &Target,
        login: &Login,
        with: With<'_>,
    ) -> Result<TestOutcome, Stop> {
        if let Err(e) = self.driver.check_target(target) {
            return Ok(TestOutcome::Unreachable(e.message));
        }
        let ticket = self.ticket(target, login, with).await?;
        self.test_with(ticket, target, login, with).await
    }

    pub async fn ticket(
        &self,
        target: &Target,
        login: &Login,
        with: With<'_>,
    ) -> Result<Ticket, Stop> {
        let key = self.key(target, login);
        let id = uuid::Uuid::now_v7().to_string();
        self.reserve_as(&id, true, &key, with).await?;
        Ok(Ticket { key, id })
    }

    /// The sign-in was not needed.
    pub async fn release(&self, ticket: Ticket) {
        self.settle(&ticket.key, ticket.id, Outcome::NotJudged)
            .await;
    }

    /// `ticket` must be for this account.
    pub async fn test_with(
        &self,
        ticket: Ticket,
        target: &Target,
        login: &Login,
        with: With<'_>,
    ) -> Result<TestOutcome, Stop> {
        self.reserve_as(&ticket.id, false, &ticket.key, with)
            .await?;
        let (result, stage) = watched(self.driver.test(target, login)).await;
        let outcome = match &result {
            TestOutcome::Accepted => Outcome::Accepted,
            TestOutcome::Rejected => Outcome::Refused,
            TestOutcome::Blocked(_) => Outcome::NotJudged,
            TestOutcome::Unreachable(_) if stage == Stage::NothingSent => Outcome::NotJudged,
            TestOutcome::Unreachable(_) => Outcome::NoAnswer,
        };
        self.settle(&ticket.key, ticket.id, outcome).await;
        Ok(result)
    }

    /// A driver whose checks and changes send no password needs no reservation for them.
    fn counts(&self) -> bool {
        self.driver.capabilities().describe_signs_in
    }

    pub async fn describe(
        &self,
        target: &Target,
        access: Access<'_>,
        account: &str,
        own: With<'_>,
    ) -> Result<RotationPrecheck, Stop> {
        if !self.counts() {
            return Ok(self.driver.describe(target, access, account).await);
        }
        let key = self.key(target, access.login());
        let id = self.reserve(&key, self.with(access, own)).await?;
        let (seen, stage) = watched(self.driver.describe(target, access, account)).await;
        let of = |code: &str| seen.problems.iter().any(|p| p.code == code);
        let first = seen.problems.iter().find(|p| p.blocking);
        let code = if of("password_rejected") {
            Some("password_rejected")
        } else {
            first.map(|p| p.code.as_str())
        };
        self.settle(&key, id, judge(stage, code, signed_in(&seen)))
            .await;
        Ok(seen)
    }

    /// The same with the reason why there was no sign-in as a problem.
    pub async fn describe_or_say(
        &self,
        target: &Target,
        access: Access<'_>,
        account: &str,
        own: With<'_>,
    ) -> RotationPrecheck {
        match self.describe(target, access, account, own).await {
            Ok(seen) => seen,
            Err(stop) => {
                let e = DriverError::from(stop);
                let mut out = empty_precheck(target);
                out.problems.push(blocking(e.code, e.message));
                out
            }
        }
    }

    pub async fn set(
        &self,
        target: &Target,
        change: Change<'_>,
        own: With<'_>,
    ) -> Result<Result<(), DriverError>, Stop> {
        if !self.counts() {
            return Ok(self.driver.set(target, change).await);
        }
        let login = change.access.login();
        let key = self.key(target, login);
        let id = self.reserve(&key, self.with(change.access, own)).await?;
        let (result, stage) = watched(self.driver.set(target, change)).await;
        let code = result.as_ref().err().map(|e| e.code);
        self.settle(&key, id, judge(stage, code, result.is_ok()))
            .await;
        Ok(result)
    }

    pub async fn clock(
        &self,
        target: &Target,
        access: Access<'_>,
        own: With<'_>,
    ) -> Result<Option<TimeMs>, DriverError> {
        let login = access.login();
        if !self.counts() {
            return self.driver.clock(target, login).await;
        }
        let key = self.key(target, login);
        let id = self.reserve(&key, self.with(access, own)).await?;
        let (result, stage) = watched(self.driver.clock(target, login)).await;
        let code = result.as_ref().err().map(|e| e.code);
        self.settle(&key, id, judge(stage, code, result.is_ok()))
            .await;
        result
    }

    pub async fn discover(
        &self,
        target: &Target,
        admin: &Login,
    ) -> Result<Vec<DiscoveredAccount>, DriverError> {
        let key = self.key(target, admin);
        let with = self.with(Access::Admin(admin), With::TYPED);
        let id = self.reserve(&key, with).await?;
        let (result, stage) = watched(self.driver.discover(target, admin)).await;
        let code = result.as_ref().err().map(|e| e.code);
        self.settle(&key, id, judge(stage, code, result.is_ok()))
            .await;
        result
    }

    pub async fn clear(&self, key: &str) -> Result<(), Stop> {
        self.save(key, &SignInStep::Clear).await.map(|_| ())
    }

    /// Waits until no other sign-in to this account can be under way, so that the next success ends
    /// what a run left open that was killed a moment ago.
    pub async fn quiet(&self, key: &str) -> Result<(), StoreError> {
        let start = tokio::time::Instant::now();
        let in_flight = ms(self.engine.settle);
        while start.elapsed() < self.engine.settle {
            let record = self.engine.store.sign_ins(key).await?;
            let now = (self.engine.clock)();
            let time = record.times(now, 0, in_flight);
            if !record.tries.iter().any(|t| t.is_under_way(time)) {
                break;
            }
            tokio::time::sleep(WAIT).await;
        }
        Ok(())
    }

    pub async fn count(&self, key: &str) -> Result<SignInCount, StoreError> {
        let record = self.engine.store.sign_ins(key).await?;
        let now = (self.engine.clock)();
        let time = record.times(now, ms(self.engine.remembers), ms(self.engine.settle));
        let of = |state| {
            let n = record.tries.iter().filter(|t| t.state == state).count();
            u32::try_from(n).unwrap_or(u32::MAX)
        };
        Ok(SignInCount {
            refused: of(TryState::Refused),
            no_answer: of(TryState::NoAnswer),
            open: of(TryState::Open),
            last_at: record.tries.iter().map(|t| t.at).max(),
            next_with_new_value: match record.allows(None, Limit::ACCOUNT, time) {
                Answer::Stop { next } => next,
                _ => None,
            },
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
