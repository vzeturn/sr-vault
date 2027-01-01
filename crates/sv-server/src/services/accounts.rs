//! The store of the rotation engine over the vault. A secret keeps its values as versions of its own.
use super::{CLAIM, COUNT, LINK, RUN};
use super::{hash, link::Link};
use async_trait::async_trait;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::BTreeMap;
use std::sync::Arc;
use sv_core::{
    Context, Error, KvOp, RotationRow, RotationStep, STAGE_CURRENT, STAGE_PENDING, STAGE_PREVIOUS,
    SecretBytes, SecretValues, Vault,
};
use sv_rotate::schedule::{Decision, Input, decide};
use sv_rotate::secret::{Secret, SecretFields};
use sv_rotate::signin::{Answer, SignInStep, SignIns};
use sv_rotate::store::{
    Held, Retained, RotationStore, RunRecord, StageChange, StoreError, StoredRotation,
};
use sv_types::*;

const TRIES: usize = 5;
type Fields = BTreeMap<String, String>;

/// The run of a secret. Values are in the versions of the secret, here are only their numbers.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct RunRow {
    pub record: RunRecord,
    pub retained: Vec<(String, u32)>,
    /// The version that the last good run made current.
    pub made: Option<u32>,
    /// The run failed and its value still waits: no server refused it for good, so one may have it.
    /// None: written by a version that did not say it.
    #[serde(default)]
    pub live: Option<bool>,
}
impl RunRow {
    /// Values are under way: a target may have another password than AWSCURRENT. The timer goes on with it, and
    /// until its end nothing is switched off or unbound.
    pub fn open(&self) -> bool {
        !self.retained.is_empty()
            || match self.record.state {
                RotationState::Pending | RotationState::Set | RotationState::Tested => true,
                RotationState::Failed => self.live.unwrap_or_else(|| may_be_live(&self.record)),
                _ => false,
            }
    }
}
/// What was last seen at the servers does not rule out that one has a value which is not current.
fn may_be_live(run: &RunRecord) -> bool {
    run.memos.iter().any(|m| {
        matches!(m.held, Held::New(_) | Held::Unknown)
            || !m.doubt.is_empty()
            || m.sent.as_ref().is_some_and(|s| !s.answered && !s.settled)
    })
}

fn system() -> Context {
    Context::system("rotation")
}
fn store_error(e: Error) -> StoreError {
    match e {
        Error::NotFound => StoreError::NotFound,
        Error::StaleRevision => StoreError::Conflict,
        e => StoreError::Unavailable(e.code().to_string()),
    }
}
fn damaged() -> StoreError {
    StoreError::Unavailable("damaged".into())
}
fn plain(fields: &SecretFields) -> Fields {
    fields
        .iter()
        .map(|(k, v)| (k.to_owned(), v.expose().to_owned()))
        .collect()
}
fn fields(all: impl IntoIterator<Item = (String, String)>) -> SecretFields {
    let mut out = SecretFields::default();
    for (k, v) in all {
        out.insert(&k, Secret::new(v));
    }
    out
}
fn json<T: Serialize>(value: &T) -> Result<SecretBytes, StoreError> {
    let bytes = serde_json::to_vec(value).map_err(|_| damaged())?;
    Ok(SecretBytes::new(bytes))
}

#[derive(Clone)]
pub struct VaultStore {
    pub vault: Arc<Vault>,
}

impl VaultStore {
    fn row<T: DeserializeOwned>(
        &self,
        collection: &str,
        key: &str,
    ) -> Result<Option<(T, u64)>, StoreError> {
        let item = self.vault.kv_get(collection, key).map_err(store_error)?;
        item.map(|i| {
            let value = serde_json::from_slice(i.value.expose()).map_err(|_| damaged())?;
            Ok((value, i.revision))
        })
        .transpose()
    }
    fn op<T: Serialize>(
        collection: &str,
        key: &str,
        value: &T,
        expected: u64,
    ) -> Result<KvOp, StoreError> {
        Ok(KvOp::Put {
            collection: collection.into(),
            key: key.into(),
            value: json(value)?,
            expires_at: None,
            expected: Some(expected),
        })
    }
    fn write(&self, ops: Vec<KvOp>) -> Result<u64, StoreError> {
        let done = self.vault.kv_write(&system(), ops, Vec::new());
        Ok(done.map_err(store_error)?.first().copied().unwrap_or(0))
    }

    pub(super) fn sign_ins_now(&self, account: &str) -> Result<SignIns, StoreError> {
        let found = self.row(COUNT, &count_key(account))?;
        Ok(found.map(|r| r.0).unwrap_or_default())
    }
    pub(super) fn load_secret(&self, id: &str) -> Result<StoredRotation, StoreError> {
        for _ in 0..TRIES {
            let before: Option<(RunRow, u64)> = self.row(RUN, id)?;
            let (run, at) = before.unwrap_or_default();
            let also: Vec<u32> = run.retained.iter().map(|r| r.1).collect();
            let read = self
                .vault
                .read_for_rotation(&system(), id, &also)
                .map_err(store_error)?;
            let now = self.vault.kv_get(RUN, id).map_err(store_error)?;
            if now.map_or(0, |i| i.revision) != at {
                continue;
            }
            let with = |label: &str| {
                read.versions
                    .iter()
                    .find(|(v, _)| v.stages.iter().any(|s| s == label))
                    .map(|(_, v)| values_out(v))
            };
            let mut out = StoredRotation {
                revision: read.revision,
                current: with(STAGE_CURRENT),
                pending: with(STAGE_PENDING),
                previous: with(STAGE_PREVIOUS),
                ..Default::default()
            };
            for (name, number) in &run.retained {
                // A value that a server may have, and that is gone: do not go on as if there were none.
                let (_, v) = read
                    .versions
                    .iter()
                    .find(|(v, _)| v.version == *number)
                    .ok_or_else(damaged)?;
                out.retained.push(Retained {
                    id: name.clone(),
                    fields: values_out(v),
                });
            }
            out.run = run.record;
            return Ok(out);
        }
        Err(StoreError::Conflict)
    }
    pub(super) fn commit_secret(
        &self,
        id: &str,
        expected: u64,
        record: &RunRecord,
        change: StageChange,
    ) -> Result<u64, StoreError> {
        let (link, _): (Link, u64) = self
            .row(LINK, id)?
            .ok_or_else(|| StoreError::Unavailable("no_service".into()))?;
        let mut run: RunRow = self.row(RUN, id)?.map(|r| r.0).unwrap_or_default();
        let was_open = run.open();
        run.record = record.clone();
        let mut kept = None;
        let mut promoted = false;
        let waits = matches!(change, StageChange::Keep);
        let put = matches!(change, StageChange::PutPending(_));
        let step = match change {
            StageChange::Keep => RotationStep::Keep,
            StageChange::PutPending(v) => RotationStep::PutPending(values_in(&v)),
            StageChange::Promote(v) => {
                run.retained.clear();
                promoted = true;
                RotationStep::Promote(values_in(&v))
            }
            StageChange::AbandonPending => RotationStep::EndPending,
            StageChange::RetainPending { id, dead } => {
                run.retained.retain(|(name, _)| !dead.contains(name));
                kept = Some(id);
                RotationStep::EndPending
            }
        };
        // For `open` below; the row gets its final value with the number of the version that waited.
        let failed = run.record.state == RotationState::Failed;
        run.live = Some(failed && (put || (waits && was_open)));
        let summary = summary(id, &link, &run, kept.is_some(), self.vault.now());
        let row = RotationRow {
            collection: RUN.into(),
            key: id.into(),
            value: Box::new(move |pending| {
                if let (Some(name), Some(number)) = (kept, pending) {
                    run.retained.push((name, number));
                }
                if promoted {
                    run.made = pending;
                }
                // `pending` is the value that waited before this step.
                let failed = run.record.state == RotationState::Failed;
                run.live = Some(failed && (put || (waits && pending.is_some())));
                json(&run).map_err(|_| Error::Integrity)
            }),
        };
        self.vault
            .rotation_step(&system(), id, expected, step, summary, row)
            .map_err(store_error)
    }
}

/// What the lists show of a run. While a server may still have another value it is never "idle": the vault keeps
/// all versions of a secret whose rotation is open.
fn summary(
    id: &str,
    link: &Link,
    run: &RunRow,
    keeps: bool,
    now: TimeMs,
) -> Option<RotationSummary> {
    let config = link.config.as_ref()?;
    let open = keeps || !run.retained.is_empty();
    let state = match run.record.state {
        RotationState::Idle if open => RotationState::Failed,
        s => s,
    };
    let last = run.record.last_success;
    Some(RotationSummary {
        driver: config.driver,
        state,
        last_success: last,
        next_run: next_run(id, link, run, keeps || run.open(), now),
        last_error: run.record.last_error.clone(),
        rules: Some(config.rules()),
        paused: config.paused,
    })
}

/// Whether the timer starts this credential now, or when.
pub(super) fn schedule(
    id: &str,
    link: &Link,
    run: &RunRow,
    open: bool,
    now: TimeMs,
) -> Option<Decision> {
    let config = link.config.as_ref()?;
    let mut input = Input::new(now, config, id, link.managed_since, &run.record, open);
    input.last_reveal = link.last_reveal;
    Some(decide(&input))
}

/// The next run as the lists show it. A value to show only: the timer decides by itself when a run starts.
pub(super) fn next_run(
    id: &str,
    link: &Link,
    run: &RunRow,
    open: bool,
    now: TimeMs,
) -> Option<TimeMs> {
    match schedule(id, link, run, open, now)? {
        Decision::NotDue { next } => Some(next),
        Decision::Due(_) => Some(now),
        Decision::Never | Decision::InvalidWindow => None,
    }
}

fn values_out(v: &SecretValues) -> SecretFields {
    fields(v.iter().map(|(k, v)| (k.to_owned(), v.to_owned())))
}
fn values_in(f: &SecretFields) -> SecretValues {
    SecretValues::new(plain(f))
}

#[async_trait]
impl RotationStore for VaultStore {
    async fn load(&self, id: &str) -> Result<StoredRotation, StoreError> {
        self.load_secret(id)
    }
    async fn commit(
        &self,
        id: &str,
        expected: u64,
        run: &RunRecord,
        change: StageChange,
    ) -> Result<u64, StoreError> {
        self.commit_secret(id, expected, run, change)
    }
    async fn claim(&self, id: &str, accounts: &[String]) -> Result<(), StoreError> {
        let list = format!("of:{id}");
        for _ in 0..TRIES {
            let (old, revision): (Vec<String>, u64) = self.row(CLAIM, &list)?.unwrap_or_default();
            let mut keys: Vec<String> = accounts.iter().map(|a| claim_key(a)).collect();
            keys.sort();
            keys.dedup();
            let mut ops = Vec::new();
            for key in &keys {
                match self.row::<String>(CLAIM, key)? {
                    Some((owner, _)) if owner != id => return Err(StoreError::Taken),
                    Some(_) => {}
                    None => ops.push(Self::op(CLAIM, key, &id, 0)?),
                }
            }
            for gone in old.iter().filter(|k| !keys.contains(k)) {
                ops.push(super::delete(CLAIM, gone));
            }
            if ops.is_empty() && old == keys {
                return Ok(());
            }
            ops.push(Self::op(CLAIM, &list, &keys, revision)?);
            match self.write(ops) {
                Err(StoreError::Conflict) => {}
                other => return other.map(|_| ()),
            }
        }
        Err(StoreError::Conflict)
    }
    async fn sign_in(
        &self,
        account: &str,
        step: &SignInStep,
        now: TimeMs,
    ) -> Result<Answer, StoreError> {
        let key = count_key(account);
        for _ in 0..TRIES * 4 {
            let (mut all, revision): (SignIns, u64) = self.row(COUNT, &key)?.unwrap_or_default();
            let answer = all.apply(step, now);
            match self.write(vec![Self::op(COUNT, &key, &all, revision)?]) {
                Err(StoreError::Conflict) => {}
                Err(e) => return Err(e),
                Ok(_) => return Ok(answer),
            }
        }
        Err(StoreError::Conflict)
    }
    async fn sign_ins(&self, account: &str) -> Result<SignIns, StoreError> {
        self.sign_ins_now(account)
    }
}

/// The names of accounts are not written in the clear: every key of a collection is short and has the same form.
pub fn claim_key(account: &str) -> String {
    hash(&[b"claim", account.as_bytes()])
}
fn count_key(account: &str) -> String {
    hash(&[b"sign-ins", account.as_bytes()])
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const HOUR: i64 = 3_600_000;
    const DAY: i64 = 86_400_000;
    /// Midnight UTC.
    const NOW: i64 = 20_000 * DAY;

    fn link(window: Option<(u8, u8)>) -> Link {
        serde_json::from_value(serde_json::json!({"service": "s", "account": "a", "database": null,
            "checked_at": 1, "checked_version": 1, "epoch": 0, "denied": false, "held": false,
            "config": {"driver": "mssql", "strategy": "single_user", "target_id": "s", "interval_days": 1,
                "window": window, "password_length": 32, "after_reveal": false},
            "managed_since": NOW - 400 * DAY, "last_reveal": null}))
        .unwrap()
    }
    /// The next run after a success at `last`, asked right then. It is the moment at which the timer starts it.
    fn after(window: Option<(u8, u8)>, last: i64) -> i64 {
        let (link, mut run) = (link(window), RunRow::default());
        run.record.last_success = Some(last);
        let next = next_run("secret-1", &link, &run, false, last).unwrap();
        let at = |now| schedule("secret-1", &link, &run, false, now);
        assert!(
            matches!(at(next), Some(Decision::Due(_))),
            "not due at {next}"
        );
        assert!(
            matches!(at(next - 1), Some(Decision::NotDue { .. })),
            "due before {next}"
        );
        next
    }
    fn hour_of_day(t: i64) -> i64 {
        t.rem_euclid(DAY) / HOUR
    }

    #[test]
    fn the_next_run_is_inside_the_window() {
        // Changed at 06:40, allowed from 02:00 to 05:00: not 06:40 of the next day.
        let last = NOW + 6 * HOUR + 40 * 60_000;
        let next = after(Some((2, 3)), last);
        assert!((2..5).contains(&hour_of_day(next)), "{next}");
        assert!(next > last + DAY - 3 * HOUR && next < last + 2 * DAY);
    }
    #[test]
    fn a_window_over_midnight() {
        let next = after(Some((22, 4)), NOW + 12 * HOUR);
        assert!(!(2..22).contains(&hour_of_day(next)), "{next}");
    }
    #[test]
    fn without_a_window_the_next_run_is_the_due_time() {
        // The timer runs a little early, never later than the interval.
        let next = after(None, NOW);
        assert!((NOW + DAY - DAY / 10..=NOW + DAY).contains(&next));
    }
    #[test]
    fn a_due_time_inside_the_window_is_not_moved_to_another_day() {
        // Due about 04:00 of the next day, the window is 02:00 to 08:00.
        let next = after(Some((2, 6)), NOW + 5 * HOUR);
        assert!((2..8).contains(&hour_of_day(next)));
        assert!(next < NOW + DAY + 6 * HOUR, "{next}");
    }
    #[test]
    fn overdue_is_now_and_rotation_off_has_no_next_run() {
        let (mut on, mut run) = (link(None), RunRow::default());
        run.record.last_success = Some(NOW - 9 * DAY);
        assert_eq!(next_run("secret-1", &on, &run, false, NOW), Some(NOW));
        on.config = None;
        assert_eq!(next_run("secret-1", &on, &run, false, NOW), None);
    }
}
