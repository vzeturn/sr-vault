//! The rules at the top of src/engine.rs under random faults: lost, late and untrue answers,
//! refusals, lock-out, password history, a failing store, killed runs and edits by people.
//! Half of the seeds end by hand, the other half by the timer alone, with interval 0: it must go on for as long as a
//! target may have another value than the current one.
//! A failing case prints its seed; `SEED=n cargo test -p sv-rotate --test invariants` repeats it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod fake;
use async_trait::async_trait;
use fake::*;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sv_rotate::driver::{Access, Capabilities, Change, Driver, DriverError, Target, TestOutcome};
use sv_rotate::engine::{Engine, RotateError};
use sv_rotate::schedule::{Decision, Input, decide};
use sv_rotate::scrub::holds;
use sv_rotate::secret::{Login, SecretFields};
use sv_rotate::signin::{Answer, SignInStep, SignIns, mark};
use sv_rotate::store::{
    MemoryStore, RotationStore, RunRecord, StageChange, StoreError, StoredRotation,
};
use sv_types::{RotationConfig, RotationDriver, RotationPrecheck, RotationStrategy, TimeMs};
use tokio::sync::Notify;
use tokio::time::Instant;

const SEEDS: u64 = 1000;
const BASE: i64 = 1_800_000_000_000;

/// A small generator (xorshift), so that a seed gives the same run everywhere.
struct Dice(Mutex<u64>);
impl Dice {
    fn roll(&self, sides: u64) -> u64 {
        let mut x = self.0.lock().unwrap();
        *x ^= *x << 13;
        *x ^= *x >> 7;
        *x ^= *x << 17;
        (*x >> 11) % sides
    }
}

/// Everything that goes wrong in one seed.
struct Chaos {
    dice: Dice,
    fake: Arc<Fake>,
    mem: Arc<MemoryStore>,
    /// Faults per thousand calls are multiplied by this; 0 = calm.
    storm: Mutex<u64>,
    /// So many calls until the process is killed.
    kill_in: Mutex<Option<u64>>,
    killed: Notify,
    host: Mutex<String>,
    edits: Mutex<usize>,
}

impl Chaos {
    fn hit(&self, per_thousand: u64) -> bool {
        self.dice.roll(1000) < per_thousand * *self.storm.lock().unwrap()
    }
    /// A person changes another field of the secret.
    async fn edit(&self) {
        let host = format!("h{}", self.dice.roll(1000));
        let now = self.mem.load(ID).await.unwrap().current.unwrap();
        self.mem.put_current(ID, now.with("host", host.clone()));
        *self.host.lock().unwrap() = host;
        *self.edits.lock().unwrap() += 1;
    }
    /// The process dies at this point, before or after the call it is in.
    async fn step(&self) {
        let dead = {
            let mut left = self.kill_in.lock().unwrap();
            *left = left.map(|n| n.saturating_sub(1));
            *left == Some(0)
        };
        if dead {
            self.killed.notify_one();
            std::future::pending::<()>().await;
        }
    }
    fn number(t: &Target) -> usize {
        t.host[2..].parse().unwrap()
    }
}

struct ChaosDriver(Arc<Chaos>);
#[async_trait]
impl Driver for ChaosDriver {
    fn capabilities(&self) -> Capabilities {
        self.0.fake.capabilities()
    }
    fn check_target(&self, t: &Target) -> Result<(), DriverError> {
        self.0.fake.check_target(t)
    }
    async fn describe(&self, t: &Target, a: Access<'_>, account: &str) -> RotationPrecheck {
        self.0.step().await;
        let c = &self.0;
        let down = c.hit(10);
        c.fake.with(Chaos::number(t), |s| s.down = down);
        let out = c.fake.describe(t, a, account).await;
        c.fake.with(Chaos::number(t), |s| s.down = false);
        out
    }
    async fn set(&self, t: &Target, change: Change<'_>) -> Result<(), DriverError> {
        let (c, n) = (&self.0, Chaos::number(t));
        c.step().await;
        let late = Duration::from_secs(1 + c.dice.roll(55));
        let faults = [
            (30, Fault::LostApplied),
            (20, Fault::LostNotApplied),
            (20, Fault::Late(late)),
            (30, Fault::Refuse),
            (5, Fault::NotTrue),
            (10, Fault::AppliedThenSilent(1 + c.dice.roll(3) as usize)),
        ];
        let fault = faults.into_iter().find(|f| c.hit(f.0));
        let down = c.hit(10);
        c.fake.with(n, |s| {
            s.faults.clear();
            s.faults.extend(fault.map(|f| f.1));
            s.down = down;
        });
        let out = c.fake.set(t, change).await;
        c.fake.with(n, |s| s.down = false);
        c.step().await;
        out
    }
    async fn test(&self, t: &Target, login: &Login) -> TestOutcome {
        let (c, n) = (&self.0, Chaos::number(t));
        c.step().await;
        if c.hit(10) {
            mark::nothing_sent();
            return TestOutcome::Unreachable("no connection".into());
        }
        if c.hit(5) {
            return TestOutcome::Blocked("not now".into());
        }
        if c.hit(10) {
            c.fake.with(n, |s| s.silent = 1);
        }
        c.fake.test(t, login).await
    }
}

struct ChaosStore(Arc<Chaos>);
#[async_trait]
impl RotationStore for ChaosStore {
    async fn load(&self, id: &str) -> Result<StoredRotation, StoreError> {
        if self.0.hit(5) {
            return Err(StoreError::Unavailable("load".into()));
        }
        self.0.mem.load(id).await
    }
    async fn commit(
        &self,
        id: &str,
        revision: u64,
        run: &RunRecord,
        change: StageChange,
    ) -> Result<u64, StoreError> {
        let c = &self.0;
        c.step().await;
        if c.hit(10) {
            c.edit().await;
        }
        if c.hit(15) {
            return Err(StoreError::Unavailable("not written".into()));
        }
        let out = c.mem.commit(id, revision, run, change).await;
        c.step().await;
        if c.hit(10) {
            return Err(StoreError::Unavailable("written, answer lost".into()));
        }
        out
    }
    async fn claim(&self, id: &str, accounts: &[String]) -> Result<(), StoreError> {
        self.0.mem.claim(id, accounts).await
    }
    async fn sign_in(
        &self,
        account: &str,
        step: &SignInStep,
        now: TimeMs,
    ) -> Result<Answer, StoreError> {
        let c = &self.0;
        c.step().await;
        if c.hit(8) {
            return Err(StoreError::Unavailable("not written".into()));
        }
        let out = c.mem.sign_in(account, step, now).await;
        c.step().await;
        if c.hit(5) {
            return Err(StoreError::Unavailable("written, answer lost".into()));
        }
        out
    }
    async fn sign_ins(&self, account: &str) -> Result<SignIns, StoreError> {
        self.0.mem.sign_ins(account).await
    }
}

fn login(f: &SecretFields) -> (String, String) {
    let l = f.login().unwrap();
    (l.username, l.password.expose().to_owned())
}

/// What is counted over all runs of one seed.
#[derive(Default)]
struct Tally {
    promoted: usize,
    critical: usize,
    killed: usize,
    retained: usize,
    put_back: usize,
    by_timer: usize,
    at_rest: usize,
    by_person: usize,
}

/// Whether the timer of the server starts a run now. `None`: there is nothing to finish.
fn timer(s: &StoredRotation, now: TimeMs) -> Option<bool> {
    let config = RotationConfig {
        driver: RotationDriver::Mssql,
        strategy: RotationStrategy::SingleUser,
        target_id: String::new(),
        interval_days: 0,
        window: None,
        password_length: 32,
        after_reveal: false,
        schedule: None,
        paused: false,
    };
    // As `RunRow::open` of the server.
    let open = s.pending.is_some() || !s.retained.is_empty();
    match decide(&Input::new(now, &config, ID, BASE, &s.run, open)) {
        Decision::Due(_) => Some(true),
        Decision::NotDue { .. } => Some(false),
        Decision::Never => None,
        Decision::InvalidWindow => panic!("no window was set"),
    }
}

async fn seed(seed: u64, tally: &mut Tally) {
    let dice = Dice(Mutex::new(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1));
    let instances = 1 + dice.roll(3) as usize;
    let alternate = dice.roll(3) == 0;
    let with_admin = alternate || dice.roll(2) == 0;
    let remembers = dice.roll(4) == 0;
    let mut by_timer = seed % 2 == 1;
    let fake = Fake::new(instances);
    for n in 0..instances {
        fake.with(n, |s| {
            s.used = vec![OLD.clone(), ALT.clone()];
            s.history = !seed.is_multiple_of(3);
            s.done = remembers.then(HashSet::new);
        });
    }
    let c = Arc::new(Chaos {
        storm: Mutex::new(dice.roll(4)),
        dice,
        fake: fake.clone(),
        mem: store(),
        kill_in: Mutex::default(),
        killed: Notify::new(),
        host: Mutex::new("db0".into()),
        edits: Mutex::default(),
    });
    let start = Instant::now();
    let make = || {
        let mut e: Engine = engine(Arc::new(ChaosStore(c.clone())));
        e.settle = Duration::from_secs(60);
        // The target never forgets within the storm.
        e.remembers = Duration::from_secs(24 * 3600);
        e.store_waits = vec![Duration::from_millis(5)];
        e.clock = Arc::new(move || BASE + i64::try_from(start.elapsed().as_millis()).unwrap());
        e
    };
    let mut j = job(&fake, instances);
    j.driver = Arc::new(ChaosDriver(c.clone()));
    if with_admin {
        j = admin(j);
    }
    if alternate {
        j = alternating(j);
    }
    let mut ids: HashMap<String, (usize, String)> = HashMap::new();
    let mut last_id: HashMap<usize, String> = HashMap::new();
    let mut in_a_row: HashMap<(usize, String), usize> = HashMap::new();
    let rounds = 1 + c.dice.roll(6);
    let mut finished = false;
    for round in 0..rounds + 8 {
        let calm = round >= rounds;
        if calm {
            // In the end the target is well again and every late change has arrived.
            *c.storm.lock().unwrap() = 0;
            tokio::time::advance(Duration::from_secs(25 * 3600)).await;
        } else {
            tokio::time::advance(Duration::from_secs(c.dice.roll(100))).await;
            if c.hit(50) {
                c.edit().await;
            }
        }
        let kill = !calm && c.dice.roll(4) == 0;
        *c.kill_in.lock().unwrap() = kill.then(|| 1 + c.dice.roll(30));
        let before = c.mem.load(ID).await.unwrap();
        let (used_account, _) = login(before.current.as_ref().unwrap());
        if calm && by_timer {
            let now = BASE + i64::try_from(start.elapsed().as_millis()).unwrap();
            match timer(&before, now) {
                Some(due) => assert!(due, "a day later the timer still waits"),
                None => {
                    let current = login(before.current.as_ref().unwrap());
                    for n in 0..instances {
                        let live = fake.live(n, &current.0);
                        assert_eq!(live, current.1, "the timer gave up on instance {n}");
                    }
                    tally.at_rest += 1;
                    finished = true;
                    break;
                }
            }
            tally.by_timer += 1;
        }
        fake.take_log();

        let e = make();
        j.force = calm && !by_timer; // a person has unlocked the accounts
        if j.force {
            for t in &j.instances {
                e.clear_sign_ins(&*fake, t, "rotator").await.ok();
            }
        }
        let result = tokio::select! {
            r = e.run(&j) => Some(r),
            () = c.killed.notified() => None,
        };
        *c.kill_in.lock().unwrap() = None;
        tally.killed += usize::from(result.is_none());
        let log = fake.take_log();
        if std::env::var_os("SEED").is_some() {
            eprintln!("round {round}, calm {calm}: {log:#?}\n{result:?}");
        }
        let s = c.mem.load(ID).await.unwrap();
        let current = login(s.current.as_ref().unwrap());
        let promoted = current != login(before.current.as_ref().unwrap());
        tally.promoted += usize::from(promoted);
        tally.retained += usize::from(!s.retained.is_empty());
        match &result {
            Some(Ok(_)) => assert!(promoted, "a success without a new value"),
            // The store has it, but its answer was lost to the end: the caller hears of it.
            Some(Err(RotateError::Failed(f))) if promoted => {
                assert!(f.critical && f.store_error.is_some(), "{f:?}");
            }
            Some(Err(e)) => assert!(!promoted, "{e:?}"),
            None => {}
        }

        // Rule 1.
        let first_set = log.iter().position(|e| matches!(e, Event::Set(..)));
        for n in 0..instances {
            let accepted = |e: &Event| matches!(e, Event::SignIn(i, a, _, SignIn::Accepted) if *i == n && *a == used_account);
            assert!(
                first_set.is_none_or(|end| log[..end].iter().any(accepted)),
                "instance {n} was not seen before the first change"
            );
        }
        // Rule 2.
        for n in 0..instances {
            let mine = |e: &&Event| match e {
                Event::SignIn(i, a, ..) | Event::Set(i, a, ..) => *i == n && *a == current.0,
            };
            let last = log.iter().rfind(mine);
            assert!(
                !promoted
                    || matches!(last, Some(Event::SignIn(_, _, v, SignIn::Accepted)) if *v == current.1),
                "promoted without a sign-in at the end: {last:?}"
            );
        }
        // Rule 3: what is live is stored with a stage, not only in the history.
        let mut stored: Vec<_> = [&s.current, &s.pending, &s.previous]
            .into_iter()
            .flatten()
            .map(login)
            .collect();
        stored.extend(s.retained.iter().map(|r| login(&r.fields)));
        for n in 0..instances {
            for account in ["app", "app_b"] {
                let live = (account.to_owned(), fake.live(n, account));
                assert!(
                    stored.contains(&live) || live.1 == *ALT,
                    "the live value of {account} on instance {n} is not stored"
                );
            }
        }
        // Rule 4.
        if calm {
            in_a_row.clear();
        }
        for e in &log {
            let Event::SignIn(n, account, _, answer) = e else {
                continue;
            };
            let key = (*n, account.clone());
            match answer {
                // Also in runs that were killed, without the store, and after edits by people.
                SignIn::Rejected | SignIn::Lost(false) => {
                    let row = in_a_row.entry(key).or_default();
                    *row += 1;
                    assert!(
                        *row <= 2,
                        "three refused sign-ins in a row lock the account"
                    );
                }
                SignIn::Accepted | SignIn::Lost(true) => {
                    in_a_row.remove(&key);
                }
                SignIn::Blocked => {}
            }
        }
        // Rule 5.
        let stray = (0..instances).any(|n| {
            let used = fake.live(n, &current.0) != current.1;
            let idle = if current.0 == "app" { "app_b" } else { "app" };
            let idle = (idle.to_owned(), fake.live(n, idle));
            used || s.pending.as_ref().map(login) == Some(idle.clone())
                || s.retained.iter().any(|r| login(&r.fields) == idle)
        });
        match &result {
            Some(Err(RotateError::Failed(f))) => {
                assert!(f.critical || !stray, "a stray value and no alert: {f:?}");
                tally.critical += usize::from(f.critical);
                tally.put_back += usize::from(
                    f.instances
                        .iter()
                        .any(|i| i.state == sv_types::RotationInstanceState::PutBack),
                );
            }
            Some(Ok(_)) => assert!(!stray, "a success with a stray value"),
            // Not even the record could be read: nothing is known and nothing was touched.
            Some(Err(RotateError::Store(StoreError::Unavailable(m)))) if m == "load" => {
                assert!(log.is_empty());
            }
            Some(Err(e)) => assert!(!stray, "a stray value is hidden by {e:?}"),
            None => {}
        }
        // Rule 7.
        let now = s.current.as_ref().unwrap();
        assert_eq!(now.get("host").unwrap().expose(), *c.host.lock().unwrap());
        if promoted {
            let old = before.current.as_ref().unwrap().login().unwrap().password;
            assert!(!now.iter().any(|(_, v)| holds(v.expose(), &old)));
        }
        // Rule 8.
        for e in &log {
            if let Event::Set(n, _, value, id) = e {
                let first = ids.entry(id.clone()).or_insert((*n, value.clone()));
                assert_eq!(first, &(*n, value.clone()), "one id for two changes");
                let is_new = last_id.insert(*n, id.clone()).as_ref() != Some(id);
                let seen = ids.len();
                assert!(!is_new || seen > 0);
            }
        }
        if calm && matches!(result, Some(Ok(_))) {
            finished = true;
            break;
        }
        // So that no account is locked, a person must help after a value was refused twice, or the rotation account
        // was refused or its answer lost. The timer may stop only there; rule 5 asks for an
        // alert when a target has another value, rule 3 for that value.
        if calm
            && by_timer
            && let Some(Err(RotateError::Failed(f))) = &result
            && matches!(
                f.code.as_str(),
                "sign_in_limit" | "rotation_account_stopped"
            )
        {
            tally.by_person += 1;
            by_timer = false;
        }
    }
    assert!(finished, "no way back to a working rotation");
}

#[test]
fn rules_hold_under_random_faults() {
    let only = std::env::var("SEED").ok().map(|s| s.parse().unwrap());
    let count = std::env::var("SEEDS").map_or(SEEDS, |s| s.parse().unwrap());
    let seeds = only.map_or(0..count, |n: u64| n..n + 1);
    let mut tally = Tally::default();
    for n in seeds {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let run = std::panic::AssertUnwindSafe(|| runtime.block_on(seed(n, &mut tally)));
        if let Err(e) = std::panic::catch_unwind(run) {
            eprintln!("seed {n}");
            std::panic::resume_unwind(e);
        }
    }
    eprintln!(
        "promoted {}, critical {}, killed {}, with retained values {}, put back {}, by the timer {}, at rest {}, by a person {}",
        tally.promoted,
        tally.critical,
        tally.killed,
        tally.retained,
        tally.put_back,
        tally.by_timer,
        tally.at_rest,
        tally.by_person
    );
    if only.is_none() {
        let least = [
            tally.promoted,
            tally.critical,
            tally.killed,
            tally.retained,
            tally.put_back,
            tally.by_timer,
            tally.at_rest,
        ];
        assert!(
            least.iter().all(|n| *n > 25),
            "the faults do not reach every branch"
        );
    }
    let _ = RotationStrategy::SingleUser;
}
