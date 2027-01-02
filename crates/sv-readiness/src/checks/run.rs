//! Runs a plan: a few targets at once, each with a time limit, each with its outbound rules closed at
//! the end.
use crate::checks::outbound::{self, Outbound, OutboundRule};
use crate::checks::plan::{self, Caller, Endpoint, Job, Plan, Request, Work, failed};
use crate::checks::target::TargetPolicy;
use crate::checks::wire::Wire;
use crate::checks::{
    Bench, certificate, directory, machine, microsoft, network, ntp, sftp, syslog,
};
use crate::facts::{Fault, Observation, Source, Why};
use serde::Serialize;
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use uuid::Uuid;

/// Targets at the same time.
const AT_ONCE: usize = 4;
/// For one target, with all its steps.
const LIMIT: Duration = Duration::from_secs(30);
/// How long an opened way is meant to last. Longer than any job. The machine itself does not forget a way: the
/// server closes the ways of checks before it seals and when it starts.
const RULE_LASTS: Duration = Duration::from_secs(120);
/// Plans of people, all together, in this time.
const PLANS: usize = 20;
const PLANS_IN: Duration = Duration::from_secs(600);

pub struct CheckerConfig {
    pub wire: Arc<dyn Wire>,
    pub outbound: Arc<dyn Outbound>,
    /// `Vault` or `Installer`.
    pub source: Source,
    /// Addresses of the vault that its interfaces do not show, such as one in front of it.
    pub own: Vec<IpAddr>,
    /// Where /proc and /sys are: "/".
    pub root: PathBuf,
}

/// Why no run starts. For the caller, without details.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("administrators only")]
    NotAllowed,
    #[error("a check is already running")]
    Busy,
    #[error("too many checks in a short time")]
    TooOften,
    #[error("too many targets")]
    TooManyTargets,
    #[error("the plan is too old")]
    Expired,
}

struct Shared {
    config: CheckerConfig,
    /// Of `config`; replaced when the names of the machine are asked elsewhere.
    wire: Mutex<Arc<dyn Wire>>,
    busy: AtomicBool,
    plans: Mutex<VecDeque<Instant>>,
}

/// One per vault: it holds the limits.
#[derive(Clone)]
pub struct Checker(Arc<Shared>);

/// State of a run; complete when `finished` is true.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RunReport {
    pub id: Uuid,
    pub total: usize,
    pub done: usize,
    pub finished: bool,
    pub observations: Vec<Observation>,
    /// Outbound rules that could not be closed. They end by themselves; tell the administrator.
    pub left_open: Vec<SocketAddr>,
}

/// Dropping it cancels the run. The outbound rules are closed in every case.
pub struct Run {
    pub id: Uuid,
    report: watch::Receiver<RunReport>,
    stop: watch::Sender<bool>,
}

impl Run {
    pub fn progress(&self) -> RunReport {
        self.report.borrow().clone()
    }

    /// Points that were not reached become "not tested".
    pub fn cancel(&self) {
        self.stop.send_replace(true);
    }

    /// Waits until every target is done and every rule is closed.
    pub async fn finished(&self) -> RunReport {
        let mut report = self.report.clone();
        match report.wait_for(|r| r.finished).await {
            Ok(r) => r.clone(),
            // Only when the runtime ends.
            Err(_) => self.progress(),
        }
    }
}

/// Frees the place when the run ends, however it ends.
struct Place(Arc<Shared>);
impl Drop for Place {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Release);
    }
}

impl Checker {
    pub fn new(config: CheckerConfig) -> Self {
        Self(Arc::new(Shared {
            wire: Mutex::new(config.wire.clone()),
            config,
            busy: AtomicBool::new(false),
            plans: Mutex::default(),
        }))
    }

    /// For the runs from now on, with the same limits as before: the DNS settings of the machine can change.
    pub fn set_wire(&self, wire: Arc<dyn Wire>) {
        *self.0.wire.lock().unwrap_or_else(PoisonError::into_inner) = wire;
    }

    fn wire(&self) -> Arc<dyn Wire> {
        let wire = self.0.wire.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&wire)
    }

    fn policy(&self) -> Option<TargetPolicy> {
        let c = &self.0.config;
        match self.wire().own_addresses() {
            Ok(own) if !own.is_empty() => {
                Some(TargetPolicy::new(own.into_iter().chain(c.own.clone())))
            }
            Ok(_) => None,
            Err(e) => {
                tracing::error!("the own addresses cannot be read, checks are refused: {e}");
                None
            }
        }
    }

    /// Looks the names up and judges the addresses. Contacts nothing but the DNS servers.
    pub async fn plan(&self, by: Caller, requests: Vec<Request>) -> Result<Plan, Refused> {
        if !by.may_check() {
            return Err(Refused::NotAllowed);
        }
        if by != Caller::Background {
            let mut plans = self.0.plans.lock().unwrap_or_else(PoisonError::into_inner);
            while plans.front().is_some_and(|t| t.elapsed() > PLANS_IN) {
                plans.pop_front();
            }
            if plans.len() >= PLANS {
                return Err(Refused::TooOften);
            }
            plans.push_back(Instant::now());
        }
        let c = &self.0.config;
        plan::make(self.wire(), c.source, self.policy(), by, requests)
            .await
            .map_err(|_| Refused::TooManyTargets)
    }

    /// After the click on the shown plan. Write `plan.targets()` into the audit log before.
    pub fn start(&self, plan: Plan) -> Result<Run, Refused> {
        if plan.made.elapsed() > Plan::LASTS {
            return Err(Refused::Expired);
        }
        if self.0.busy.swap(true, Ordering::AcqRel) {
            return Err(Refused::Busy);
        }
        let place = Place(self.0.clone());
        let id = plan.id;
        let (stop, stopped) = watch::channel(false);
        let (send, report) = watch::channel(RunReport {
            id,
            total: plan.jobs.len(),
            observations: plan.known,
            ..RunReport::default()
        });
        tokio::spawn(run_all(
            place,
            self.wire(),
            self.policy(),
            plan.jobs,
            send,
            stopped,
        ));
        Ok(Run { id, report, stop })
    }
}

type Done = (Vec<Observation>, Option<Vec<SocketAddr>>);

async fn run_all(
    place: Place,
    wire: Arc<dyn Wire>,
    policy: Option<TargetPolicy>,
    jobs: Vec<Job>,
    report: watch::Sender<RunReport>,
    stopped: watch::Receiver<bool>,
) {
    let places = Arc::new(Semaphore::new(AT_ONCE));
    let mut running: JoinSet<Done> = JoinSet::new();
    for job in jobs {
        let (shared, places) = (place.0.clone(), places.clone());
        let wire = wire.clone();
        let (policy, stopped) = (policy.clone(), stopped.clone());
        running.spawn(async move {
            let _place = places.acquire_owned().await;
            supervise(&shared.config, wire, policy, job, stopped).await
        });
    }
    while let Some(done) = running.join_next().await {
        let (seen, open) = done.unwrap_or_default();
        report.send_modify(|r| {
            r.done += 1;
            r.observations.extend(seen);
            r.left_open.extend(open.unwrap_or_default());
        });
    }
    drop(place);
    report.send_modify(|r| r.finished = true);
}

/// Returns also when the `Run` is gone.
async fn cancelled(stopped: &mut watch::Receiver<bool>) {
    let _ = stopped.wait_for(|s| *s).await;
}

/// Nobody aborts this task, so its last lines are always reached.
async fn supervise(
    c: &CheckerConfig,
    wire: Arc<dyn Wire>,
    policy: Option<TargetPolicy>,
    job: Job,
    mut stopped: watch::Receiver<bool>,
) -> Done {
    let Job {
        checks,
        endpoint,
        work,
    } = job;
    let target = endpoint.as_ref().map(|e| match work {
        Work::Neighbour(_) => e.host.to_string(),
        _ => e.host.with_port(e.to.first().map_or(0, SocketAddr::port)),
    });
    let b = Bench::new(wire, c.source, target);
    let gone = |b: &Bench| {
        let seen = checks.iter().map(|c| b.not_tested(*c, Why::Cancelled));
        seen.collect::<Vec<_>>()
    };
    if *stopped.borrow() || stopped.has_changed().is_err() {
        return (gone(&b), None);
    }
    // The addresses of the vault may have changed since the plan.
    let allowed = |a: &SocketAddr| policy.as_ref().is_some_and(|p| p.check(a.ip()).is_ok());
    if endpoint.as_ref().is_some_and(|e| !e.to.iter().all(allowed)) {
        return (failed(&b, &checks, Fault::AddressForbidden), None);
    }
    let rules: Vec<OutboundRule> = endpoint.iter().flat_map(rules).collect();
    let mut opened = true;
    for r in &rules {
        // Not cancelled in the middle: an opening that nobody waits for would come after the closing.
        opened = opened && outbound::open(&c.outbound, r).await;
    }
    let seen = if opened {
        let mut task = tokio::spawn(perform(b.clone(), c.root.clone(), endpoint, work));
        let result = tokio::select! {
            r = &mut task => r.map_err(|_| Some(Fault::Internal)),
            () = tokio::time::sleep(LIMIT) => Err(Some(Fault::TimedOut)),
            () = cancelled(&mut stopped) => Err(None),
        };
        task.abort();
        match result {
            Ok(seen) => seen,
            Err(Some(f)) => failed(&b, &checks, f),
            Err(None) => gone(&b),
        }
    } else {
        failed(&b, &checks, Fault::RuleNotOpened)
    };
    let closed = outbound::close_all(&c.outbound, &rules).await;
    let open = (!closed).then(|| rules.iter().map(|r| r.to).collect());
    (seen, open)
}

fn rules(e: &Endpoint) -> impl Iterator<Item = OutboundRule> + '_ {
    e.to.iter().map(|to| OutboundRule {
        id: Uuid::new_v4(),
        to: *to,
        protocol: e.protocol,
        lasts: RULE_LASTS,
    })
}

async fn perform(
    b: Bench,
    root: PathBuf,
    endpoint: Option<Endpoint>,
    work: Work,
) -> Vec<Observation> {
    let Some(e) = endpoint else {
        return match work {
            Work::Machine(data_dir) => machine::machine(&b, root, data_dir).await,
            Work::Network { interface, dhcp } => network::link(&b, &root, &interface, dhcp),
            Work::VaultName { name, address } => network::vault_name(&b, &name, address).await,
            Work::Certificate {
                chain_pem,
                name,
                ca_pem,
            } => certificate::own(&b, &chain_pem, &name, ca_pem.as_deref()),
            // Every other kind of work is made with an endpoint.
            _ => Vec::new(),
        };
    };
    match work {
        Work::Neighbour(check) => network::neighbour(&b, &root, &e.to, check).await,
        Work::TimeServer => ntp::time_server(&b, &e.to).await,
        Work::Controller(check, roots) => {
            directory::controller(&b, &e.to, &e.host, roots, check).await
        }
        Work::LogTarget { roots, sender } => {
            syslog::log_target(&b, &e.to, &e.host, roots, &sender).await
        }
        Work::Backup {
            host_key,
            login,
            path,
        } => sftp::backup(&b, &e.to, host_key, login, &path).await,
        Work::Microsoft {
            check,
            cloud,
            tenant,
            roots,
        } => microsoft::keys(&b, &e.to, check, cloud, &tenant, roots).await,
        Work::Machine(_)
        | Work::Network { .. }
        | Work::VaultName { .. }
        | Work::Certificate { .. } => Vec::new(),
    }
}
