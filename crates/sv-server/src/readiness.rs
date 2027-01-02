//! Readiness in the server (docs/readiness.md): runs the checks of the configured targets, keeps the last
//! result and says what follows from it. An address comes only from the settings or from the DNS of an
//! entered domain; a request can only allow one of them, never add one.
mod own;

pub use own::directory_tested;

use crate::error::Fail;
use crate::settings::{self as stored};
use crate::setup::wait;
use crate::state::App;
use crate::{microsoft, outbound, services, syslog};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::Duration;
use sv_core::{AuditEvent, Context, KvOp, SecretBytes};
use sv_readiness::checks::{
    Caller, Checker, CheckerConfig, Cloud, Outbound, OutboundError, OutboundRule, Protocol,
    Refused, Request, Run, SystemWire, Wire,
};
use sv_readiness::watch::next_due;
use sv_readiness::{Area, Check, Observation, Source};
use sv_types::{LdapMode, LdapSettings, Outcome};
use tokio::sync::watch;
use zeroize::Zeroize as _;

pub const RUN: &str = "readiness.run";
const RESULT: &str = "readiness.result";
const COLLECTION: &str = "readiness";
const LAST: &str = "last";
/// The one public sign-in host that the vault itself asks.
const MICROSOFT_TARGET: &str = "login.microsoftonline.com:443";
const DAY_MS: i64 = 24 * 3_600_000;
/// How often the vault looks whether its own run is due.
const TURN: Duration = Duration::from_secs(60);
/// A server that stops waits this long for the end of a run.
const TO_END: Duration = Duration::from_secs(5);
/// A run of the vault itself waits this long after a run started, so that the page of the person who asked can
/// still read it.
const PAGE_READS_MS: i64 = 120_000;

/// The checker of this vault and the run it did last.
#[derive(Default)]
pub struct Desk {
    checker: Mutex<Option<Checker>>,
    /// Held from the look at the last run until the new one is in its place.
    starting: Mutex<()>,
    current: Mutex<Option<Arc<Current>>>,
    /// When the vault looks next by itself. 0: at its first turn.
    next_look: AtomicI64,
    /// When a run of the vault itself last asked Microsoft.
    microsoft_at: AtomicI64,
    /// The addresses of the last record of a run of the vault itself, and its time.
    recorded: Mutex<(BTreeSet<String>, i64)>,
}

pub struct Current {
    pub run: Arc<Run>,
    pub started_at: i64,
    /// Set when the run is over: the time, and whether its results are stored.
    pub end: OnceLock<(i64, bool)>,
    /// Ended by the stop of the server: its results are not stored.
    cut: AtomicBool,
}

impl Desk {
    #[must_use]
    pub fn current(&self) -> Option<Arc<Current>> {
        self.current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// The way out for one check, through the one list of servers that the appliance lets the vault reach. The
/// entry has a time of its own, and a restart of the vault starts from the saved settings alone.
struct Firewall(Weak<App>);

impl Firewall {
    async fn turn(
        &self,
        change: impl FnOnce(&App) -> bool + Send + 'static,
    ) -> Result<(), OutboundError> {
        let app = self.0.upgrade().ok_or(OutboundError)?;
        match tokio::task::spawn_blocking(move || change(&app)).await {
            Ok(true) => Ok(()),
            _ => Err(OutboundError),
        }
    }
}

#[async_trait::async_trait]
impl Outbound for Firewall {
    async fn open(&self, rule: &OutboundRule) -> Result<(), OutboundError> {
        // The list holds TCP only. No check of the vault asks for another.
        if rule.protocol != Protocol::Tcp {
            return Err(OutboundError);
        }
        let (id, to, lasts) = (rule.id, rule.to, rule.lasts);
        self.turn(move |app| outbound::for_check(app, id, to, lasts))
            .await
    }
    async fn close(&self, rule: &OutboundRule) -> Result<(), OutboundError> {
        let id = rule.id;
        self.turn(move |app| outbound::after_check(app, id)).await
    }
}

fn wire(app: &App) -> Result<Arc<dyn Wire>, Fail> {
    if let Some(wire) = &app.hooks.wire {
        return Ok(wire());
    }
    let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let servers: Vec<SocketAddr> = resolv
        .lines()
        .filter_map(|l| l.strip_prefix("nameserver"))
        .filter_map(|l| l.trim().parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect();
    let wire = SystemWire::new(&servers).map_err(|fault| {
        tracing::warn!(fault = fault.id(), "no way to the network for the checks");
        Fail::internal()
    })?;
    Ok(Arc::new(wire))
}

fn checker(app: &Arc<App>) -> Result<Checker, Fail> {
    let mut slot = app
        .readiness
        .checker
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    // The names are asked where the machine asks them now: a change of its DNS servers counts from the next run.
    if let Some(checker) = &*slot {
        checker.set_wire(wire(app)?);
        return Ok(checker.clone());
    }
    let new = Checker::new(CheckerConfig {
        wire: wire(app)?,
        outbound: Arc::new(Firewall(Arc::downgrade(app))),
        source: Source::Vault,
        own: Vec::new(),
        root: "/".into(),
    });
    Ok(slot.insert(new).clone())
}

/// One thing to check and the checks that it answers.
struct Job {
    request: Request,
    covers: fn(Check) -> bool,
}

/// "host:port" of a directory address.
fn ldap_address(url: &str) -> Option<(String, u16)> {
    let lower = url.trim().to_ascii_lowercase();
    let (rest, default) = match lower.strip_prefix("ldaps://") {
        Some(rest) => (rest, 636),
        None => (lower.strip_prefix("ldap://")?, 389),
    };
    let rest = rest.split('/').next().unwrap_or_default();
    let (host, port) = match rest.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (host, port.parse().ok()?),
        _ => (rest, default),
    };
    (!host.is_empty()).then(|| (host.to_owned(), port))
}

/// "DC=corp,DC=example" is the domain "corp.example".
fn domain_of(base_dn: &str) -> Option<String> {
    let parts: Vec<&str> = base_dn
        .split(',')
        .filter_map(|p| p.trim().split_once('='))
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("dc"))
        .map(|(_, v)| v.trim())
        .collect();
    (parts.len() > 1).then(|| parts.join("."))
}

fn some(pem: &str) -> Option<String> {
    (!pem.trim().is_empty()).then(|| pem.to_owned())
}

/// The directory settings without their password.
pub fn ldap(app: &App) -> Result<Option<LdapSettings>, Fail> {
    let mut found = stored::readable::<LdapSettings>(&app.vault, stored::LDAP)?;
    if let Some(s) = &mut found {
        if let Some(password) = &mut s.bind_password {
            password.zeroize();
        }
        s.bind_password = None;
    }
    Ok(found.filter(|s| s.mode != LdapMode::Off))
}

/// The name of the vault that people type: the first that is a DNS name.
fn own_name(app: &App) -> Option<String> {
    app.config
        .tls_names
        .iter()
        .find(|n| n.contains('.') && n.parse::<IpAddr>().is_err())
        .cloned()
}

/// What is configured, as far as `allow` lets the vault connect to it.
fn jobs(app: &App, allow: &dyn Fn(&str) -> bool) -> Result<Vec<Job>, Fail> {
    let mut out = vec![Job {
        request: Request::Machine {
            data_dir: app.config.data_dir.clone(),
        },
        covers: |c| c.area() == Area::Machine,
    }];
    let tls = app.tls.info().map_err(|_| Fail::internal())?;
    let name = own_name(app);
    if let Some(shown) = name
        .clone()
        .or_else(|| app.config.tls_names.first().cloned())
    {
        out.push(Job {
            request: Request::Certificate {
                chain_pem: app.tls.chain_pem(),
                name: shown,
                ca_pem: tls.self_issued.then(|| app.tls.ca_pem().ok()).flatten(),
            },
            covers: |c| c.area() == Area::Certificate,
        });
    }
    if let Some(name) = &name {
        let own = wire(app)?.own_addresses().unwrap_or_default();
        if let Some(address) = own.into_iter().find(|a| !a.is_loopback() && a.is_ipv4()) {
            out.push(Job {
                request: Request::VaultName {
                    name: name.clone(),
                    address,
                },
                covers: |c| matches!(c, Check::DnsForward | Check::DnsReverse),
            });
        }
    }
    if let Some(s) = ldap(app)? {
        // The check speaks to 636 and 389 only; a directory on another port is not checked.
        let hosts: BTreeSet<String> = s
            .urls
            .iter()
            .filter_map(|u| ldap_address(u))
            .filter(|(host, port)| matches!(port, 636 | 389) && allow(&format!("{host}:{port}")))
            .map(|(host, _)| host)
            .collect();
        if !hosts.is_empty() {
            out.push(Job {
                request: Request::Directory {
                    domain: domain_of(&s.base_dn),
                    hosts: hosts.into_iter().collect(),
                    ca_pem: some(&s.ca_pem),
                },
                covers: |c| c.area() == Area::Directory || c == Check::DirectoryClock,
            });
        }
    }
    let log = syslog::settings_shown(app)?;
    let log_address = format!("{}:{}", log.host.to_ascii_lowercase(), log.port);
    if log.enabled && !log.host.is_empty() && allow(&log_address) {
        out.push(Job {
            request: Request::LogTarget {
                host: log.host,
                port: log.port,
                ca_pem: some(&log.ca_pem),
                sender: name.unwrap_or_else(|| "vault".to_owned()),
            },
            covers: |c| c.area() == Area::LogTarget,
        });
    }
    let entra = microsoft::load(app)?;
    if !entra.tenant_id.is_empty() && allow(MICROSOFT_TARGET) {
        out.push(Job {
            request: Request::MicrosoftDirect {
                cloud: Cloud::default(),
                tenant: entra.tenant_id,
                extra_ca_pem: None,
            },
            covers: |c| c.area() == Area::Microsoft,
        });
    }
    Ok(out)
}

/// The addresses that a run may contact, "host:port": what a person is asked to allow.
pub fn entered(app: &App) -> Result<Vec<String>, Fail> {
    let seen = RefCell::new(BTreeSet::new());
    jobs(app, &|target| {
        seen.borrow_mut().insert(target.to_owned());
        false
    })?;
    Ok(seen.into_inner().into_iter().collect())
}

/// A print of the settings behind each area. A result of other settings is not shown: it says nothing
/// about these.
pub fn stamps(app: &App) -> Result<BTreeMap<&'static str, String>, Fail> {
    let print = |v: &dyn erased::Print| sv_auth::crypto::sha256_hex(v.print().as_bytes());
    let directory = ldap(app)?.map(|s| {
        (
            s.urls.clone(),
            s.start_tls,
            s.ca_pem.clone(),
            s.base_dn.clone(),
        )
    });
    let log = syslog::settings_shown(app)?;
    let entra = microsoft::load(app)?;
    let tls = app.tls.info().map_err(|_| Fail::internal())?;
    let names = &app.config.tls_names;
    let mut out = BTreeMap::new();
    for area in Area::ALL {
        let stamp = match area {
            Area::Time | Area::Directory => print(&directory),
            Area::Certificate => print(&(&tls.fingerprint_sha256, names)),
            Area::Network => print(names),
            Area::LogTarget => print(&(log.enabled, &log.host, log.port, &log.ca_pem)),
            Area::Microsoft => print(&(&entra.tenant_id, &entra.client_id)),
            _ => String::new(),
        };
        out.insert(area.id(), stamp);
    }
    Ok(out)
}

mod erased {
    /// JSON of a value, for the print of the settings.
    pub trait Print {
        fn print(&self) -> String;
    }
    impl<T: serde::Serialize> Print for T {
        fn print(&self) -> String {
            serde_json::to_string(self).unwrap_or_default()
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Last {
    seen: Vec<Kept>,
}

#[derive(Serialize, Deserialize)]
struct Kept {
    stamp: String,
    observation: Observation,
}

/// What was stored. A damaged or unreadable record counts as nothing checked.
fn load(app: &App) -> Result<Last, Fail> {
    let item = match app.vault.kv_get(COLLECTION, LAST) {
        Ok(item) => item,
        Err(e) => {
            let fail = Fail::from(e);
            if !fail.damaged() {
                return Err(fail);
            }
            tracing::warn!("the stored results of the checks are damaged");
            None
        }
    };
    let Some(item) = item else {
        return Ok(Last::default());
    };
    Ok(
        serde_json::from_slice(item.value.expose()).unwrap_or_else(|_| {
            tracing::warn!("the stored results of the checks cannot be read");
            Last::default()
        }),
    )
}

fn same_place(a: &Observation, b: &Observation) -> bool {
    a.check == b.check
        && a.target == b.target
        && a.reporter == b.reporter
        && (a.from == Source::Browser) == (b.from == Source::Browser)
}

/// Puts new results in the place of the older ones of the same check, target and viewpoint.
pub fn keep(
    app: &App,
    new: &[Observation],
    stamps: &BTreeMap<&'static str, String>,
    record: bool,
) -> Result<(), Fail> {
    let _one = app.changes();
    let mut last = load(app)?;
    last.seen
        .retain(|k| !new.iter().any(|n| same_place(n, &k.observation)));
    last.seen.extend(new.iter().map(|o| Kept {
        stamp: stamps.get(o.check.area().id()).cloned().unwrap_or_default(),
        observation: o.clone(),
    }));
    let value = serde_json::to_vec(&last).map_err(|_| Fail::internal())?;
    app.vault.kv_write(
        &Context::system("readiness"),
        vec![KvOp::Put {
            collection: COLLECTION.to_owned(),
            key: LAST.to_owned(),
            value: SecretBytes::new(value),
            expires_at: None,
            expected: None,
        }],
        record
            .then(|| AuditEvent::new(RESULT, Outcome::Success).detail("results", new.len()))
            .into_iter()
            .collect(),
    )?;
    Ok(())
}

/// All that is known now: the stored results of the settings as they are, and what the vault knows about
/// its own people and keys.
pub fn known(app: &App) -> Result<Vec<Observation>, Fail> {
    let stamps = stamps(app)?;
    let mut all: Vec<Observation> = load(app)?
        .seen
        .into_iter()
        .filter(|k| {
            stamps.get(k.observation.check.area().id()) == Some(&k.stamp)
                && k.observation.is_valid()
        })
        .map(|k| k.observation)
        .collect();
    let own = own::facts(app, &all)?;
    all.extend(own);
    Ok(all)
}

/// What a person or the vault itself asks to check.
pub struct Ask<'a> {
    pub by: Caller,
    /// Who the record of the run names.
    pub ctx: &'a Context,
    /// Empty: all.
    pub checks: &'a [Check],
    /// None: every configured target (the run of the vault itself).
    pub targets: Option<&'a [String]>,
    /// Leave the sign-in host of Microsoft alone this time.
    pub without_microsoft: bool,
}

/// Starts a run. The record with the addresses is written before anything is contacted.
pub fn launch(app: &Arc<App>, ask: &Ask) -> Result<Arc<Current>, Fail> {
    let busy = || Fail::conflict_because("A run of the checks is under way.");
    let desk = &app.readiness;
    let _starting = desk.starting.try_lock().map_err(|_| busy())?;
    if desk.current().is_some_and(|c| c.end.get().is_none()) {
        return Err(busy());
    }
    let allowed: Option<BTreeSet<String>> = ask
        .targets
        .map(|t| t.iter().map(|t| t.trim().to_ascii_lowercase()).collect());
    let allow = |target: &str| {
        allowed.as_ref().is_none_or(|a| a.contains(target))
            && !(ask.without_microsoft && target == MICROSOFT_TARGET)
    };
    let stamps = stamps(app)?;
    let requests: Vec<Request> = jobs(app, &allow)?
        .into_iter()
        .filter(|job| ask.checks.is_empty() || ask.checks.iter().any(|c| (job.covers)(*c)))
        .map(|job| job.request)
        .collect();
    let checker = checker(app)?;
    let refused = |r: Refused| match r {
        Refused::NotAllowed => Fail::forbidden(),
        Refused::Busy => busy(),
        Refused::TooOften => Fail::rate_limited(Duration::from_secs(600)),
        Refused::TooManyTargets | Refused::Expired => Fail::invalid(),
    };
    let plan = wait(checker.plan(ask.by.clone(), requests)).map_err(refused)?;
    let targets: BTreeSet<String> = plan
        .targets()
        .iter()
        .map(|t| format!("{}:{}", t.host, t.port))
        .collect();
    // A run that a person asked for is always recorded. A run of the vault itself is recorded when it has an
    // address that the last record did not name, and once a day: else the log holds the same line all day.
    let now = app.now();
    let background = matches!(ask.by, Caller::Background);
    let record = !background || {
        let last = desk.recorded.lock().unwrap_or_else(PoisonError::into_inner);
        !targets.is_subset(&last.0) || now - last.1 >= DAY_MS
    };
    if record {
        let named = targets.iter().cloned().collect::<Vec<_>>().join(" ");
        app.vault.record(
            ask.ctx,
            AuditEvent::new(RUN, Outcome::Success).detail("targets", named),
        )?;
        if background {
            *desk.recorded.lock().unwrap_or_else(PoisonError::into_inner) = (targets, now);
        }
    }
    let run = Arc::new(checker.start(plan).map_err(refused)?);
    let current = Arc::new(Current {
        run,
        started_at: app.now(),
        end: OnceLock::new(),
        cut: AtomicBool::new(false),
    });
    *desk.current.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&current));
    let (app, over) = (Arc::clone(app), Arc::clone(&current));
    tokio::runtime::Handle::current().spawn(async move {
        let report = over.run.finished().await;
        if over.cut.load(Ordering::Relaxed) {
            drop(app);
            let _ = over.end.set((0, false));
            return;
        }
        let target = Arc::clone(&app);
        let saved = tokio::task::spawn_blocking(move || {
            keep(&target, &report.observations, &stamps, record)
        })
        .await;
        let saved = matches!(saved, Ok(Ok(())));
        if !saved {
            tracing::warn!("the results of the checks were not stored");
        }
        let now = app.now();
        drop(app);
        let _ = over.end.set((now, saved));
    });
    Ok(current)
}

/// A run of the vault itself while it is open: configured targets only, every 15 to 20 minutes, Microsoft once a
/// day (docs/readiness.md, "In the background").
pub fn background_run(app: &Arc<App>) -> Result<Option<Arc<Current>>, Fail> {
    let desk = &app.readiness;
    let status = app.vault.status();
    let now = app.now();
    if !status.initialised
        || status.sealed
        || now < desk.next_look.load(Ordering::Relaxed)
        || desk
            .current()
            .is_some_and(|c| now - c.started_at < PAGE_READS_MS)
    {
        return Ok(None);
    }
    let random = u32::from_le_bytes(services::random()?);
    // Set first: a run that cannot start is tried again at its next time, not every minute.
    let next = next_due(Check::LogConnection, now, random);
    desk.next_look.store(next, Ordering::Relaxed);
    let asked = desk.microsoft_at.load(Ordering::Relaxed);
    let microsoft = asked == 0 || now - asked >= DAY_MS;
    let run = launch(
        app,
        &Ask {
            by: Caller::Background,
            ctx: &Context::system("readiness"),
            checks: &[],
            targets: None,
            without_microsoft: !microsoft,
        },
    )?;
    if microsoft {
        desk.microsoft_at.store(now, Ordering::Relaxed);
    }
    Ok(Some(run))
}

/// The server stops: a run ends with it, so its ways close. What it did not reach takes no result of before away.
async fn end(app: &App) {
    let Some(current) = app.readiness.current() else {
        return;
    };
    current.cut.store(true, Ordering::Relaxed);
    current.run.cancel();
    let over = async {
        while current.end.get().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    if tokio::time::timeout(TO_END, over).await.is_err() {
        tracing::warn!("the checks did not end with the server");
    }
}

pub async fn background(app: Arc<App>, mut stopped: watch::Receiver<bool>) {
    let started = Arc::clone(&app);
    if let Err(e) = tokio::task::spawn_blocking(move || outbound::at_start(&started)).await {
        tracing::error!(error = %e, "the ways of before the restart were not closed");
    }
    let mut clock = tokio::time::interval(TURN);
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            // The guard of `wait_for` must not live over the awaits of the other branch.
            () = async { let _ = stopped.wait_for(|s| *s).await; } => return end(&app).await,
            _ = clock.tick() => {
                let app = Arc::clone(&app);
                match tokio::task::spawn_blocking(move || background_run(&app).map(|_| ())).await {
                    Ok(Ok(())) => {}
                    Ok(Err(f)) => tracing::warn!(error = ?f, "the checks did not start by themselves"),
                    Err(e) => tracing::warn!(error = %e, "the checks of the vault stopped"),
                }
            }
        }
    }
}
