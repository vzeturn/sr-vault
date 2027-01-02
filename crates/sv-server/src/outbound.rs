//! The servers that the vault itself contacts (SPEC, D9): the directory and the log server of the settings, the servers
//! whose passwords it changes, and the key addresses of the issuers that machines trust.
//!
//! On the appliance the firewall lets nothing out that nobody has named. So the machine is told the addresses of these
//! servers: after a change, before a test with values that are not saved yet, and every minute, because a name can get
//! another address. The machine keeps its last list, also over a restart. After sealing the vault sends it once more
//! without the ways of checks, and a vault that starts sealed closes everything until it opens.
use crate::machine::Machine;
use crate::services::{self, SERVICE};
use crate::settings::{self, LDAP};
use crate::setup::wait;
use crate::state::App;
use crate::syslog;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use sv_appliance::config::{MAX_SERVERS, Outbound};
use sv_auth::ldap::host_and_port;
use sv_types::LdapMode;
use sv_types::admin::JwtTrust;
use tokio::task::JoinSet;
use uuid::Uuid;

/// How long the servers of a test stay reachable: the test ends in this time, and nobody has saved them.
const FOR_TEST: Duration = Duration::from_secs(120);
/// The longest wait for the name servers. They are asked for all names at once.
const NAMES: Duration = Duration::from_secs(5);
/// A machine that did not close the ways of checks is asked again after the first time, then ever more seldom.
const AGAIN: (Duration, Duration) = (Duration::from_secs(2), Duration::from_secs(300));

/// Name or address, and port.
pub type Server = (String, u16);
/// The addresses of each name.
type Found = BTreeMap<String, Vec<IpAddr>>;

#[derive(Default)]
struct State {
    /// What each name meant last. A name server that is silent for a moment closes no way.
    known: Found,
    tested: Option<(Instant, Vec<Server>)>,
    /// One way for each running check of the environment, until its time.
    checks: BTreeMap<Uuid, (Instant, SocketAddr)>,
    /// The saved servers of the last list: what stays open when the vault seals.
    kept: Option<Vec<SocketAddr>>,
}

/// Held for a whole turn, so the list that arrives last is the one of the newest settings.
#[derive(Default)]
pub struct Ways(Mutex<State>);

impl Ways {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Only what is needed here: the password of the account stays out of it.
#[derive(Deserialize)]
struct Directory {
    mode: LdapMode,
    urls: Vec<String>,
}

/// A service for rotation. Its other fields stay out: a type that this version does not know shuts nobody out.
#[derive(Deserialize)]
struct Service {
    instances: Vec<Instance>,
}
#[derive(Deserialize)]
struct Instance {
    host: String,
    port: Option<u16>,
}

/// After a change and every minute. A machine that does not do it is asked again a minute later.
pub fn refresh(app: &App) {
    let Some(m) = &app.hooks.machine else {
        return;
    };
    // Before the turn: a name that stays silent holds nobody up.
    let mut asked = saved(app).unwrap_or_default();
    asked.extend(app.ways_out.lock().tested.iter().flat_map(|t| t.1.clone()));
    let found = wait(look_up(&asked));
    turn(app, m.as_ref(), &mut app.ways_out.lock(), found, None);
}

/// The same for a caller who cannot wait for the name servers and the machine.
pub fn refresh_soon(app: &Arc<App>) {
    if app.hooks.machine.is_none() {
        return;
    }
    let app = Arc::clone(app);
    tokio::runtime::Handle::current().spawn_blocking(move || refresh(&app));
}

fn shut(app: &App) -> bool {
    let s = app.vault.status();
    s.sealed || !s.initialised
}

/// The machine keeps its list over a restart of the server, also after a kill: what a check left open is closed
/// here. A vault that is sealed closes everything; the saved ways open when it is unsealed. An open vault that cannot
/// read its settings leaves everything as it is.
pub fn at_start(app: &Arc<App>) {
    if shut(app) {
        app.ways_out.lock().kept = Some(vec![]);
        after_seal(app);
    } else {
        refresh(app);
    }
}

/// Call when the keys are gone: the ways of running checks close, the saved ones stay. The seal does not wait for it,
/// because the machine may be busy or silent. It is asked until it has done it, or the vault is open again.
pub fn after_seal(app: &Arc<App>) {
    if app.hooks.machine.is_none() {
        return;
    }
    let app = Arc::downgrade(app);
    std::thread::spawn(move || {
        let mut pause = AGAIN.0;
        while let Some(app) = app.upgrade() {
            if checks_closed(&app) {
                return;
            }
            drop(app);
            std::thread::sleep(pause);
            pause = (pause * 2).min(AGAIN.1);
        }
    });
}

/// True: there is nothing left to do here.
fn checks_closed(app: &App) -> bool {
    let Some(m) = &app.hooks.machine else {
        return true;
    };
    let mut state = app.ways_out.lock();
    // A way of a check that was opened while the vault sealed is in the list of before; from now on none opens.
    if !shut(app) {
        return true;
    }
    state.checks.clear();
    state.tested = None;
    let Some(kept) = &state.kept else {
        return true;
    };
    let done = m.let_out(kept);
    if let Err(e) = &done {
        tracing::error!(error = ?e, "the machine did not close the ways of the checks");
    }
    done.is_ok()
}

/// The way for one check of the environment: this address only, for `lasts` at most. False: it is not open, and
/// nothing of it stays behind.
pub fn for_check(app: &App, id: Uuid, to: SocketAddr, lasts: Duration) -> bool {
    let Some(m) = &app.hooks.machine else {
        return true;
    };
    let mut state = app.ways_out.lock();
    state.checks.insert(id, (Instant::now() + lasts, to));
    let open = turn(app, m.as_ref(), &mut state, Found::new(), Some(id));
    // An address that cannot be opened fails this check alone: the next list is without it.
    if !open && state.checks.remove(&id).is_some() {
        turn(app, m.as_ref(), &mut state, Found::new(), None);
    }
    open
}

/// The check is over. False: the machine did not take the way away; the next turn tries again.
pub fn after_check(app: &App, id: Uuid) -> bool {
    let Some(m) = &app.hooks.machine else {
        return true;
    };
    let mut state = app.ways_out.lock();
    state.checks.remove(&id);
    turn(app, m.as_ref(), &mut state, Found::new(), None)
}

/// Before a test: these servers too, for a short time. The servers of the test before are no longer needed.
pub fn for_test(app: &App, servers: Vec<Server>) {
    app.ways_out.lock().tested = Some((Instant::now() + FOR_TEST, servers));
    refresh(app);
}

#[must_use]
pub fn of_directory(urls: &[String]) -> Vec<Server> {
    urls.iter().filter_map(|u| host_and_port(u)).collect()
}

/// True: the machine has the list of now, and the way of the check `asking` is in it. `found`: the
/// names that were asked just now; for the others the address of before counts.
fn turn(
    app: &App,
    machine: &dyn Machine,
    state: &mut State,
    found: Found,
    asking: Option<Uuid>,
) -> bool {
    // Sealed: what is open stays.
    let Some(mut servers) = saved(app) else {
        return false;
    };
    let now = Instant::now();
    state.checks.retain(|_, (until, _)| *until > now);
    if state.tested.as_ref().is_some_and(|t| t.0 <= Instant::now()) {
        state.tested = None;
    }
    // The saved ones come first: a test cannot push them out.
    let own = servers.len();
    servers.extend(state.tested.iter().flat_map(|t| t.1.clone()));
    state.known.extend(found);
    state
        .known
        .retain(|name, _| servers.iter().any(|s| s.0 == *name));
    let mut kept = addresses(&servers[..own], &state.known);
    kept.truncate(MAX_SERVERS);
    state.kept = Some(kept);
    let mut list = addresses(&servers, &state.known);
    if list.len() > MAX_SERVERS {
        tracing::error!(
            "the servers of the settings have too many addresses; the last ones stay closed"
        );
        list.truncate(MAX_SERVERS);
    }
    // After the saved ones, so that a check can never push one of them out; the older check before the newer.
    let mut checks: Vec<_> = state.checks.iter().collect();
    checks.sort_by_key(|(_, (until, _))| *until);
    let mut all_in = true;
    for (id, (_, at)) in checks {
        let at = SocketAddr::new(at.ip().to_canonical(), at.port());
        if list.contains(&at) {
            continue;
        }
        if Outbound::server(at.ip(), at.port()).is_some() && list.len() < MAX_SERVERS {
            list.push(at);
        } else if asking == Some(*id) {
            all_in = false;
        }
    }
    if let Err(e) = machine.let_out(&list) {
        tracing::error!(error = ?e, "the machine did not open the ways to the servers of the settings");
        return false;
    }
    all_in
}

fn saved(app: &App) -> Option<Vec<Server>> {
    let directory = settings::readable::<Directory>(&app.vault, LDAP).ok()?;
    let log = syslog::settings_shown(app).ok()?;
    let mut out = match directory {
        Some(d) if d.mode != LdapMode::Off => of_directory(&d.urls),
        _ => vec![],
    };
    if log.enabled {
        out.push((log.host.trim().to_owned(), log.port));
    }
    out.extend(crate::acme::server(app));
    out.extend(crate::outside::server(app));
    // Not readable now: what is open stays.
    let rows = services::all::<serde_json::Value>(app, SERVICE).ok()?;
    out.extend(
        rows.into_iter()
            .flat_map(|(id, row, _)| of_service(&id, row)),
    );
    // Last: when there are too many, the directory and the log server stay.
    let machines = app.auth().ok().and_then(|a| a.machines.list().ok());
    out.extend(
        machines
            .into_iter()
            .flatten()
            .filter_map(|m| issuer_server(m.jwt.as_ref()?)),
    );
    Some(out)
}

/// Every instance with its port. One damaged row closes only its own way, not those of everybody else.
fn of_service(id: &str, row: serde_json::Value) -> Vec<Server> {
    let Ok(row) = serde_json::from_value::<Service>(row) else {
        tracing::error!(id, "a service cannot be read: no way out is opened for it");
        return vec![];
    };
    let server = |i: Instance| Some((i.host.trim_matches(['[', ']']).to_owned(), i.port?));
    row.instances.into_iter().filter_map(server).collect()
}

fn issuer_server(trust: &JwtTrust) -> Option<Server> {
    let address = url::Url::parse(&trust.jwks_url).ok()?;
    Some((
        address.host_str()?.trim_matches(['[', ']']).to_owned(),
        address.port_or_known_default()?,
    ))
}

/// The names that have an address now.
async fn look_up(servers: &[Server]) -> Found {
    let names: BTreeSet<&String> = servers.iter().map(|s| &s.0).collect();
    let mut asked = JoinSet::new();
    for name in names {
        let name = name.clone();
        asked.spawn(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await;
            let ips = found
                .map(|l| l.map(|a| a.ip()).collect())
                .unwrap_or_default();
            (name, ips)
        });
    }
    let mut out = BTreeMap::new();
    let all = async {
        while let Some(one) = asked.join_next().await {
            if let Ok((name, ips)) = one {
                out.insert(name, ips);
            }
        }
    };
    let _ = tokio::time::timeout(NAMES, all).await;
    out.retain(|_, ips: &mut Vec<IpAddr>| !ips.is_empty());
    out
}

/// Every address once. What is no other machine is left out: a name may point anywhere.
fn addresses(servers: &[Server], known: &Found) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = vec![];
    for (name, port) in servers {
        for ip in known.get(name).into_iter().flatten() {
            let at = SocketAddr::new(ip.to_canonical(), *port);
            if Outbound::server(at.ip(), at.port()).is_some() && !out.contains(&at) {
                out.push(at);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// K5
    #[test]
    fn the_server_of_a_key_address_is_named_and_pasted_keys_name_none() {
        let of = |url: &str| {
            issuer_server(&JwtTrust {
                jwks_url: url.to_owned(),
                ..JwtTrust::default()
            })
        };
        let server = |host: &str, port| Some((host.to_owned(), port));
        assert_eq!(of("https://keys.example/jwks"), server("keys.example", 443));
        assert_eq!(
            of("https://keys.example:8443/k"),
            server("keys.example", 8443)
        );
        assert_eq!(of("https://[fd00::7]:6443/openid"), server("fd00::7", 6443));
        assert_eq!(of(""), None);
    }
}
