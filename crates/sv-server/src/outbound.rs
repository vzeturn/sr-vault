//! The servers that the vault itself contacts (SPEC, D9): the directory and the log server of the settings.
//!
//! On the appliance the firewall lets nothing out that nobody has named. So the machine is told the addresses of these
//! servers: after a change, before a test with values that are not saved yet, and every minute, because a name can get
//! another address. The machine keeps its last list, also over a restart, so a sealed vault needs to say nothing.
use crate::machine::Machine;
use crate::settings::{self, LDAP};
use crate::setup::wait;
use crate::state::App;
use crate::syslog;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use sv_appliance::config::{MAX_SERVERS, Outbound};
use sv_auth::ldap::host_and_port;
use sv_types::LdapMode;
use tokio::task::JoinSet;

/// How long the servers of a test stay reachable: the test ends in this time, and nobody has saved them.
const FOR_TEST: Duration = Duration::from_secs(120);
/// The longest wait for the name servers. They are asked for all names at once.
const NAMES: Duration = Duration::from_secs(5);

/// Name or address, and port.
pub type Server = (String, u16);

#[derive(Default)]
struct State {
    /// What each name meant last. A name server that is silent for a moment closes no way.
    known: BTreeMap<String, Vec<IpAddr>>,
    tested: Option<(Instant, Vec<Server>)>,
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

/// After a change and every minute. A machine that does not do it is asked again a minute later.
pub fn refresh(app: &App) {
    if let Some(m) = &app.hooks.machine {
        turn(app, m.as_ref(), &mut app.ways_out.lock());
    }
}

/// Before a test: these servers too, for a short time. The servers of the test before are no longer needed.
pub fn for_test(app: &App, servers: Vec<Server>) {
    if let Some(m) = &app.hooks.machine {
        let mut state = app.ways_out.lock();
        state.tested = Some((Instant::now() + FOR_TEST, servers));
        turn(app, m.as_ref(), &mut state);
    }
}

#[must_use]
pub fn of_directory(urls: &[String]) -> Vec<Server> {
    urls.iter().filter_map(|u| host_and_port(u)).collect()
}

fn turn(app: &App, machine: &dyn Machine, state: &mut State) {
    // Sealed: what is open stays.
    let Some(mut servers) = saved(app) else {
        return;
    };
    if state.tested.as_ref().is_some_and(|t| t.0 <= Instant::now()) {
        state.tested = None;
    }
    // The saved ones come first: a test cannot push them out.
    servers.extend(state.tested.iter().flat_map(|t| t.1.clone()));
    let found = wait(look_up(&servers));
    let list = addresses(&servers, found, &mut state.known);
    if let Err(e) = machine.let_out(&list) {
        tracing::error!(error = ?e, "the machine did not open the ways to the servers of the settings");
    }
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
    Some(out)
}

/// The names that have an address now.
async fn look_up(servers: &[Server]) -> BTreeMap<String, Vec<IpAddr>> {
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
fn addresses(
    servers: &[Server],
    found: BTreeMap<String, Vec<IpAddr>>,
    known: &mut BTreeMap<String, Vec<IpAddr>>,
) -> Vec<SocketAddr> {
    known.extend(found);
    known.retain(|name, _| servers.iter().any(|s| s.0 == *name));
    let mut out: Vec<SocketAddr> = vec![];
    for (name, port) in servers {
        for ip in known.get(name).into_iter().flatten() {
            let at = SocketAddr::new(ip.to_canonical(), *port);
            if Outbound::server(at.ip(), at.port()).is_some() && !out.contains(&at) {
                out.push(at);
            }
        }
    }
    if out.len() > MAX_SERVERS {
        tracing::error!(
            "the servers of the settings have too many addresses; the last ones stay closed"
        );
        out.truncate(MAX_SERVERS);
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn s(name: &str, port: u16) -> Server {
        (name.to_owned(), port)
    }
    fn at(name: &str, ips: &[&str]) -> BTreeMap<String, Vec<IpAddr>> {
        let ips = ips.iter().map(|i| i.parse().unwrap()).collect();
        BTreeMap::from([(name.to_owned(), ips)])
    }
    fn text(l: &[SocketAddr]) -> Vec<String> {
        l.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn a_name_that_is_not_found_for_a_moment_keeps_its_address() {
        let mut known = BTreeMap::new();
        let dc = [s("dc1.corp.example", 636)];
        let l = addresses(&dc, at("dc1.corp.example", &["10.0.0.5"]), &mut known);
        assert_eq!(text(&l), ["10.0.0.5:636"]);
        let l = addresses(&dc, BTreeMap::new(), &mut known);
        assert_eq!(text(&l), ["10.0.0.5:636"]);
        // Another address takes the place of the old one.
        let l = addresses(&dc, at("dc1.corp.example", &["10.0.0.6"]), &mut known);
        assert_eq!(text(&l), ["10.0.0.6:636"]);
        // No longer in the settings: forgotten.
        assert!(addresses(&[], BTreeMap::new(), &mut known).is_empty());
        assert!(known.is_empty());
    }

    #[test]
    fn attack_a_name_that_points_to_the_machine_itself_or_to_many_opens_nothing_more() {
        let mut known = BTreeMap::new();
        let ips = [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "10.0.0.5",
            "::ffff:10.0.0.5",
        ];
        let l = addresses(&[s("x", 636)], at("x", &ips), &mut known);
        assert_eq!(text(&l), ["10.0.0.5:636"]);
        assert!(addresses(&[s("x", 0)], BTreeMap::new(), &mut known).is_empty());
        let many: Vec<String> = (0..300)
            .map(|i| format!("10.1.{}.{}", i / 256, i % 256))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let l = addresses(&[s("dc", 636), s("x", 1)], at("x", &many), &mut known);
        assert_eq!(l.len(), MAX_SERVERS);
    }

    #[tokio::test]
    async fn addresses_need_no_name_server_and_a_wrong_name_is_left_out() {
        let found = look_up(&[
            s("10.0.0.5", 636),
            s("2001:db8::5", 636),
            s("no-such-name.invalid", 636),
        ])
        .await;
        assert_eq!(
            found.keys().collect::<Vec<_>>(),
            ["10.0.0.5", "2001:db8::5"]
        );
    }
}
