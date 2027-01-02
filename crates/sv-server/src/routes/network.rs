//! Network settings of the machine, changed in the browser (SPEC section 10). A change holds only when somebody confirms it
//! on the new address within 120 seconds: the helper of the machine counts the time and takes the old settings back.
//!
//! On the new address the browser has no session. The confirmation therefore carries a random token that only the person who
//! made the change was given, and the helper compares the address on which the connection arrived. The connection has to be
//! newer than the change: with an unchanged address and a wrong gateway an open one still reaches the vault, a new one does not.
use super::settings::{CHANGE, OWNER, READERS, changed};
use super::{Access, NORMAL, Route};
use crate::config_changes::second_person;
use crate::dispatch::{Req, done, ok};
use crate::error::Fail;
use crate::first_owner::NO_MACHINE;
use crate::machine::{Machine, MachineError};
use crate::state::App;
use axum::response::Response;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use sv_auth::crypto::{random_token, same, sha256_hex};
use sv_core::AuditEvent;
use sv_types::{
    NetworkChange, NetworkConfirm, NetworkPending, NetworkSettings, NetworkState, Outcome, TimeMs,
};
use tokio::sync::watch;

/// The answer goes out over the old address before that address goes away.
const ANSWER_FIRST: Duration = Duration::from_secs(2);
const WINDOW_MS: TimeMs = 120_000;
const CONFIRM: &str = "network.confirm";

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/settings/network", READERS, get),
    Route::put("/api/v1/settings/network", OWNER, CHANGE, put).step_up(),
    Route::post(
        "/api/v1/settings/network/confirm",
        Access::Open("carries the token of the change that waits"),
        CONFIRM,
        confirm,
    )
    .json(NORMAL),
];

/// The change that waits. Only in memory: after a restart of the server nobody confirms, and the old settings return.
struct Waiting {
    /// Hash of the token.
    token: String,
    /// Known once the helper has applied the change.
    change: Option<String>,
    old: NetworkSettings,
    new: NetworkSettings,
    until: TimeMs,
    by: String,
}

#[derive(Default)]
pub struct Slot {
    waiting: Mutex<Option<Waiting>>,
    /// Counts the changes that came into use. Every connection notes the number at its start and ends when it changes.
    moves: watch::Sender<u64>,
}

impl Slot {
    fn lock(&self) -> MutexGuard<'_, Option<Waiting>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub fn moves(&self) -> watch::Receiver<u64> {
        self.moves.subscribe()
    }
}

fn state(app: &App, machine: &dyn Machine) -> Result<NetworkState, Fail> {
    let mut slot = app.network.lock();
    // Not applied yet: the helper does not know of it, or is busy with it.
    if let Some(w) = slot.as_ref().filter(|w| w.change.is_none()) {
        return Ok(NetworkState {
            current: w.old.clone(),
            pending: Some(NetworkPending {
                settings: w.new.clone(),
                confirm_before: w.until,
            }),
        });
    }
    let now = machine.network()?;
    let Some(confirm_before) = now.waits_until else {
        *slot = None;
        return Ok(NetworkState {
            current: now.settings,
            pending: None,
        });
    };
    // Without a note of it the change was made at the console; the machine tells only what is in use.
    let current = slot.as_ref().map_or(&now.settings, |w| &w.old).clone();
    Ok(NetworkState {
        current,
        pending: Some(NetworkPending {
            settings: now.settings,
            confirm_before,
        }),
    })
}

fn get(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    let machine = app.hooks.machine.as_deref().ok_or(NO_MACHINE)?;
    ok(&state(app, machine)?)
}

fn put(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let new: NetworkSettings = req.json()?;
    if new.dhcp {
        // Nobody here knows the address that comes, so nobody could confirm on it.
        return Err(Fail::invalid_because(
            "A network with DHCP is set at the console of the machine.",
        ));
    }
    let machine = app.hooks.machine.clone().ok_or(NO_MACHINE)?;
    let _one = app.changes();
    if second_person(app)? {
        // The token belongs to the browser that made the change, and 120 seconds are too short for two persons.
        return Err(Fail::conflict_because(
            "A second person has to approve settings, and a change of the network cannot wait for one. Make it at the console of the machine.",
        ));
    }
    let now = state(app, &*machine)?;
    if now.pending.is_some() {
        return Err(MachineError::Waits.into());
    }
    let old = now.current;
    if new.interface != old.interface {
        return Err(Fail::invalid_because(
            "Another network card is chosen at the console of the machine.",
        ));
    }
    if new == old {
        return Err(Fail::invalid_because("Nothing would change."));
    }
    machine.try_network(&new)?;
    let token = random_token()?;
    let address = |n: &NetworkSettings| n.address.clone().unwrap_or_else(|| "DHCP".to_owned());
    let event = AuditEvent::new(CHANGE, Outcome::Success)
        .target("network", None)
        .detail("changed", changed(&old, &new)?)
        .detail("address_before", address(&old))
        .detail("address_after", address(&new));
    app.vault.record(&req.ctx, event)?;
    let until = app.now() + WINDOW_MS;
    *app.network.lock() = Some(Waiting {
        token: sha256_hex(token.expose().as_bytes()),
        change: None,
        old,
        new: new.clone(),
        until,
        by: req.ctx.actor.display.clone(),
    });
    let (later, settings) = (Arc::clone(app), new.clone());
    let started = std::thread::Builder::new()
        .name("network".to_owned())
        .spawn(move || {
            std::thread::sleep(ANSWER_FIRST);
            apply(&later, &*machine, &settings);
        });
    if started.is_err() {
        *app.network.lock() = None;
        return Err(Fail::internal());
    }
    ok(&NetworkChange {
        pending: NetworkPending {
            settings: new,
            confirm_before: until,
        },
        confirm_token: token.expose().to_owned(),
    })
}

/// The helper writes what came of it to its events, which become audit records.
fn apply(app: &App, machine: &dyn Machine, new: &NetworkSettings) {
    // Takes some seconds, without the lock. Until then the slot says that the change is not in use.
    let result = machine.change_network(new);
    let mut slot = app.network.lock();
    match result {
        Ok(id) => {
            app.network.moves.send_modify(|n| *n += 1);
            if let Some(w) = slot.as_mut() {
                w.change = Some(id);
            }
        }
        Err(e) => {
            tracing::error!(error = ?e, "the network of the machine was not changed");
            *slot = None;
        }
    }
}

fn confirm(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: NetworkConfirm = req.json()?;
    let machine = app.hooks.machine.as_deref().ok_or(NO_MACHINE)?;
    let given = sha256_hex(input.token.as_bytes());
    let mut slot = app.network.lock();
    let Some(w) = slot
        .as_ref()
        .filter(|w| same(given.as_bytes(), w.token.as_bytes()))
    else {
        let who = app.limiter.caller(req.ip);
        app.denials.add(who, "http.refused", "network_token");
        return Err(MachineError::Over.into());
    };
    let Some(change) = &w.change else {
        return Err(Fail::conflict_because(
            "The change is not in use yet. Try again in a few seconds.",
        ));
    };
    if req.moves != *app.network.moves.borrow() {
        return Err(Fail::conflict_because(
            "This connection is older than the change. Try again in a few seconds.",
        ));
    }
    let local = req.local.ok_or_else(Fail::internal)?;
    match machine.confirm_network(change, local) {
        Ok(()) => {}
        Err(e @ MachineError::Over) => {
            *slot = None;
            return Err(e.into());
        }
        Err(MachineError::Refused) => {
            return Err(Fail::conflict_because(
                "The confirmation has to come over the new address. Open the link to the new address.",
            ));
        }
        Err(e) => return Err(e.into()),
    }
    let event = AuditEvent::new(CONFIRM, Outcome::Success)
        .target("network", None)
        .detail("asked_by", &w.by);
    *slot = None;
    drop(slot);
    app.vault.record(&req.ctx, event)?;
    done()
}
