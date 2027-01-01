//! The regular check of the audit chain (docs/tests/sv-server.md, V1 to V3). The check reads one snapshot of the
//! file, so nothing waits for it.
use crate::error::Fail;
use crate::routes::dashboard::warn;
use crate::state::App;
use crate::syslog;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Mutex, PoisonError};
use sv_core::{Context, KvOp, SecretBytes};
use sv_types::{ChainCheck, ChainCheckState, ChainStatus, Severity, Warning};

const HOUR: i64 = 3_600_000;
const EVERY: i64 = 24 * HOUR;
const STALE: i64 = 48 * HOUR;
/// Collection and key of the last result.
pub(crate) const CHAIN: (&str, &str) = ("controls.chain", "last");

#[derive(Default)]
pub struct Controls {
    /// Also kept here: a damaged vault may not take the row.
    last: Mutex<Option<ChainCheck>>,
    tried: Mutex<Option<i64>>,
    /// An evidence file is being made.
    pub(crate) evidence: std::sync::atomic::AtomicBool,
}

/// The newer one of what this process saw and what the vault holds.
pub fn last_chain(app: &App) -> Option<ChainCheck> {
    let stored = app.vault.kv_get(CHAIN.0, CHAIN.1).ok().flatten();
    let stored: Option<ChainCheck> =
        stored.and_then(|i| serde_json::from_slice(i.value.expose()).ok());
    let held = app.controls.last.lock();
    let held = held.unwrap_or_else(PoisonError::into_inner).clone();
    [stored, held].into_iter().flatten().max_by_key(|c| c.time)
}

/// A result from the future is of a clock that was wrong.
fn older_than(last: Option<&ChainCheck>, now: i64, limit: i64) -> bool {
    last.is_none_or(|c| c.time > now || now - c.time > limit)
}

pub fn state(app: &App) -> ChainCheckState {
    let last = last_chain(app);
    ChainCheckState {
        stale: older_than(last.as_ref(), app.now(), STALE),
        last,
    }
}

pub fn keep(app: &App, status: &ChainStatus) {
    app.chain_damaged.store(!status.ok, Relaxed);
    if status.ok {
        app.metrics.chain_good(app.now());
    }
    let check = ChainCheck {
        time: app.now(),
        ok: status.ok,
        checked: status.checked,
        first_bad_seq: status.first_bad_seq,
        compared: status.compared,
    };
    let held = app.controls.last.lock();
    *held.unwrap_or_else(PoisonError::into_inner) = Some(check.clone());
    let Ok(json) = serde_json::to_vec(&check) else {
        return;
    };
    let op = KvOp::Put {
        collection: CHAIN.0.to_owned(),
        key: CHAIN.1.to_owned(),
        value: SecretBytes::new(json),
        expires_at: None,
        expected: None,
    };
    if let Err(e) = app
        .vault
        .kv_write(&Context::system("schedule"), vec![op], Vec::new())
    {
        tracing::error!(code = e.code(), "the result of the chain check is not kept");
    }
}

/// Checks the chain against what the copy outside confirmed and keeps the result. The core writes the audit record.
pub fn check(app: &App, ctx: &Context) -> Result<ChainStatus, Fail> {
    let known = match &app.hooks.outside_copy {
        Some(f) => f(app),
        None => syslog::confirmed(app),
    };
    let found = app.vault.audit_verify(ctx, known.as_ref())?;
    keep(app, &found);
    Ok(found)
}

/// Once a day.
pub fn look(app: &App) {
    let status = app.vault.status();
    if status.sealed || !status.initialised {
        return;
    }
    let now = app.now();
    if !older_than(last_chain(app).as_ref(), now, EVERY) {
        return;
    }
    {
        let tried = app.controls.tried.lock();
        let mut tried = tried.unwrap_or_else(PoisonError::into_inner);
        // A check that cannot run would otherwise be tried every minute.
        if tried.is_some_and(|t| t <= now && now - t < HOUR) {
            return;
        }
        *tried = Some(now);
    }
    if let Err(f) = check(app, &Context::system("schedule")) {
        tracing::error!(code = f.code, "the chain check did not run");
    }
}

pub fn warnings(app: &App, out: &mut Vec<Warning>) -> Result<(), Fail> {
    let found = state(app);
    // After a start nothing but the kept result knows of the damage.
    if found.last.as_ref().is_some_and(|c| !c.ok) && !app.chain_damaged.load(Relaxed) {
        out.push(warn(
            Severity::Critical,
            "chain_broken",
            "The last check of the audit chain found damage.",
        ));
    }
    if found.stale {
        out.push(warn(
            Severity::Warning,
            "chain_unchecked",
            "The audit chain was not checked in the last 48 hours.",
        ));
    }
    Ok(())
}
