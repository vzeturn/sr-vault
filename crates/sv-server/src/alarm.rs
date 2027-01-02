//! The warnings of the front page for a vault that nobody looks at: each new one becomes one audit record, which the
//! forwarding takes to the log server of the company (docs/tests/sv-server.md, WA).
use crate::error::Fail;
use crate::routes::dashboard;
use crate::state::App;
use std::collections::BTreeMap;
use sv_core::{AuditEvent, Context, KvOp, SecretBytes};
use sv_types::{Outcome, Severity, TimeMs, Warning};

const COLLECTION: &str = "alarm";
const KEY: &str = "warnings";
pub const ACTION: &str = "system.warning";
/// One that comes and goes is told once a day.
const AWAY: TimeMs = 86_400_000;
/// More than these in one look are counted, not named.
const MOST: usize = 50;

/// What was told, and when it was last there.
type Told = BTreeMap<String, TimeMs>;

const fn severity(w: &Warning) -> &'static str {
    match w.severity {
        Severity::Critical => "critical",
        _ => "warning",
    }
}

/// The same warning with another number (days, percent) is the same warning, until it becomes critical.
#[must_use]
pub fn name(w: &Warning) -> String {
    // The name of a machine may have numbers in it ("Kiosk 1"): only what comes after the name is a number of days.
    let (kept, text) = if w.code == dashboard::MACHINE_SECRET {
        let at = w.message.rfind(" ends in ").unwrap_or(w.message.len());
        w.message.split_at(at)
    } else {
        ("", w.message.as_str())
    };
    let mut out = format!("{} {} {kept}", severity(w), w.code);
    for word in text.split(' ') {
        let number = !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit());
        out.push(' ');
        out.push_str(if number { "#" } else { word });
    }
    out
}

fn told(app: &App) -> Result<(Told, Option<u64>), Fail> {
    match app.vault.kv_get(COLLECTION, KEY) {
        Ok(Some(row)) => Ok((
            serde_json::from_slice(row.value.expose()).unwrap_or_default(),
            Some(row.revision),
        )),
        Ok(None) => Ok((Told::new(), Some(0))),
        // Told twice is better than never.
        Err(sv_core::Error::Integrity) => Ok((Told::new(), None)),
        Err(e) => Err(e.into()),
    }
}

/// Writes one record for each warning that was not there before, in one step with the list of what was told.
pub fn look(app: &App) {
    let s = app.vault.status();
    // Before the end of the setup somebody is there, and every warning would be new. In a recovery the list of what was told
    // cannot be read, and an owner has to be there as well.
    let set_up = s.initialised && (s.shares_confirmed || s.new_shares_waiting);
    if s.sealed || s.recovery.is_some() || !set_up {
        return;
    }
    if let Err(f) = tell(app) {
        tracing::error!(code = f.code, "the warnings cannot be looked through");
    }
}

fn tell(app: &App) -> Result<(), Fail> {
    let now = app.now();
    let found = dashboard::unattended(app)?;
    let (mut told, revision) = told(app)?;
    let before = told.clone();
    told.retain(|_, last| now - *last < AWAY);
    let mut events = Vec::new();
    let mut more = 0_usize;
    for w in &found {
        if told.insert(name(w), now).is_some() {
            continue;
        }
        if events.len() == MOST {
            more += 1;
            continue;
        }
        events.push(
            AuditEvent::new(ACTION, Outcome::Failure)
                .target(&w.code, None)
                .detail("severity", severity(w))
                .detail("reason", &w.message),
        );
    }
    if more > 0 {
        let event = AuditEvent::new(ACTION, Outcome::Failure).detail("more", more);
        events.push(event);
    }
    // Without news the times are written only now and then.
    let old = |k: &String, t: &TimeMs| before.get(k).is_none_or(|b| t - b > AWAY / 4);
    let same = told.len() == before.len() && !told.iter().any(|(k, t)| old(k, t));
    if events.is_empty() && same {
        return Ok(());
    }
    let value = serde_json::to_vec(&told).map_err(|_| Fail::internal())?;
    let op = KvOp::Put {
        collection: COLLECTION.into(),
        key: KEY.into(),
        value: SecretBytes::new(value),
        expires_at: None,
        expected: revision,
    };
    app.vault
        .kv_write(&Context::system("alarm"), vec![op], events)?;
    Ok(())
}
