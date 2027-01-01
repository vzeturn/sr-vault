//! The accounts the vault never changes: the fixed names (`NEVER_ROTATED`) and those an administrator added.
//! Read again for every check and every run, so a name counts from the moment it is stored.
use super::{DENY, put, read};
use crate::config_changes::{self, Change, Step};
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::state::App;
use axum::response::Response;
use sv_core::AuditEvent;
use sv_rotate::driver::DenyList;
use sv_types::*;

const KEY: &str = "names";
const MOST: usize = 200;

fn stored(app: &App) -> Result<(Vec<String>, u64), Fail> {
    Ok(read(app, DENY, KEY)?.unwrap_or_default())
}
/// A stored list that cannot be read stops all rotation: it is never "no names".
pub fn list(app: &App) -> Result<DenyList, Fail> {
    Ok(DenyList::new(stored(app)?.0))
}
pub fn settings(app: &App) -> Result<RotationSettings, Fail> {
    Ok(RotationSettings {
        denied_accounts: stored(app)?.0,
    })
}
pub fn set(app: &App, req: &Req, input: RotationSettings) -> Result<Response, Fail> {
    let mut names: Vec<String> = input.denied_accounts;
    names.retain(|n| !n.trim().is_empty());
    names.sort();
    names.dedup();
    let good = names.len() <= MOST
        && names
            .iter()
            .all(|n| n.len() <= 128 && !n.chars().any(char::is_control))
        && DenyList::checked(&names).is_ok();
    if !good {
        return Err(Fail::invalid());
    }
    let _one = app.changes();
    let (old, revision) = stored(app)?;
    let old = RotationSettings {
        denied_accounts: old,
    };
    let event =
        AuditEvent::new("rotation.denied", Outcome::Success).detail("names", names.join(", "));
    let mut ops = vec![put(DENY, KEY, &names, Some(revision))?];
    let new = RotationSettings {
        denied_accounts: names,
    };
    let change = Change {
        what: "denied_accounts",
        old: &old,
        new: &new,
        secrets: &[],
        refs: &[],
        file: None,
    };
    let write = match config_changes::prepare(app, req, change)? {
        Step::Held(held) => return Ok(held),
        Step::Write(write) => write,
    };
    let event = write.mark(event);
    ops.extend(write.ops);
    app.vault.kv_write(&req.ctx, ops, vec![event])?;
    ok(&new)
}
