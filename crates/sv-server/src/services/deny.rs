//! The accounts the vault never changes: the fixed names (`NEVER_ROTATED`) and those an administrator added.
//! Read again for every check and every run, so a name counts from the moment it is stored.
use super::{DENY, put, read};
use crate::error::Fail;
use crate::state::App;
use sv_core::{AuditEvent, Context};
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
pub fn set(app: &App, ctx: &Context, input: RotationSettings) -> Result<RotationSettings, Fail> {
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
    let (_, revision) = stored(app)?;
    let event =
        AuditEvent::new("rotation.denied", Outcome::Success).detail("names", names.join(", "));
    app.vault.kv_write(
        ctx,
        vec![put(DENY, KEY, &names, Some(revision))?],
        vec![event],
    )?;
    Ok(RotationSettings {
        denied_accounts: names,
    })
}
