//! How long audit records are kept online. A wish and a warning only: nothing here removes a record.
use crate::error::Fail;
use crate::routes::dashboard::warn;
use crate::settings;
use crate::space;
use crate::state::App;
use sv_core::Context;
use sv_types::{Retention, Severity, Warning};

pub const SETTING: &str = "retention";
pub const MIN_DAYS: u32 = 400;
pub const MAX_DAYS: u32 = 3650;
const DEFAULT_DAYS: u32 = 2555;
const DAY: i64 = 86_400_000;
/// The newest records give the size of one.
const SAMPLE: u64 = 200;

/// While the record is damaged the longest time counts: that may be what it said.
pub fn kept(app: &App) -> Result<Retention, Fail> {
    if settings::is_damaged::<Retention>(&app.vault, SETTING)? {
        return Ok(Retention { days: MAX_DAYS });
    }
    let found = settings::get(&app.vault, SETTING)?;
    Ok(found.unwrap_or(Retention { days: DEFAULT_DAYS }))
}

/// Whether `free` bytes take the records still to come, at the pace of the `count` records of the last `span`.
/// Less than a week says nothing of a pace: the work of setting up is not every day.
fn holds(count: u64, span: i64, bytes: u64, days: u32, free: u64) -> bool {
    let span = u128::from(span.max(7 * DAY).unsigned_abs());
    let all = u128::from(count) * u128::from(days) * u128::from(DAY.unsigned_abs()) / span;
    all.saturating_sub(u128::from(count))
        .saturating_mul(u128::from(bytes))
        <= u128::from(free)
}

/// A guess from the records there are. A disk that cannot be looked at warns too.
pub fn warnings(app: &App, out: &mut Vec<Warning>) -> Result<(), Fail> {
    let ctx = Context::system("retention");
    let head = app.vault.audit_head()?.seq;
    let first = app.vault.audit_since(&ctx, 0, 1)?;
    let last = app
        .vault
        .audit_since(&ctx, head.saturating_sub(SAMPLE - 1), 200)?;
    let (Some(first), Some(newest)) = (first.first(), last.last()) else {
        return Ok(());
    };
    let mut size = 0;
    for r in &last {
        size += serde_json::to_vec(r).map_err(|_| Fail::internal())?.len();
    }
    // Twice the text: what the store adds around a record.
    let bytes = 2 * (size / last.len()) as u64;
    let count = head.saturating_sub(first.seq).saturating_add(1);
    let span = newest.time.saturating_sub(first.time);
    let days = kept(app)?.days;
    let free =
        space::free(&app.config.data_dir).map(|f| f.saturating_sub(space::reserve(&app.config)));
    if !free.is_ok_and(|free| holds(count, span, bytes, days, free)) {
        out.push(warn(
            Severity::Warning,
            "retention_disk",
            "The disk will not hold the audit records for as long as they are to be kept online.",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{DAY, holds};

    #[test]
    fn the_pace_of_the_records_says_whether_the_disk_holds_them() {
        // 100 records a day of 1000 bytes for 1000 days, 10 days of them written.
        let need = (100 * 1000 - 1000) * 1000;
        assert!(holds(1000, 10 * DAY, 1000, 1000, need));
        assert!(!holds(1000, 10 * DAY, 1000, 1000, need - 1));
        // A burst of one hour counts as one week.
        assert!(holds(700, DAY / 24, 1000, 400, (40_000 - 700) * 1000));
        // Old records beyond the time to keep need no room.
        assert!(holds(1000, 5000 * DAY, 1000, 400, 0));
        assert!(!holds(u64::MAX, 0, u64::MAX, u32::MAX, u64::MAX - 1));
    }
}
