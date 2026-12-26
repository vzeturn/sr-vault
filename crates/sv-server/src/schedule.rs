//! The daily backup (docs/tests/sv-server.md, K9 to K12).
use crate::backup;
use crate::error::Fail;
use crate::settings::{self, BACKUP};
use crate::state::App;
use std::sync::Arc;
use std::time::Duration;
use sv_core::{AuditEvent, Context};
use sv_types::{Outcome, admin::BackupInfo, admin::BackupSettings};
use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval, sleep};

const MINUTE: i64 = 60_000;
const DAY: i64 = 24 * 60 * MINUTE;
/// After a failure. The next day would be too late, every minute would fill the audit.
const AGAIN_MS: i64 = 60 * MINUTE;
/// The backups of more days than this are a job for the place the files are copied to.
const MOST: u32 = 60;

/// On from the first day: a vault without a backup is worse than one that needs some room.
pub fn settings(app: &App) -> Result<BackupSettings, Fail> {
    if settings::is_damaged::<BackupSettings>(&app.vault, BACKUP)? {
        // Nobody knows how many were to be kept, so as few as possible are removed.
        tracing::error!("the settings of the daily backup are damaged; one is made every day");
        return Ok(BackupSettings {
            enabled: true,
            hour: 2,
            minute: 0,
            keep: MOST,
        });
    }
    let found = settings::get(&app.vault, BACKUP)?;
    Ok(found.unwrap_or(BackupSettings {
        enabled: true,
        hour: 2,
        minute: 0,
        keep: 7,
    }))
}

pub fn check(s: &BackupSettings) -> Result<(), Fail> {
    if s.hour > 23 || s.minute > 59 {
        return Err(Fail::invalid_because(
            "The time is between 00:00 and 23:59.",
        ));
    }
    if !(1..=MOST).contains(&s.keep) {
        return Err(Fail::invalid_because("Between 1 and 60 backups are kept."));
    }
    Ok(())
}

/// The newest time of the day of the settings that is not in the future.
fn last_due(s: &BackupSettings, now: i64) -> i64 {
    let of_day = (i64::from(s.hour) * 60 + i64::from(s.minute)) * MINUTE;
    let today = now.div_euclid(DAY) * DAY + of_day;
    if today > now { today - DAY } else { today }
}

/// Makes the backup of the day when it is time and none was made. `None`: nothing to do.
pub fn look(app: &App) -> Option<Result<BackupInfo, Fail>> {
    let status = app.vault.status();
    if status.sealed
        || status.recovery.is_some()
        || !status.shares_confirmed
        || app.backups.replaced()
    {
        return None;
    }
    let now = app.now();
    if app
        .backups
        .failed_at()
        .is_some_and(|t| (t..t + AGAIN_MS).contains(&now))
    {
        return None;
    }
    let s = match settings(app) {
        Ok(s) if s.enabled => s,
        Ok(_) => {
            app.backups.set_failed(None);
            return None;
        }
        Err(f) => return Some(Err(failed(app, f))),
    };
    let since = last_due(&s, now);
    match backup::newest_scheduled(app, now) {
        Ok(Some(t)) if t >= since => return None,
        Ok(_) => {}
        Err(e) => return Some(Err(failed(app, crate::dispatch::disk(e)))),
    }
    let keep = usize::try_from(s.keep).unwrap_or(1);
    match backup::create(app, &Context::system("schedule"), Some(keep)) {
        Ok(info) => {
            app.backups.set_failed(None);
            Some(Ok(info))
        }
        // Somebody makes one at this moment. The next look comes in a minute.
        Err(f) if f.code == "conflict" => None,
        Err(f) => Some(Err(failed(app, f))),
    }
}

fn failed(app: &App, f: Fail) -> Fail {
    app.backups.set_failed(Some(app.now()));
    tracing::error!(code = f.code, "the daily backup failed");
    let event = AuditEvent::new("backup.failed", Outcome::Failure).detail("code", f.code);
    if let Err(e) = app.vault.record(&Context::system("schedule"), event) {
        tracing::error!(code = e.code(), "the failure is not in the audit");
    }
    f
}

/// A backup may take minutes, so it is not part of the work of every minute.
pub async fn run(app: Arc<App>, mut stopped: watch::Receiver<bool>) {
    // The unseal and the first sign-ins come first.
    tokio::select! {
        _ = stopped.wait_for(|s| *s) => return,
        () = sleep(Duration::from_secs(300)) => {}
    }
    let mut clock = interval(Duration::from_secs(60));
    clock.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stopped.wait_for(|s| *s) => return,
            _ = clock.tick() => {}
        }
        let a = Arc::clone(&app);
        let done = tokio::task::spawn_blocking(move || look(&a).is_some()).await;
        if done.is_err() {
            tracing::error!("the daily backup stopped with a panic");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_time_of_the_day_is_found_on_both_sides() {
        let s = |hour, minute| BackupSettings {
            enabled: true,
            hour,
            minute,
            keep: 1,
        };
        let at = |day: i64, h: i64, m: i64| day * DAY + (h * 60 + m) * MINUTE;
        assert_eq!(last_due(&s(2, 30), at(100, 2, 30)), at(100, 2, 30));
        assert_eq!(last_due(&s(2, 30), at(100, 2, 30) - 1), at(99, 2, 30));
        assert_eq!(last_due(&s(0, 0), at(100, 0, 0)), at(100, 0, 0));
        assert_eq!(last_due(&s(23, 59), at(100, 12, 0)), at(99, 23, 59));
        assert!(check(&s(23, 59)).is_ok());
        for bad in [s(24, 0), s(0, 60)] {
            assert!(check(&bad).is_err());
        }
        for keep in [0, 61] {
            let bad = BackupSettings { keep, ..s(1, 1) };
            assert!(check(&bad).is_err());
        }
    }
}
