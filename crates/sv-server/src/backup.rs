//! Backups: made, kept, listed and handed out (docs/tests/sv-server.md, K). [`crate::restore`] puts one back,
//! [`crate::schedule`] makes one every day.
use crate::dispatch::disk;
use crate::error::Fail;
use crate::routes::dashboard::warn;
use crate::state::App;
use crate::{schedule, space};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{BufWriter, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError, TryLockError};
use sv_core::{AuditEvent, Context, Error};
use sv_types::{Outcome, Severity, Warning, admin::BackupInfo};

const DAY: i64 = 24 * 3_600_000;
const PART: &str = "part-";

#[derive(Default)]
pub struct Backups {
    /// Held while one is made.
    one: Mutex<()>,
    /// The last daily backup failed at this time.
    failed: Mutex<Option<i64>>,
    pub(crate) step: Mutex<crate::restore::Step>,
}

impl Backups {
    pub fn failed_at(&self) -> Option<i64> {
        *self.failed.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub fn set_failed(&self, at: Option<i64>) {
        *self.failed.lock().unwrap_or_else(PoisonError::into_inner) = at;
    }
}

/// The file beside a backup. The daily ones and those of people do not push each other out.
#[derive(Serialize, Deserialize)]
struct Kept {
    #[serde(flatten)]
    info: BackupInfo,
    #[serde(default)]
    scheduled: bool,
}

/// Only letters and digits of a UUID, so a name from outside stays in the folder.
fn paths(app: &App, id: &str) -> Option<(PathBuf, PathBuf)> {
    let good = id.len() == 36 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    let dir = app.config.backups();
    good.then(|| {
        (
            dir.join(format!("{id}.svbak")),
            dir.join(format!("{id}.json")),
        )
    })
}

pub fn list(app: &App) -> std::io::Result<Vec<BackupInfo>> {
    Ok(kept(app)?.into_iter().map(|b| b.info).collect())
}

/// The daily ones, the oldest first.
pub(crate) fn scheduled(app: &App) -> std::io::Result<Vec<BackupInfo>> {
    let daily = kept(app)?.into_iter().rev().filter(|b| b.scheduled);
    Ok(daily.map(|b| b.info).collect())
}

/// Of the daily ones. A time in the future is of a clock that was wrong.
pub fn newest_scheduled(app: &App, now: i64) -> std::io::Result<Option<i64>> {
    let all = kept(app)?.into_iter().filter(|b| b.scheduled);
    Ok(all.map(|b| b.info.created_at).filter(|t| *t <= now).max())
}

/// The newest first. Files without a complete description do not count.
fn kept(app: &App) -> std::io::Result<Vec<Kept>> {
    let entries = match fs::read_dir(app.config.backups()) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        other => other?,
    };
    let mut out = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let found: Option<Kept> = serde_json::from_slice(&fs::read(&path)?).ok();
        let named = |b: &Kept| path.file_stem().is_some_and(|n| n == b.info.id.as_str());
        match found.filter(named) {
            Some(i) if path.with_extension("svbak").is_file() => out.push(i),
            _ => tracing::warn!("the folder of the backups holds an incomplete one"),
        }
    }
    out.sort_by_key(|b| std::cmp::Reverse(b.info.created_at));
    Ok(out)
}

pub fn open(app: &App, id: &str) -> Result<File, Fail> {
    let (file, info) = paths(app, id).ok_or_else(Fail::not_found)?;
    if !info.try_exists().map_err(disk)? {
        return Err(Fail::not_found());
    }
    File::open(file).map_err(|e| match e.kind() {
        ErrorKind::NotFound => Fail::not_found(),
        _ => disk(e),
    })
}

/// What a stop in the middle left behind.
fn tidy(dir: &Path) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let alone = name.ends_with(".svbak") && !path.with_extension("json").exists();
        if name.starts_with(PART) || alone {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

/// `daily`: made by the schedule, which keeps this many of its own.
pub fn create(app: &App, ctx: &Context, daily: Option<usize>) -> Result<BackupInfo, Fail> {
    let _one = match app.backups.one.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::Poisoned(p)) => p.into_inner(),
        Err(TryLockError::WouldBlock) => {
            return Err(Fail::conflict_because("Another backup is being made."));
        }
    };
    let dir = app.config.backups();
    crate::tls::private_dir(&dir).map_err(disk)?;
    tidy(&dir).map_err(disk)?;
    let part = tempfile::Builder::new().prefix(PART).tempfile_in(&dir);
    let reserve = space::reserve(&app.config);
    let out = space::Careful::new(part.map_err(disk)?, &dir, reserve).map_err(disk)?;
    let mut out = BufWriter::new(out);
    // The core says only that the storage failed.
    let made = app.vault.backup(ctx, &mut out).map_err(|e| match e {
        Error::Storage if space::check(&dir, 0, reserve).is_err() => Fail::disk_full(),
        other => other.into(),
    })?;
    let part = out.into_inner().map_err(|e| disk(e.into_error()))?;
    let part = part.into_inner();
    part.as_file().sync_all().map_err(disk)?;
    let info = BackupInfo {
        id: made.id,
        created_at: made.created_at,
        bytes: made.bytes,
        sha256: made.sha256,
        created_by: ctx.actor.display.clone(),
    };
    let (file, beside) = paths(app, &info.id).ok_or_else(Fail::internal)?;
    part.persist(file).map_err(|e| disk(e.error))?;
    let kept = Kept {
        info,
        scheduled: daily.is_some(),
    };
    let json = serde_json::to_vec(&kept).map_err(|_| Fail::internal())?;
    // With this file it counts.
    crate::tls::write_private(&beside, &json).map_err(disk)?;
    remove_old(app, ctx, &kept, daily.unwrap_or(app.config.keep_backups));
    Ok(kept.info)
}

/// The new one is good whatever happens here.
fn remove_old(app: &App, ctx: &Context, new: &Kept, keep: usize) {
    let all = kept(app).inspect_err(|e| tracing::warn!(kind = %e.kind(), "old backups stay"));
    let same = |b: &Kept| b.scheduled == new.scheduled && b.info.id != new.info.id;
    let old = all.unwrap_or_default().into_iter().filter(same);
    for b in old.map(|b| b.info).skip(keep.saturating_sub(1)) {
        let Some((file, beside)) = paths(app, &b.id) else {
            continue;
        };
        let event = AuditEvent::new("backup.remove", Outcome::Success)
            .target(&b.id, None)
            .detail("created_at", b.created_at);
        // Without its record nothing is removed.
        let done = app.vault.record(ctx, event).map_err(Fail::from);
        let done = done.and_then(|_| {
            fs::remove_file(&beside).map_err(disk)?;
            fs::remove_file(&file).map_err(disk)
        });
        if let Err(f) = done {
            tracing::warn!(code = f.code, "an old backup stays");
        }
    }
}

pub fn warnings(app: &App, out: &mut Vec<Warning>) -> Result<(), Fail> {
    let daily = schedule::settings(app)?.enabled;
    let mut say = |code, text| out.push(warn(Severity::Warning, code, text));
    if app.backups.failed_at().is_some() {
        say(
            "backup_failed",
            "The daily backup failed. See the audit.".to_owned(),
        );
    }
    if let Some(times) = crate::outside::failing(app)? {
        say(
            "copy_failed",
            format!("The copy outside the machine failed {times} times. See the audit."),
        );
    }
    if !daily {
        say("backup_off", "No daily backup is made.".to_owned());
    }
    if !crate::outside::on(app)? {
        say(
            "copy_off",
            "Backups are only on this machine. When it is lost, they are lost with it.".to_owned(),
        );
    }
    let limit = if daily { 2 } else { 7 };
    match list(app) {
        Ok(all) => match all.first().map(|b| (app.now() - b.created_at) / DAY) {
            None => say("backup_old", "There is no backup yet.".to_owned()),
            Some(days) if days >= limit => {
                say(
                    "backup_old",
                    format!("The newest backup is {days} days old."),
                );
            }
            Some(_) => {}
        },
        Err(e) => {
            tracing::warn!(kind = %e.kind(), "the backups cannot be listed");
            say(
                "backup_old",
                "The folder of the backups cannot be read.".to_owned(),
            );
        }
    }
    Ok(())
}
