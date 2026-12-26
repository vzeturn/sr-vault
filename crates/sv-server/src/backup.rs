//! Backups: made, kept, listed and handed out; and one put back in place of the vault (docs/tests/sv-server.md, K).
//!
//! A restore changes nothing until enough shares of the backup were given. Then the new vault stands complete beside
//! the old one under the name [`setup::next_file`]; that name is the decision. The exchange itself happens at the
//! next start, before anything is opened ([`setup::put_in_place`]).
use crate::dispatch::disk;
use crate::error::Fail;
use crate::routes::dashboard::warn;
use crate::setup;
use crate::state::App;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};
use sv_core::{AuditEvent, Context, Error, KvOp, Vault, restore_backup};
use sv_types::{Outcome, RestoreState, Severity, Warning, admin::BackupInfo};
use zeroize::Zeroizing;

const DAY: i64 = 24 * 3_600_000;
/// A file that waits longer for its shares is removed.
const WAIT_MS: i64 = 3_600_000;
/// Share sets of different browsers at one time.
const SETS: usize = 64;
const PART: &str = "part-";
pub const RESTORE: &str = "backup.restore";

#[derive(Default)]
pub struct Backups {
    /// Held while one is made.
    one: Mutex<()>,
    step: Mutex<Step>,
}

#[derive(Default)]
enum Step {
    #[default]
    Nothing,
    Waiting(Waiting),
    /// The new vault is being written.
    Writing,
    /// It is there. The process ends in a moment.
    Done,
}

struct Waiting {
    since: i64,
    sets: Vec<(String, Vec<Zeroizing<String>>)>,
}

impl Backups {
    fn step(&self) -> MutexGuard<'_, Step> {
        self.step.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// The vault that is open here is not the one of the next start any more.
    #[must_use]
    pub fn replaced(&self) -> bool {
        matches!(*self.step(), Step::Done)
    }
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

/// The newest first. Files without a complete description do not count.
pub fn list(app: &App) -> std::io::Result<Vec<BackupInfo>> {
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
        let info: Option<BackupInfo> = serde_json::from_slice(&fs::read(&path)?).ok();
        let named = |i: &BackupInfo| path.file_stem().is_some_and(|n| n == i.id.as_str());
        match info.filter(named) {
            Some(i) if path.with_extension("svbak").is_file() => out.push(i),
            _ => tracing::warn!("the folder of the backups holds an incomplete one"),
        }
    }
    out.sort_by_key(|b| std::cmp::Reverse(b.created_at));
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

pub fn create(app: &App, ctx: &Context) -> Result<BackupInfo, Fail> {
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
    let mut out = BufWriter::new(part.map_err(disk)?);
    let made = app.vault.backup(ctx, &mut out)?;
    let part = out.into_inner().map_err(|e| disk(e.into_error()))?;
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
    let json = serde_json::to_vec(&info).map_err(|_| Fail::internal())?;
    // With this file it counts.
    crate::tls::write_private(&beside, &json).map_err(disk)?;
    remove_old(app, ctx, &info.id);
    Ok(info)
}

/// The new one is good whatever happens here.
fn remove_old(app: &App, ctx: &Context, new: &str) {
    let all = list(app).inspect_err(|e| tracing::warn!(kind = %e.kind(), "old backups stay"));
    let old = all.unwrap_or_default().into_iter().filter(|b| b.id != new);
    for b in old.skip(app.config.keep_backups.saturating_sub(1)) {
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

pub fn warnings(app: &App, out: &mut Vec<Warning>) {
    let text = match list(app) {
        Ok(all) => match all.first() {
            None => "There is no backup yet.".to_owned(),
            Some(b) if app.now() - b.created_at > 7 * DAY => {
                let days = (app.now() - b.created_at) / DAY;
                format!("The newest backup is {days} days old.")
            }
            Some(_) => return,
        },
        Err(e) => {
            tracing::warn!(kind = %e.kind(), "the backups cannot be listed");
            "The folder of the backups cannot be read.".to_owned()
        }
    };
    out.push(warn(Severity::Warning, "backup_old", text));
}

fn nothing_waits() -> Fail {
    Fail::conflict_because("No backup waits for its shares.")
}

fn state(app: &App, step: &mut Step, set: &str) -> RestoreState {
    if matches!(step, Step::Waiting(w) if w.since + WAIT_MS < app.now()) {
        drop_waiting(app, step);
    }
    let given = match &*step {
        Step::Waiting(w) => w.sets.iter().find(|(id, _)| id == set),
        _ => None,
    };
    RestoreState {
        waiting: matches!(step, Step::Waiting(_) | Step::Writing),
        given: given.map_or(0, |(_, s)| u8::try_from(s.len()).unwrap_or(u8::MAX)),
        done: matches!(step, Step::Done),
    }
}

fn drop_waiting(app: &App, step: &mut Step) {
    if let Err(e) = setup::remove(&setup::waiting_file(&app.config.data_dir)) {
        tracing::warn!(kind = %e.kind(), "the file of a restore cannot be removed");
    }
    *step = Step::Nothing;
}

/// How far a restore is. `set` names the browser that gives shares.
pub fn restore_state(app: &App, set: &str) -> RestoreState {
    state(app, &mut app.backups.step(), set)
}

fn may_begin(step: &Step) -> Result<(), Fail> {
    match step {
        Step::Nothing | Step::Waiting(_) => Ok(()),
        Step::Writing | Step::Done => Err(Fail::conflict_because("A backup is being restored.")),
    }
}

fn note(app: &App, ctx: &Context, event: AuditEvent) -> Result<(), Fail> {
    // Before the first setup there is no chain. The restored vault writes the restore into its own.
    if app.vault.status().initialised {
        app.vault.record(ctx, event)?;
    }
    Ok(())
}

/// Keeps an uploaded file until its shares come. The vault goes on.
pub fn take(app: &App, ctx: &Context, set: &str, upload: &Path) -> Result<RestoreState, Fail> {
    let mut step = app.backups.step();
    may_begin(&step)?;
    let fresh = setup::fresh_file(&app.config.data_dir);
    setup::remove(&fresh).map_err(disk)?;
    let mut input = BufReader::new(File::open(upload).map_err(disk)?);
    // Without shares only the head is read.
    match restore_backup(&mut input, &[], &fresh) {
        Err(Error::TooFewShares) => {}
        Err(Error::NewerSchema) => {
            return Err(Fail::invalid_because(
                "The backup was made by a newer version. Update this server first.",
            ));
        }
        Err(Error::Storage | Error::DiskFull) => return Err(Fail::disk_full()),
        _ => return Err(Fail::invalid_because("This file is not a backup.")),
    }
    note(
        app,
        ctx,
        AuditEvent::new(RESTORE, Outcome::Success).detail("step", "file"),
    )?;
    fs::rename(upload, setup::waiting_file(&app.config.data_dir)).map_err(disk)?;
    *step = Step::Waiting(Waiting {
        since: app.now(),
        sets: Vec::new(),
    });
    Ok(state(app, &mut step, set))
}

pub fn cancel(app: &App, ctx: &Context) -> Result<(), Fail> {
    let mut step = app.backups.step();
    if !matches!(*step, Step::Waiting(_)) {
        return Err(nothing_waits());
    }
    note(
        app,
        ctx,
        AuditEvent::new("backup.restore_cancel", Outcome::Success),
    )?;
    drop_waiting(app, &mut step);
    Ok(())
}

/// Do the shares open this backup? The core proves them before it touches the disk, and there is no such folder: every
/// answer but one about the shares or the file means that they do.
fn proven(dir: &Path, shares: &[Zeroizing<String>]) -> Result<(), Error> {
    match write_vault(dir, shares, &dir.join("no-such-folder/vault")) {
        Err(
            e @ (Error::BadShare
            | Error::WrongShareSet
            | Error::RepeatedShare
            | Error::TooFewShares
            | Error::WrongShares
            | Error::Integrity
            | Error::Crypto),
        ) => Err(e),
        _ => Ok(()),
    }
}

fn write_vault(dir: &Path, shares: &[Zeroizing<String>], to: &Path) -> Result<(), Error> {
    let mut input = BufReader::new(File::open(setup::waiting_file(dir))?);
    let texts: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
    restore_backup(&mut input, &texts, to).map(|_| ())
}

const DAMAGED: Fail = Fail::invalid_because("The backup is damaged. Nothing was changed.");

/// One more share. With the last one the new vault is written and the process ends.
pub fn give(app: &App, ctx: &Context, set: &str, share: &str) -> Result<RestoreState, Fail> {
    let dir = &app.config.data_dir;
    let mut step = app.backups.step();
    state(app, &mut step, set);
    may_begin(&step)?;
    let Step::Waiting(w) = &mut *step else {
        return Err(nothing_waits());
    };
    let at = w.sets.iter().position(|(id, _)| id == set);
    let mut mine = at.map_or_else(Vec::new, |n| w.sets[n].1.clone());
    mine.push(Zeroizing::new(share.to_owned()));
    let proof = proven(dir, &mine);
    match &proof {
        Ok(()) | Err(Error::TooFewShares) => {}
        Err(Error::Integrity | Error::Crypto) => {
            drop_waiting(app, &mut step);
            return Err(DAMAGED);
        }
        Err(e) => {
            if let (Error::WrongShares, Some(n)) = (e, at) {
                // One of them is forged and nobody can say which.
                w.sets.remove(n);
            }
            return Err(Fail::bad_share());
        }
    }
    let event = AuditEvent::new("backup.restore_share", Outcome::Success);
    note(app, ctx, event.detail("given", mine.len()))?;
    if proof.is_err() {
        if let Some(n) = at {
            w.sets.remove(n);
        } else if w.sets.len() >= SETS {
            w.sets.remove(0);
        }
        w.sets.push((set.to_owned(), mine));
        return Ok(state(app, &mut step, set));
    }

    // This may take minutes, so nobody waits at the lock.
    let waiting = std::mem::replace(&mut *step, Step::Writing);
    drop(step);
    let done = replace_vault(app, ctx, &mine);
    let mut step = app.backups.step();
    match done {
        Ok(()) => *step = Step::Done,
        Err(f) => {
            // The last share can be given again.
            *step = waiting;
            if f == DAMAGED {
                drop_waiting(app, &mut step);
            }
            return Err(f);
        }
    }
    let answer = state(app, &mut step, set);
    drop(step);
    let life = app.life();
    app.denials.flush(&app.vault);
    if app.vault.status().initialised
        && let Err(e) = app.vault.seal(&crate::identity::system_for("restore", ctx))
    {
        tracing::warn!(
            code = e.code(),
            "the old vault ends without its seal record"
        );
    }
    app.sync_auth(&life);
    tracing::info!("a backup was restored; the server starts again with it");
    app.restart.notify_one();
    Ok(answer)
}

fn replace_vault(app: &App, ctx: &Context, shares: &[Zeroizing<String>]) -> Result<(), Fail> {
    let dir = &app.config.data_dir;
    let fresh = setup::fresh_file(dir);
    setup::remove(&fresh).map_err(disk)?;
    write_vault(dir, shares, &fresh).map_err(|e| match e {
        Error::Integrity | Error::Crypto => DAMAGED,
        other => other.into(),
    })?;
    // The old chain says how it ended. Without that record it goes on.
    let event = AuditEvent::new(RESTORE, Outcome::Success).detail("step", "done");
    note(app, ctx, event)?;
    fs::rename(&fresh, setup::next_file(dir)).map_err(disk)?;
    setup::remove(&setup::waiting_file(dir)).map_err(disk)
}

/// Sessions and codes of the time of the backup: some of them were ended or used since then. Call at the first unseal
/// after a restore, before anybody can sign in.
pub fn forget_sessions(app: &App) -> Result<(), Fail> {
    let mark = setup::restored_mark(&app.config.data_dir);
    if !mark.try_exists().map_err(disk)? {
        return Ok(());
    }
    use sv_auth::Table;
    for table in [Table::Session, Table::EnrolCode, Table::TotpPending] {
        empty(&app.vault, &crate::authstore::collection(table))?;
    }
    setup::remove(&mark).map_err(disk)
}

fn empty(vault: &Vault, collection: &str) -> Result<(), Fail> {
    loop {
        let some = vault.kv_list(collection, None, 200)?;
        if some.is_empty() {
            return Ok(());
        }
        let ops = some.into_iter().map(|i| KvOp::Delete {
            collection: collection.to_owned(),
            key: i.key,
            expected: None,
        });
        vault.kv_write(&Context::system("restore"), ops.collect(), Vec::new())?;
    }
}
