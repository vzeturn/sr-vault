//! A backup put in place of the vault (docs/tests/sv-server.md, K).
//!
//! It changes nothing until enough shares of the backup were given. Then the new vault stands complete beside the old
//! one under the name [`setup::next_file`]; that name is the decision. The exchange itself happens at the next start,
//! before anything is opened ([`setup::open_vault`]).
//!
//! Over a vault in use the shares have to open that vault too. Otherwise one owner alone could replace it with a vault of
//! his own, whose shares only he holds.
//!
//! What was taken away since the backup is there again afterwards. A notice says so until an owner has looked it through.
use crate::backup::Backups;
use crate::dispatch::disk;
use crate::error::Fail;
use crate::state::{App, LifeGuard};
use crate::{people::Known, setup, space};
use std::fs::{self, File};
use std::io::BufReader;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{MutexGuard, PoisonError};
use sv_auth::local::LocalAccount;
use sv_core::{AuditEvent, Context, Error, KvOp, SecretBytes, Vault, restore_backup};
use sv_types::{Outcome, RestoreState, SystemRole, admin::BackupInfo};
use zeroize::Zeroizing;

/// A file that waits longer for its shares is removed.
const WAIT_MS: i64 = 3_600_000;
/// Share sets of different browsers at one time, in all and of one address. As in the unseal of the core.
const SETS: usize = 64;
const PER_SOURCE: usize = 4;
pub const RESTORE: &str = "backup.restore";
pub const REVIEWED: &str = "backup.restore_reviewed";
/// Collection and key of the open notice. It is a row of the vault, so it lasts as long as what it warns of.
pub(crate) const REVIEW: (&str, &str) = ("restore", "review");

#[derive(Default)]
pub enum Step {
    #[default]
    Nothing,
    Waiting(Waiting),
    /// The new vault is being written.
    Writing,
    /// It is there. The process ends in a moment.
    Done,
}

pub struct Waiting {
    since: i64,
    origin: Origin,
    sets: Vec<Set>,
}

/// Who brought the file. That has to hold until the end: up to an hour lies between the file and the last share.
#[derive(Clone)]
pub enum Origin {
    /// The setup code of a machine without a vault.
    Setup,
    /// An owner of the vault in use.
    Owner(Box<Context>),
    /// An owner who only tries the backup: the same way, and nothing is replaced.
    Drill(Box<Context>, Box<BackupInfo>),
}

/// The shares that one browser gave.
struct Set {
    id: String,
    source: IpAddr,
    shares: Vec<Zeroizing<String>>,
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

pub const SET_UP: Fail =
    Fail::conflict_because("The vault is set up. Its owner can restore a backup.");
const DAMAGED: Fail = Fail::invalid_because("The backup is damaged. Nothing was changed.");
const NOTHING: Fail = Fail::conflict_because("No backup waits for its shares.");
const FOREIGN: Fail = Fail::conflict_because(
    "This backup has other recovery shares than the vault in use, so it cannot replace it. Restore it on a new machine.",
);

/// May the one who brought the file still replace the vault?
fn allowed(app: &App, origin: &Origin) -> Result<(), Fail> {
    let status = app.vault.status();
    match origin {
        Origin::Setup if status.shares_confirmed => Err(SET_UP),
        Origin::Setup => Ok(()),
        Origin::Owner(_) | Origin::Drill(..) if status.sealed => Err(Fail::sealed()),
        Origin::Owner(ctx) | Origin::Drill(ctx, _) => {
            let accounts = app.auth()?.local.list()?;
            let mine = |a: &&LocalAccount| Known::local(a, "").id == ctx.actor.id;
            if accounts.iter().find(mine).is_some_and(|a| !a.enabled) {
                return Err(Fail::forbidden());
            }
            Ok(app.vault.authorize(ctx, &[SystemRole::Owner], RESTORE)?)
        }
    }
}

fn state(app: &App, step: &mut Step, set: &str) -> RestoreState {
    if matches!(step, Step::Waiting(w) if w.since + WAIT_MS < app.now()) {
        drop_waiting(app, step, Some("No shares came within an hour."));
    }
    let given = match &*step {
        Step::Waiting(w) => w.sets.iter().find(|s| s.id == set),
        _ => None,
    };
    RestoreState {
        waiting: matches!(step, Step::Waiting(_) | Step::Writing),
        given: given.map_or(0, |s| u8::try_from(s.shares.len()).unwrap_or(u8::MAX)),
        done: matches!(step, Step::Done),
        drill: matches!(step, Step::Waiting(w) if matches!(w.origin, Origin::Drill(..))),
    }
}

/// `why`: a drill that ends here without its check gets its record with this sentence.
fn drop_waiting(app: &App, step: &mut Step, why: Option<&str>) {
    if let Err(e) = setup::remove(&setup::waiting_file(&app.config.data_dir)) {
        tracing::warn!(kind = %e.kind(), "the file of a restore cannot be removed");
    }
    if let (Step::Waiting(w), Some(why)) = (std::mem::take(step), why)
        && let Origin::Drill(who, backup) = &w.origin
    {
        crate::drill::failed(app, who, backup, why);
    }
}

/// How far a restore is. `set` names the browser that gives shares.
pub fn how_far(app: &App, set: &str) -> RestoreState {
    state(app, &mut app.backups.step(), set)
}

/// Removes a file that waited too long, also when nobody asks any more.
pub fn expire(app: &App) {
    state(app, &mut app.backups.step(), "");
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

fn foreign(app: &App, ctx: &Context) -> Result<(), Fail> {
    let event = AuditEvent::new(RESTORE, Outcome::Failure);
    note(app, ctx, event.detail("because", "other recovery shares"))?;
    Err(FOREIGN)
}

/// Do the shares of the backup open the vault in use too? `enough`: they are all that the backup needs.
fn also_ours(
    app: &App,
    ctx: &Context,
    origin: &Origin,
    shares: &[Zeroizing<String>],
    enough: bool,
) -> Result<(), Fail> {
    if matches!(origin, Origin::Setup) {
        return Ok(());
    }
    let texts: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
    match app.vault.proves_shares(&texts) {
        Ok(()) => Ok(()),
        Err(Error::TooFewShares) if !enough => Ok(()),
        Err(
            Error::BadShare
            | Error::WrongShareSet
            | Error::RepeatedShare
            | Error::TooFewShares
            | Error::WrongShares
            | Error::Integrity
            | Error::Crypto,
        ) => foreign(app, ctx),
        Err(e) => Err(e.into()),
    }
}

/// Keeps an uploaded file until its shares come. The vault goes on.
pub fn take(
    app: &App,
    ctx: &Context,
    origin: Origin,
    set: &str,
    upload: &Path,
) -> Result<RestoreState, Fail> {
    let mut step = app.backups.step();
    may_begin(&step)?;
    // A drill must not push out what somebody brought to restore, nor another drill.
    if matches!(origin, Origin::Drill(..)) && matches!(*step, Step::Waiting(_)) {
        return Err(Fail::conflict_because(
            "A backup already waits for its shares.",
        ));
    }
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
    if matches!(origin, Origin::Owner(_) | Origin::Drill(..)) {
        let mut input = BufReader::new(File::open(upload).map_err(disk)?);
        if !app.vault.backup_names_our_shares(&mut input)? {
            foreign(app, ctx)?;
        }
    }
    if !matches!(origin, Origin::Drill(..)) {
        let event = AuditEvent::new(RESTORE, Outcome::Success);
        note(app, ctx, event.detail("step", "file"))?;
    }
    if matches!(&*step, Step::Waiting(w) if matches!(w.origin, Origin::Drill(..))) {
        drop_waiting(app, &mut step, Some("A restore took its place."));
    }
    fs::rename(upload, setup::waiting_file(&app.config.data_dir)).map_err(disk)?;
    *step = Step::Waiting(Waiting {
        since: app.now(),
        origin,
        sets: Vec::new(),
    });
    Ok(state(app, &mut step, set))
}

pub fn cancel(app: &App, ctx: &Context) -> Result<(), Fail> {
    let mut step = app.backups.step();
    if !matches!(*step, Step::Waiting(_)) {
        return Err(NOTHING);
    }
    let event = AuditEvent::new("backup.restore_cancel", Outcome::Success);
    note(app, ctx, event)?;
    drop_waiting(app, &mut step, Some("The drill was cancelled."));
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

pub(crate) fn write_vault(
    dir: &Path,
    shares: &[Zeroizing<String>],
    to: &Path,
) -> Result<(), Error> {
    let mut input = BufReader::new(File::open(setup::waiting_file(dir))?);
    let texts: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
    restore_backup(&mut input, &texts, to).map(|_| ())
}

/// A stranger with many addresses finds the places taken, and nobody's shares are thrown away for theirs.
fn put_set(sets: &mut Vec<Set>, new: Set) -> Result<(), Fail> {
    let same = |s: &&Set| s.source == new.source;
    if sets.iter().filter(same).count() >= PER_SOURCE {
        if let Some(n) = sets.iter().position(|s| s.source == new.source) {
            sets.remove(n);
        }
    } else if sets.len() >= SETS {
        return Err(Fail::overloaded());
    }
    sets.push(new);
    Ok(())
}

/// One more share. With the last one the new vault is written and the process ends.
pub fn give(
    app: &App,
    ctx: &Context,
    source: IpAddr,
    set: &str,
    share: &str,
    drill: bool,
) -> Result<RestoreState, Fail> {
    let dir = &app.config.data_dir;
    let mut step = app.backups.step();
    state(app, &mut step, set);
    may_begin(&step)?;
    let Step::Waiting(w) = &mut *step else {
        return Err(NOTHING);
    };
    let origin = w.origin.clone();
    // A share meant for a drill must never go into a restore, also when the one took the place of the other.
    match (&origin, drill) {
        (Origin::Drill(..), false) => {
            return Err(Fail::conflict_because(
                "What waits now is a drill. A share for a restore is not taken.",
            ));
        }
        (Origin::Setup | Origin::Owner(_), true) => {
            return Err(Fail::conflict_because(
                "What waits now is a restore. A share for a drill is not taken.",
            ));
        }
        _ => {}
    }
    if let Err(f) = allowed(app, &origin) {
        if !f.status.is_server_error() {
            let why = "The drill was not allowed any more.";
            drop_waiting(app, &mut step, Some(why));
        }
        return Err(f);
    }
    let at = w.sets.iter().position(|s| s.id == set);
    let mut mine = at.map_or_else(Vec::new, |n| w.sets[n].shares.clone());
    mine.push(Zeroizing::new(share.to_owned()));
    let proof = proven(dir, &mine);
    match &proof {
        Ok(()) | Err(Error::TooFewShares) => {}
        Err(Error::Integrity | Error::Crypto) => {
            drop_waiting(app, &mut step, Some("The backup is damaged."));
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
    if let Err(f) = also_ours(app, ctx, &origin, &mine, proof.is_ok()) {
        if !f.status.is_server_error() {
            drop_waiting(app, &mut step, Some(&f.message));
        }
        return Err(f);
    }
    let event = AuditEvent::new("backup.restore_share", Outcome::Success);
    note(app, ctx, event.detail("given", mine.len()))?;
    if proof.is_err() {
        if let Some(n) = at {
            w.sets.remove(n);
        }
        let new = Set {
            id: set.to_owned(),
            source,
            shares: mine,
        };
        put_set(&mut w.sets, new)?;
        return Ok(state(app, &mut step, set));
    }

    // This may take minutes, so nobody waits at the lock.
    let waiting = std::mem::replace(&mut *step, Step::Writing);
    drop(step);
    if let Origin::Drill(who, backup) = &origin {
        // The same way as a restore up to here. Nothing is replaced.
        let done = crate::drill::run(app, who, backup, &mine);
        let mut step = app.backups.step();
        drop_waiting(app, &mut step, None);
        drop(step);
        done?;
        return Ok(how_far(app, set));
    }
    if let Err(f) = write_fresh(app, &mine).and_then(|()| commit(app, ctx, &origin, &mine)) {
        if let Err(e) = setup::remove(&setup::fresh_file(dir)) {
            tracing::warn!(kind = %e.kind(), "a restored vault that is not used stays");
        }
        let mut step = app.backups.step();
        // The last share can be given again, unless that cannot help.
        *step = waiting;
        if !f.status.is_server_error() {
            drop_waiting(app, &mut step, None);
        }
        return Err(f);
    }
    Ok(how_far(app, set))
}

fn write_fresh(app: &App, shares: &[Zeroizing<String>]) -> Result<(), Fail> {
    let dir = &app.config.data_dir;
    let fresh = setup::fresh_file(dir);
    setup::remove(&fresh).map_err(disk)?;
    let reserve = space::reserve(&app.config);
    let size = fs::metadata(setup::waiting_file(dir)).map_err(disk)?.len();
    // The database is larger than the stream it comes from.
    space::check(dir, size.saturating_mul(2), reserve).map_err(disk)?;
    write_vault(dir, shares, &fresh).map_err(|e| match e {
        Error::Integrity | Error::Crypto => DAMAGED,
        other => other.into(),
    })
}

/// The decision. Setup, unseal and seal wait meanwhile, and find the vault replaced afterwards.
fn commit(
    app: &App,
    ctx: &Context,
    origin: &Origin,
    shares: &[Zeroizing<String>],
) -> Result<(), Fail> {
    let dir = &app.config.data_dir;
    let life = app.life();
    allowed(app, origin)?;
    // They may have been replaced while the new vault was written.
    also_ours(app, ctx, origin, shares, true)?;
    // The old chain says how it ended. Without that record it goes on.
    let done = |outcome| AuditEvent::new(RESTORE, outcome).detail("step", "done");
    note(app, ctx, done(Outcome::Success))?;
    if let Err(e) = fs::rename(setup::fresh_file(dir), setup::next_file(dir)) {
        note(app, ctx, done(Outcome::Failure))?;
        return Err(disk(e));
    }
    // From here on the next start brings the new vault, whatever else fails.
    if let Err(e) = setup::remove(&setup::waiting_file(dir)) {
        tracing::warn!(kind = %e.kind(), "the file of a restore cannot be removed");
    }
    replaced(app, ctx, &life);
    tracing::info!("a backup was restored; the server starts again with it");
    Ok(())
}

/// Another vault waits to take the place of this one, which ends here. The process starts again.
pub fn replaced(app: &App, ctx: &Context, life: &LifeGuard<'_>) {
    *app.backups.step() = Step::Done;
    app.denials.flush(&app.vault);
    // The ways of running checks close with the next start (outbound::at_start): nothing here waits for the machine.
    if app.vault.status().initialised
        && let Err(e) = app.vault.seal(&crate::identity::system_for("restore", ctx))
    {
        tracing::warn!(
            code = e.code(),
            "the old vault ends without its seal record"
        );
    }
    app.sync_auth(life);
    app.restart.notify_one();
}

/// After a seal by hand no session from before is good again. Call at the unseal, before anybody can sign in.
pub fn end_sessions(app: &App) -> Result<(), Fail> {
    let mark = setup::sessions_over_mark(&app.config.data_dir);
    if !app.sessions_over.load(Ordering::SeqCst) && !mark.try_exists().map_err(disk)? {
        return Ok(());
    }
    empty(
        &app.vault,
        &crate::authstore::collection(sv_auth::Table::Session),
    )?;
    // Last: whatever stops this before, the next try does it again.
    setup::remove(&mark).map_err(disk)?;
    setup::remove(&crate::temp::sealed_by_hand(&app.config)).map_err(disk)?;
    app.sessions_over.store(false, Ordering::SeqCst);
    Ok(())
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
    open_review(app)?;
    // Last: whatever stops this before, the next unseal does all of it again.
    setup::remove(&mark).map_err(disk)
}

/// Opens the notice, whatever the backup itself says about an earlier one.
fn open_review(app: &App) -> Result<(), Fail> {
    let op = KvOp::Put {
        collection: REVIEW.0.to_owned(),
        key: REVIEW.1.to_owned(),
        value: SecretBytes::new(b"{}".to_vec()),
        expires_at: None,
        expected: None,
    };
    app.vault
        .kv_write(&Context::system("restore"), vec![op], Vec::new())?;
    Ok(())
}

/// Has nobody looked through the rights since the last restore? What cannot be read counts as open.
pub fn review_is_open(app: &App) -> bool {
    !matches!(app.vault.kv_get(REVIEW.0, REVIEW.1), Ok(None))
}

/// An owner looked everything through. The record and the end of the notice are one step.
pub fn reviewed(app: &App, ctx: &Context) -> Result<(), Fail> {
    let open = app.vault.kv_get(REVIEW.0, REVIEW.1)?;
    let open = open.ok_or(Fail::conflict_because("No restore waits for a review."))?;
    let op = KvOp::Delete {
        collection: REVIEW.0.to_owned(),
        key: REVIEW.1.to_owned(),
        expected: Some(open.revision),
    };
    let event = AuditEvent::new(REVIEWED, Outcome::Success);
    app.vault.kv_write(ctx, vec![op], vec![event])?;
    Ok(())
}

/// Only for collections of short-lived rows.
pub(crate) fn empty(vault: &Vault, collection: &str) -> Result<(), Fail> {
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
