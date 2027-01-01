//! The drill of a restore (docs/tests/sv-server.md, V4 to V8). The newest backup goes the way of a restore until
//! nothing is changed yet (see [`crate::restore`]), is then opened in a folder of its own, checked and removed.
use crate::authstore;
use crate::error::Fail;
use crate::restore::{self, Origin};
use crate::routes::dashboard::warn;
use crate::state::App;
use crate::{backup, settings, space};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use sv_auth::store::Table;
use sv_core::{AuditEvent, Context, KvOp, Options, Proven, SecretBytes, Vault};
use sv_types::admin::BackupInfo;
use sv_types::{DrillRecord, DrillSettings, Drills, Outcome, RestoreState, Severity, Warning};
use zeroize::Zeroizing;

const DAY: i64 = 86_400_000;
const ACTION: &str = "backup.drill";
/// Collection and key of the records. The audit has all of them; this list holds the newest.
pub(crate) const COLLECTION: &str = "controls";
const KEY: &str = "drills";
const KEPT: usize = 100;
pub const SETTING: &str = "drill";
pub const EVERY: [u32; 4] = [0, 30, 90, 180];

fn folder(data_dir: &Path) -> PathBuf {
    data_dir.join("drill")
}

/// Everything a drill ever writes is in this folder.
pub fn clear(data_dir: &Path) -> std::io::Result<()> {
    match fs::remove_dir_all(folder(data_dir)) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Damaged: nobody knows what was set, so the shortest time counts.
pub fn schedule(app: &App) -> Result<DrillSettings, Fail> {
    if settings::is_damaged::<DrillSettings>(&app.vault, SETTING)? {
        return Ok(DrillSettings { every_days: 30 });
    }
    let found = settings::get(&app.vault, SETTING)?;
    Ok(found.unwrap_or(DrillSettings { every_days: 0 }))
}

fn records(app: &App) -> Result<(Vec<DrillRecord>, Option<u64>), Fail> {
    match app.vault.kv_get(COLLECTION, KEY)? {
        None => Ok((Vec::new(), None)),
        Some(item) => {
            let all = serde_json::from_slice(item.value.expose());
            Ok((
                all.map_err(|_| Fail::record_damaged())?,
                Some(item.revision),
            ))
        }
    }
}

fn overdue(app: &App, every_days: u32, records: &[DrillRecord]) -> bool {
    let limit = i64::from(every_days) * DAY;
    let now = app.now();
    let good = records.iter().find(|r| r.ok && r.time <= now);
    every_days > 0 && good.is_none_or(|r| now - r.time > limit)
}

pub fn list(app: &App) -> Result<Drills, Fail> {
    let (records, _) = records(app)?;
    let every_days = schedule(app)?.every_days;
    Ok(Drills {
        overdue: overdue(app, every_days, &records),
        records,
        every_days,
    })
}

pub fn warnings(app: &App, out: &mut Vec<Warning>) -> Result<(), Fail> {
    let every = schedule(app)?.every_days;
    if every == 0 {
        return Ok(());
    }
    // A list that cannot be read proves no drill.
    let found = records(app).map(|r| r.0).unwrap_or_default();
    if overdue(app, every, &found) {
        out.push(warn(
            Severity::Warning,
            "drill_overdue",
            "A drill of the restore is overdue.",
        ));
    }
    Ok(())
}

fn blank(app: &App, ctx: &Context, backup: &BackupInfo) -> DrillRecord {
    DrillRecord {
        time: app.now(),
        who: ctx.actor.display.clone(),
        backup_id: backup.id.clone(),
        backup_time: backup.created_at,
        ok: false,
        why: String::new(),
        secrets: 0,
        versions: 0,
        grants: 0,
        accounts: 0,
        audit_records: 0,
        duration_ms: 0,
    }
}

fn event(r: &DrillRecord) -> AuditEvent {
    let outcome = if r.ok {
        Outcome::Success
    } else {
        Outcome::Failure
    };
    let mut e = AuditEvent::new(ACTION, outcome)
        .target(&r.backup_id, None)
        .detail("backup_time", r.backup_time)
        .detail("secrets", r.secrets)
        .detail("versions", r.versions)
        .detail("grants", r.grants)
        .detail("accounts", r.accounts)
        .detail("audit_records", r.audit_records)
        .detail("duration_ms", r.duration_ms);
    if !r.why.is_empty() {
        e = e.detail("because", &r.why);
    }
    e
}

/// The list and the audit record in one step; the audit record alone when the list cannot be written.
fn note(app: &App, ctx: &Context, record: DrillRecord) -> Result<(), Fail> {
    let audit = event(&record);
    let kept = records(app).and_then(|(mut all, revision)| {
        all.insert(0, record);
        all.truncate(KEPT);
        let op = KvOp::Put {
            collection: COLLECTION.to_owned(),
            key: KEY.to_owned(),
            value: SecretBytes::new(serde_json::to_vec(&all).map_err(|_| Fail::internal())?),
            expires_at: None,
            expected: revision,
        };
        app.vault.kv_write(ctx, vec![op], vec![audit.clone()])?;
        Ok(())
    });
    if let Err(f) = kept {
        tracing::error!(code = f.code, "the drill is only in the audit");
        app.vault.record(ctx, audit)?;
    }
    Ok(())
}

/// A drill that ended before its check.
pub(crate) fn failed(app: &App, ctx: &Context, backup: &BackupInfo, why: &str) {
    let mut record = blank(app, ctx, backup);
    why.clone_into(&mut record.why);
    if let Err(f) = note(app, ctx, record) {
        tracing::error!(code = f.code, "the failed drill is not recorded");
    }
}

/// Takes the newest backup and waits for its shares, as a restore does.
pub fn start(app: &App, ctx: &Context, set: &str) -> Result<RestoreState, Fail> {
    let all = backup::list(app).map_err(crate::dispatch::disk)?;
    let backup = all
        .into_iter()
        .next()
        .ok_or(Fail::conflict_because("There is no backup yet."))?;
    if restore::how_far(app, set).waiting {
        return Err(Fail::conflict_because(
            "A backup already waits for its shares.",
        ));
    }
    let dir = folder(&app.config.data_dir);
    crate::tls::private_dir(&dir).map_err(crate::dispatch::disk)?;
    let file = app.config.backups().join(format!("{}.svbak", backup.id));
    // A name of its own, so that two starts at once do not write into one file.
    let copy = dir.join(uuid::Uuid::new_v4().to_string());
    // A second name for the same bytes costs no room; across disks it is a copy.
    let placed = fs::hard_link(&file, &copy).or_else(|_| {
        let size = fs::metadata(&file)?.len();
        space::check(&dir, size, space::reserve(&app.config))?;
        fs::copy(&file, &copy).map(drop)
    });
    if let Err(e) = placed {
        failed(
            app,
            ctx,
            &backup,
            "The backup cannot be read or there is too little room.",
        );
        let _ = fs::remove_file(&copy);
        return Err(crate::dispatch::disk(e));
    }
    let origin = Origin::Drill(Box::new(ctx.clone()), Box::new(backup.clone()));
    let taken = restore::take(app, ctx, origin, set, &copy);
    if taken.is_ok() {
        let event = AuditEvent::new("backup.drill_start", Outcome::Success);
        app.vault.record(ctx, event.target(&backup.id, None))?;
    }
    if let Err(f) = &taken {
        let _ = fs::remove_file(&copy);
        if f.code != "conflict" || f.message.contains("shares than") {
            failed(app, ctx, &backup, &f.message);
        }
    }
    taken
}

/// With the shares: restore into the folder, open, check, remove. A failed check is a result, not an error.
pub(crate) fn run(
    app: &App,
    ctx: &Context,
    backup: &BackupInfo,
    shares: &[Zeroizing<String>],
) -> Result<(), Fail> {
    let mut record = blank(app, ctx, backup);
    let done = examine(app, shares);
    // Whatever happened.
    let removed = clear(&app.config.data_dir);
    if let Err(e) = &removed {
        tracing::error!(kind = %e.kind(), "the files of a drill cannot be removed");
    }
    match done {
        _ if app.vault.status().sealed => record.why = "The vault was sealed.".to_owned(),
        Ok((proven, accounts)) => {
            record.ok = true;
            record.secrets = proven.secrets;
            record.versions = proven.versions;
            record.grants = proven.grants;
            record.accounts = accounts;
            record.audit_records = proven.audit_records;
        }
        Err(why) => record.why = why.to_owned(),
    }
    // What is left of the copy is the whole vault, so this is no good drill.
    if removed.is_err() {
        record.ok = false;
        record.why = "The files of the drill cannot be removed.".to_owned();
    }
    record.duration_ms = u64::try_from(app.now() - record.time).unwrap_or(0);
    note(app, ctx, record)
}

fn examine(app: &App, shares: &[Zeroizing<String>]) -> Result<(Proven, u64), &'static str> {
    const ROOM: &str = "There is too little room for the drill.";
    const OPEN: &str = "The restored copy does not open.";
    const CONTENT: &str = "Something in the restored copy is damaged or missing.";
    let data = &app.config.data_dir;
    let dir = folder(data);
    crate::tls::private_dir(&dir).map_err(|_| ROOM)?;
    let size = fs::metadata(crate::setup::waiting_file(data)).map_err(|_| ROOM)?;
    let reserve = space::reserve(&app.config);
    space::check(&dir, size.len().saturating_mul(2), reserve).map_err(|_| ROOM)?;
    let file = dir.join("vault.redb");
    restore::write_vault(data, shares, &file).map_err(|e| match e {
        sv_core::Error::Storage | sv_core::Error::DiskFull => ROOM,
        _ => "The backup is damaged.",
    })?;
    let clock = Arc::clone(&app.hooks.clock);
    let options = Options {
        clock: Arc::new(move || clock.now_ms()),
        lasting: crate::state::lasting(),
        ..Options::default()
    };
    let stop = || {
        if let Some(f) = &app.hooks.examining {
            f(app);
        }
        app.vault.status().sealed
    };
    // Nothing of the copy is unsealed for a vault that is sealed by now.
    if stop() {
        return Err(CONTENT);
    }
    let copy = Vault::open(&file, options).map_err(|_| OPEN)?;
    let system = Context::system("drill");
    for share in shares {
        if !copy.status().sealed {
            break;
        }
        copy.unseal_share(&system, share).map_err(|_| OPEN)?;
    }
    let proven = copy.prove_contents(&system, &stop).map_err(|_| CONTENT)?;
    let accounts = authstore::collection(Table::LocalAccount);
    let held = copy.contents().map_err(|_| CONTENT)?;
    let accounts = held.rows.iter().filter(|r| r.collection == accounts);
    Ok((proven, accounts.count() as u64))
}
