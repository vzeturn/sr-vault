//! First setup (SPEC section 13, POST /init) and the file of the vault.
//!
//! The shares are shown once, in the answer. Until enough of them came back the vault can hold no secret, the setup code
//! stays, and the setup may be repeated from nothing: after a lost answer, a crash half way or a restart.
use crate::error::{Fail, admin_fail};
use crate::state::{App, StartError};
use crate::tls::write_private;
use crate::{
    identity, people::Known, phase, phase::Phase, phase::State, state::Auth, state::Hooks,
};
use std::fs;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use sv_auth::crypto::{as_typed, code_to_type, same};
use sv_auth::local::LocalAccounts;
use sv_auth::{MemoryStore, Secret};
use sv_core::{AuditEvent, Context, Options, ShareOptions, Vault};
use sv_types::{Grant, InitRequest, InitResult, Outcome, SubjectKind, SystemRole};
use zeroize::Zeroizing;

pub(crate) const NO_TPM: &str = "This machine has no TPM, so it cannot open the vault by itself.";

pub fn vault_file(dir: &Path) -> PathBuf {
    dir.join("vault.redb")
}
/// A restored vault while it is written. Worth nothing until it has the name of [`next_file`].
pub fn fresh_file(dir: &Path) -> PathBuf {
    dir.join("vault.redb.new")
}
/// A complete restored vault. The next start puts it in place.
pub fn next_file(dir: &Path) -> PathBuf {
    dir.join("vault.redb.restored")
}
/// An uploaded backup that waits for its shares.
pub fn waiting_file(dir: &Path) -> PathBuf {
    dir.join("restore-waiting.svbak")
}
/// The vault was restored and nobody has opened it since.
pub fn restored_mark(dir: &Path) -> PathBuf {
    dir.join("restored")
}
/// Somebody sealed the vault by hand: the sessions from before end when it opens, also by itself after a restart.
pub fn sessions_over_mark(dir: &Path) -> PathBuf {
    dir.join("sessions-over")
}
/// Put down only when the keys are gone: a disk that hangs must not hold up a seal.
pub fn end_sessions(dir: &Path) -> std::io::Result<()> {
    write_private(&sessions_over_mark(dir), b"")
}
/// The setup starts again from nothing. The next start puts the vault aside.
fn again_mark(dir: &Path) -> PathBuf {
    dir.join("start-again")
}
/// The console tool shows the content of this file.
#[must_use]
pub fn code_file(dir: &Path) -> PathBuf {
    dir.join("setup-code")
}

pub fn remove(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => fs::File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all(),
    }
}

/// The code is worth nothing from here on. Where the file cannot go, for example because the folder cannot be written, it
/// is emptied in its place: an empty one opens nothing, in this process and in every one after it.
pub fn forget_code(dir: &Path) -> std::io::Result<()> {
    let file = code_file(dir);
    let Err(e) = remove(&file) else {
        return Ok(());
    };
    tracing::error!(kind = %e.kind(), "the file of the setup code cannot be removed, so it is emptied");
    let emptied = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&file);
    emptied.map_err(|_| e)?.sync_all()
}

/// Ends a restore: the restored vault takes the place of the old one, which stays beside it. Every step may be the last
/// one before a stop; the next start begins again and finds the old vault or the new one, never none.
fn put_in_place(dir: &Path) -> std::io::Result<()> {
    // Of a restore or an upload that a stop has ended.
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with(UPLOAD) {
            remove(&entry.path())?;
        }
    }
    remove(&waiting_file(dir))?;
    // A drill that a stop cut off.
    crate::drill::clear(dir)?;
    remove(&fresh_file(dir))?;
    // The name under which the core writes it.
    remove(&dir.join("vault.redb.new.restoring"))?;
    set_aside(dir)?;
    let (now, next) = (vault_file(dir), next_file(dir));
    let new = match fs::metadata(&next) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    let made = new.modified()?.duration_since(std::time::UNIX_EPOCH);
    let made = made.map_or(0, |d| d.as_secs());
    keep_old(dir, &now, made)?;
    // What was forwarded belongs to the chain of the old vault.
    remove(&dir.join(crate::syslog::BESIDE))?;
    remove(&dir.join(crate::syslog::DIFFERED))?;
    // It belongs to the vault that was here. The new one brings its own phase.
    forget_code(dir)?;
    write_private(&restored_mark(dir), b"")?;
    fs::rename(&next, &now)?;
    fs::File::open(dir)?.sync_all()?;
    tracing::info!("the restored vault is in place; the old one is kept beside it");
    Ok(())
}

/// From here on the vault in the folder is the old one, whatever stops the rest.
pub fn start_again(dir: &Path) -> Result<(), Fail> {
    let mark = again_mark(dir);
    if !mark.try_exists().map_err(broken)? {
        write_private(&mark, b"").map_err(broken)?;
    }
    forget_code(dir).map_err(broken)
}

/// Starts again from nothing: the vault of a setup that went wrong gets another name, and an empty one is made. The mark
/// goes last, so that after a stop the next start does the rest.
fn set_aside(dir: &Path) -> std::io::Result<()> {
    let mark = again_mark(dir);
    let made = match fs::metadata(&mark) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        other => other?.modified()?,
    };
    let made = made.duration_since(std::time::UNIX_EPOCH);
    let now = vault_file(dir);
    keep_old(dir, &now, made.map_or(0, |d| d.as_secs()))?;
    remove(&dir.join(crate::syslog::BESIDE))?;
    remove(&dir.join(crate::syslog::DIFFERED))?;
    remove(&restored_mark(dir))?;
    remove(&sessions_over_mark(dir))?;
    forget_code(dir)?;
    remove(&now)?;
    remove(&mark)?;
    tracing::info!("the setup starts again; the old vault is kept beside the new one");
    Ok(())
}

/// Gives the old vault a second name, so that no other step can lose it.
fn keep_old(dir: &Path, now: &Path, made: u64) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let old = match fs::metadata(now) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    for n in 0..100 {
        let more = if n == 0 {
            String::new()
        } else {
            format!("-{n}")
        };
        let name = dir.join(format!("vault.redb.before-restore-{made}{more}"));
        match fs::hard_link(now, &name) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                let there = fs::metadata(&name)?;
                if (there.dev(), there.ino()) == (old.dev(), old.ino()) {
                    // This step was done before the stop.
                    return Ok(());
                }
            }
            other => return other,
        }
    }
    Err(ErrorKind::AlreadyExists.into())
}

/// Name of a backup while it is on its way in. What is left of one is removed at the start.
pub(crate) const UPLOAD: &str = "upload-";

/// Opens the vault, or makes an empty one with a new setup code.
pub fn open_vault(dir: &Path, options: Options) -> Result<Vault, StartError> {
    put_in_place(dir)?;
    let vault = Vault::open(&vault_file(dir), options)?;
    prepare_code(dir, &vault).1?;
    Ok(vault)
}

/// The setup code is there while the vault is set up, and not longer. Call after everything that may change that.
///
/// A sealed vault does not say in which phase it is. Then the file stays as it is: a vault in use has none.
pub fn prepare_code(dir: &Path, vault: &Vault) -> (State, Result<(), StartError>) {
    let state = phase::read(vault);
    let done = match state {
        State::Before | State::Open(_) => make_code(dir),
        State::Sealed => Ok(()),
        State::Closed => forget_code(dir).map_err(StartError::from),
    };
    (state, done)
}

fn make_code(dir: &Path) -> Result<(), StartError> {
    if stored_code(dir)?.len() != CODE_LETTERS {
        write_private(&code_file(dir), code_to_type()?.expose().as_bytes())?;
        tracing::info!("the vault is not set up; the setup code is on the console");
    }
    Ok(())
}

/// Brings the setup code and the gate of the server in line with the vault. Call with `life` in hand after the vault was
/// opened, sealed or changed by a step of the setup.
pub fn follow(app: &App) -> State {
    let dir = &app.config.data_dir;
    let (state, done) = prepare_code(dir, &app.vault);
    if let Err(e) = done {
        tracing::error!(error = %e, "the file of the setup code cannot be brought up to date");
    }
    let has_code = || stored_code(dir).is_ok_and(|c| c.len() == CODE_LETTERS);
    app.setup.follow(&state, has_code);
    if let Err(f) = app.setup.opened(app.vault.status().sealed) {
        tracing::error!(
            code = f.code,
            "no random number for this opening of the vault"
        );
    }
    state
}

const CODE_LETTERS: usize = 20;

/// Empty when there is none.
fn stored_code(dir: &Path) -> std::io::Result<Zeroizing<String>> {
    match fs::read_to_string(code_file(dir)) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Zeroizing::default()),
        other => Ok(as_typed(&Zeroizing::new(other?))),
    }
}

pub fn code_is_right(dir: &Path, given: &str) -> Result<bool, Fail> {
    let (stored, given) = (stored_code(dir).map_err(broken)?, as_typed(given));
    Ok(stored.len() == CODE_LETTERS && same(stored.as_bytes(), given.as_bytes()))
}

pub(crate) fn broken(e: std::io::Error) -> Fail {
    tracing::error!(kind = %e.kind(), "a file of the setup cannot be used");
    Fail::internal()
}

/// Waits for asynchronous work on the blocking thread of a handler.
pub fn wait<F: Future>(f: F) -> F::Output {
    tokio::runtime::Handle::current().block_on(f)
}

/// Rules of names and passwords are known only to the account list, so an empty one tries them first.
pub fn try_owner(hooks: &Hooks, username: &str, password: Secret) -> Result<(), Fail> {
    let store = Arc::new(MemoryStore::default());
    let trial = LocalAccounts::new(store, Arc::clone(&hooks.clock), hooks.hash_cost)?;
    wait(trial.create(username, password)).map_err(admin_fail)?;
    Ok(())
}

pub fn init(app: &App, ctx: &Context, ip: IpAddr, input: &InitRequest) -> Result<InitResult, Fail> {
    let _turn = app.accounts();
    let life = app.life();
    if app.backups.replaced() {
        return Err(Fail::restarting());
    }
    if app.vault.status().shares_confirmed {
        return Err(Fail::conflict_because("The vault is set up already."));
    }
    let dir = &app.config.data_dir;
    if !code_is_right(dir, &input.setup_code)? {
        app.denials
            .add(app.limiter.caller(ip), "vault.init", "bad_setup_code");
        return Err(Fail::bad_setup_code());
    }
    let shares = ShareOptions {
        threshold: input.threshold,
        shares: input.shares,
    };
    if !(2..=input.shares).contains(&input.threshold) || input.shares > 16 {
        return Err(Fail::invalid_because(
            "Between 2 and 16 shares, and at least 2 of them to open the vault.",
        ));
    }
    if input.auto_unseal && app.hooks.auto_unseal.is_none() {
        return Err(Fail::invalid_because(NO_TPM));
    }
    let password = Secret::new(input.owner_password.clone());
    try_owner(&app.hooks, &input.owner_username, password)?;

    let done = run_init(app, ctx, input, shares, &life);
    if done.is_err() {
        tracing::error!("the setup failed half way and has to be repeated");
    }
    done
}

fn run_init(
    app: &App,
    ctx: &Context,
    input: &InitRequest,
    options: ShareOptions,
    life: &crate::state::LifeGuard<'_>,
) -> Result<InitResult, Fail> {
    let vault = &app.vault;
    let system = identity::system_for("setup", ctx);
    let shares = vault.init(ctx, options)?;
    // Of a setup before this one nothing may stay, sessions included.
    app.renew_auth(life);
    let auth = app.auth()?;
    let password = Secret::new(input.owner_password.clone());
    make_owner(
        app,
        &auth,
        &system,
        &input.owner_username,
        password,
        String::new(),
    )?;
    if input.auto_unseal
        && let Some(auto) = &app.hooks.auto_unseal
    {
        vault.enable_auto_unseal(&system, auto.as_ref())?;
    }
    Ok(InitResult {
        shares: shares.iter().map(|s| s.expose().to_owned()).collect(),
    })
}

/// Makes the account of the first owner. Until the last write the phase has no owner, and the step can be repeated.
///
/// `right`: the grant of the owner before, which the new one takes over, or empty.
pub fn make_owner(
    app: &App,
    auth: &Auth,
    system: &Context,
    username: &str,
    password: Secret,
    right: String,
) -> Result<(), Fail> {
    let vault = &app.vault;
    let owner = wait(auth.local.create(username, password)).map_err(admin_fail)?;
    let known = Known::local(&owner, "");
    let subject = known.id.clone();
    vault.put_grant(
        system,
        Grant {
            id: right,
            subject_kind: SubjectKind::User,
            subject: subject.clone(),
            subject_display: owner.username.clone(),
            folder: String::new(),
            capabilities: Vec::new(),
            system_role: Some(SystemRole::Owner),
            expires_at: None,
        },
    )?;
    let revision = phase::row(vault)?.map_or(0, |(_, revision)| revision);
    let phase = Phase {
        open: true,
        owner: Some(subject.clone()),
        ..Phase::default()
    };
    let event =
        AuditEvent::new("account.create", Outcome::Success).target(&subject, Some(&owner.username));
    vault.kv_write(
        system,
        vec![phase::op(&phase, revision)?, known.save(app.now())?],
        vec![event, phase::event("owner")],
    )?;
    Ok(())
}
