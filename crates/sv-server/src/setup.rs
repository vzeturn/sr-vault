//! First setup (SPEC section 13, POST /init) and the file of the vault.
//!
//! The shares are shown once, in the answer. Until enough of them came back the vault can hold no secret, the setup code
//! stays, and the setup may be repeated from nothing: after a lost answer, a crash half way or a restart.
use crate::error::{Fail, admin_fail};
use crate::state::{App, StartError};
use crate::tls::write_private;
use crate::{identity, people::Known, state::Hooks};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use sv_auth::crypto::{random, same, sha256_hex};
use sv_auth::local::LocalAccounts;
use sv_auth::{MemoryStore, Principal, Secret};
use sv_core::{AuditEvent, Context, KvOp, Options, SecretBytes, ShareOptions, Vault};
use sv_types::{Grant, InitRequest, InitResult, Outcome, SubjectKind, SystemRole};
use zeroize::Zeroizing;

const COLLECTION: &str = "setup";
const OWNER_CODE: &str = "owner_code";
const OWNER_CODE_TTL_MS: i64 = 24 * 3_600_000;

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
    remove(&fresh_file(dir))?;
    // The name under which the core writes it.
    remove(&dir.join("vault.redb.new.restoring"))?;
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
    write_private(&restored_mark(dir), b"")?;
    fs::rename(&next, &now)?;
    fs::File::open(dir)?.sync_all()?;
    tracing::info!("the restored vault is in place; the old one is kept beside it");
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
    prepare_code(dir, &vault)?;
    Ok(vault)
}

/// 100 random bits as four groups of five letters.
fn new_code() -> Result<Zeroizing<String>, StartError> {
    const LETTERS: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let raw = random::<20>()?;
    let mut out = Zeroizing::new(String::with_capacity(24));
    for (n, b) in raw.iter().enumerate() {
        if n > 0 && n % 5 == 0 {
            out.push('-');
        }
        out.push(char::from(LETTERS[usize::from(b & 31)]));
    }
    Ok(out)
}

fn plain_code(text: &str) -> Zeroizing<String> {
    let letters = text.chars().filter(char::is_ascii_alphanumeric);
    Zeroizing::new(letters.map(|c| c.to_ascii_uppercase()).collect())
}

/// A setup code exists until the shares are confirmed, and not longer. Call after everything that may confirm them.
pub fn prepare_code(dir: &Path, vault: &Vault) -> Result<(), StartError> {
    let path = code_file(dir);
    if vault.status().shares_confirmed {
        if path.try_exists()? {
            remove(&path)?;
        }
    } else if !path.try_exists()? {
        write_private(&path, new_code()?.as_bytes())?;
        tracing::info!("the vault is not set up; the setup code is on the console");
    }
    Ok(())
}

pub fn code_is_right(dir: &Path, given: &str) -> Result<bool, Fail> {
    let stored = fs::read_to_string(code_file(dir)).map_err(broken)?;
    let (stored, given) = (plain_code(&stored), plain_code(given));
    Ok(stored.len() == 20 && same(stored.as_bytes(), given.as_bytes()))
}

fn broken(e: std::io::Error) -> Fail {
    tracing::error!(kind = %e.kind(), "a file of the setup cannot be used");
    Fail::internal()
}

/// Waits for asynchronous work on the blocking thread of a handler.
pub fn wait<F: Future>(f: F) -> F::Output {
    tokio::runtime::Handle::current().block_on(f)
}

#[derive(Serialize, Deserialize)]
struct OwnerCode {
    hash: String,
    identity: String,
}

/// Rules of names and passwords are known only to the account list, so an empty one tries them first.
fn try_owner(hooks: &Hooks, input: &InitRequest) -> Result<(), Fail> {
    let store = Arc::new(MemoryStore::default());
    let trial = LocalAccounts::new(store, Arc::clone(&hooks.clock), hooks.hash_cost)?;
    let password = Secret::new(input.owner_password.clone());
    wait(trial.create(&input.owner_username, password)).map_err(admin_fail)?;
    Ok(())
}

pub fn init(app: &App, ctx: &Context, ip: IpAddr, input: &InitRequest) -> Result<InitResult, Fail> {
    let life = app.life();
    if app.backups.replaced() {
        return Err(Fail::restarting());
    }
    if app.vault.status().shares_confirmed {
        return Err(Fail::conflict_because("The vault is set up already."));
    }
    let dir = &app.config.data_dir;
    if !code_is_right(dir, &input.setup_code)? {
        app.denials.add(ip, "vault.init", "bad_setup_code");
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
        return Err(Fail::invalid_because(
            "This machine has no TPM, so it cannot open the vault by itself.",
        ));
    }
    try_owner(&app.hooks, input)?;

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
    let owner = wait(auth.local.create(&input.owner_username, password)).map_err(admin_fail)?;
    let known = Known::local(&owner, "");
    let subject = known.id.clone();
    vault.put_grant(
        &system,
        Grant {
            id: String::new(),
            subject_kind: SubjectKind::User,
            subject: subject.clone(),
            subject_display: owner.username.clone(),
            folder: String::new(),
            capabilities: Vec::new(),
            system_role: Some(SystemRole::Owner),
            expires_at: None,
        },
    )?;
    let code = OwnerCode {
        hash: sha256_hex(plain_code(&input.setup_code).as_bytes()),
        identity: subject.clone(),
    };
    let value = serde_json::to_vec(&code).map_err(|_| Fail::internal())?;
    let op = KvOp::Put {
        collection: COLLECTION.into(),
        key: OWNER_CODE.into(),
        value: SecretBytes::new(value),
        expires_at: Some(app.vault.now() + OWNER_CODE_TTL_MS),
        expected: None,
    };
    let event =
        AuditEvent::new("account.create", Outcome::Success).target(&subject, Some(&owner.username));
    vault.kv_write(&system, vec![op, known.save(app.now())?], vec![event])?;
    if input.auto_unseal
        && let Some(auto) = &app.hooks.auto_unseal
    {
        vault.enable_auto_unseal(&system, auto.as_ref())?;
    }
    Ok(InitResult {
        shares: shares.iter().map(|s| s.expose().to_owned()).collect(),
    })
}

/// For one day the setup code is also the code with which the first owner sets up TOTP. Gives a normal enrolment
/// code when it fits, so the guard against guessing and "use once" stay with the sign-in part.
pub fn owner_enrol_code(app: &App, given: &str) -> Result<Option<Secret>, Fail> {
    let Some(item) = app.vault.kv_get(COLLECTION, OWNER_CODE)? else {
        return Ok(None);
    };
    let code: OwnerCode =
        serde_json::from_slice(item.value.expose()).map_err(|_| Fail::internal())?;
    let hash = sha256_hex(plain_code(given).as_bytes());
    if !same(hash.as_bytes(), code.hash.as_bytes()) {
        return Ok(None);
    }
    Ok(Some(app.auth()?.sign_in.issue_enrol_code(&code.identity)?))
}

/// Call after the enrolment of a person: the setup code is used up.
pub fn owner_enrolled(app: &App, ctx: &Context, who: &Principal) -> Result<(), Fail> {
    let Some(item) = app.vault.kv_get(COLLECTION, OWNER_CODE)? else {
        return Ok(());
    };
    let code: OwnerCode =
        serde_json::from_slice(item.value.expose()).map_err(|_| Fail::internal())?;
    if code.identity == who.id {
        let op = KvOp::Delete {
            collection: COLLECTION.into(),
            key: OWNER_CODE.into(),
            expected: None,
        };
        app.vault.kv_write(ctx, vec![op], Vec::new())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_code_is_kept_until_the_setup_and_read_leniently() {
        let dir = tempfile::tempdir().unwrap();
        let v = open_vault(dir.path(), Options::default()).unwrap();
        let code = fs::read_to_string(code_file(dir.path())).unwrap();
        assert_eq!(code.len(), 23);
        prepare_code(dir.path(), &v).unwrap();
        assert_eq!(fs::read_to_string(code_file(dir.path())).unwrap(), code);
        let typed = code.to_lowercase().replace('-', " ");
        assert!(code_is_right(dir.path(), &typed).unwrap());
        for bad in ["", "-", "AAAAA-AAAAA-AAAAA-AAAAA", &code[..22]] {
            assert!(!code_is_right(dir.path(), bad).unwrap(), "{bad}");
        }
        // An empty file is no code, also for an empty answer.
        fs::write(code_file(dir.path()), "").unwrap();
        assert!(!code_is_right(dir.path(), "").unwrap());
    }

    /// K6. The state of the folder after each step, made by hand.
    #[test]
    fn a_restore_that_was_stopped_goes_on_at_the_next_start() {
        for steps in 0..=5 {
            let dir = tempfile::tempdir().unwrap();
            let d = dir.path();
            let read = |p: PathBuf| fs::read_to_string(p).unwrap();
            fs::write(vault_file(d), "old").unwrap();
            fs::write(d.join(crate::syslog::BESIDE), "mark").unwrap();
            fs::write(waiting_file(d), "file").unwrap();
            fs::write(d.join("upload-x"), "file").unwrap();
            fs::write(fresh_file(d), if steps == 0 { "ne" } else { "new" }).unwrap();
            if steps >= 1 {
                fs::rename(fresh_file(d), next_file(d)).unwrap();
            }
            if steps >= 2 {
                let made = fs::metadata(next_file(d)).unwrap().modified().unwrap();
                let made = made
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let old = d.join(format!("vault.redb.before-restore-{made}"));
                fs::hard_link(vault_file(d), old).unwrap();
            }
            if steps >= 3 {
                remove(&d.join(crate::syslog::BESIDE)).unwrap();
            }
            if steps >= 4 {
                fs::write(restored_mark(d), "").unwrap();
            }
            if steps >= 5 {
                fs::rename(next_file(d), vault_file(d)).unwrap();
            }
            put_in_place(d).unwrap();
            let (want, files) = if steps == 0 { ("old", 2) } else { ("new", 3) };
            assert_eq!(read(vault_file(d)), want, "{steps}");
            assert_eq!(fs::read_dir(d).unwrap().count(), files, "{steps}");
            assert_eq!(restored_mark(d).exists(), steps > 0);
            let kept = fs::read_dir(d).unwrap().map(|e| e.unwrap().path());
            for old in kept.filter(|p| p.to_string_lossy().contains("before-restore")) {
                assert_eq!(read(old), "old");
            }
            // Once more: nothing is left to do.
            put_in_place(d).unwrap();
            assert_eq!(read(vault_file(d)), want);
        }
    }

    /// K16.
    #[test]
    fn an_older_vault_with_the_same_name_stays() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::write(vault_file(d), "old").unwrap();
        fs::write(next_file(d), "new").unwrap();
        let made = fs::metadata(next_file(d)).unwrap().modified().unwrap();
        let made = made.duration_since(std::time::UNIX_EPOCH).unwrap();
        let name = format!("vault.redb.before-restore-{}", made.as_secs());
        fs::write(d.join(&name), "older").unwrap();
        put_in_place(d).unwrap();
        let read = |p: PathBuf| fs::read_to_string(p).unwrap();
        assert_eq!(read(vault_file(d)), "new");
        assert_eq!(read(d.join(&name)), "older");
        assert_eq!(read(d.join(format!("{name}-1"))), "old");
    }

    /// K16. A restored vault that cannot be looked at is not the same as none.
    #[test]
    fn a_restored_vault_that_cannot_be_read_stops_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::write(vault_file(d), "old").unwrap();
        std::os::unix::fs::symlink(next_file(d), next_file(d)).unwrap();
        assert!(put_in_place(d).is_err());
        assert_eq!(fs::read_to_string(vault_file(d)).unwrap(), "old");
    }

    #[test]
    fn the_setup_is_open_until_the_shares_are_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Context::system("test");
        let v = open_vault(dir.path(), Options::default()).unwrap();
        v.init(&ctx, ShareOptions::default()).unwrap();
        drop(v);
        // The answer with the shares got lost: the code still works, also when its file is gone.
        fs::remove_file(code_file(dir.path())).unwrap();
        let v = open_vault(dir.path(), Options::default()).unwrap();
        assert!(v.status().initialised && !v.status().shares_confirmed);
        assert!(code_file(dir.path()).exists());
        let shares = v.init(&ctx, ShareOptions::default()).unwrap();
        for s in &shares[..3] {
            v.confirm_share(&ctx, s.expose(), None).unwrap();
        }
        drop(v);
        let v = open_vault(dir.path(), Options::default()).unwrap();
        assert!(v.status().shares_confirmed && v.status().sealed);
        assert!(!code_file(dir.path()).exists());
    }
}
