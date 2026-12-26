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

fn vault_file(dir: &Path) -> PathBuf {
    dir.join("vault.redb")
}
/// The console tool shows the content of this file.
#[must_use]
pub fn code_file(dir: &Path) -> PathBuf {
    dir.join("setup-code")
}

fn remove(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => fs::File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all(),
    }
}

/// Opens the vault, or makes an empty one with a new setup code.
pub fn open_vault(dir: &Path, options: Options) -> Result<Vault, StartError> {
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

fn code_is_right(dir: &Path, given: &str) -> Result<bool, Fail> {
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
