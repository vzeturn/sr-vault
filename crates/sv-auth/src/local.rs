//! Break-glass accounts: Argon2id password here, TOTP always after it.
use crate::clock::Clock;
use crate::crypto::{Secret, random, same};
use crate::error::{AuthError, Refusal, unless_lost};
use crate::principal::Principal;
use crate::store::{Store, Table, decode, load, save_new, update};
use crate::ticket::Holder;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use sv_types::AuthMethod;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

pub const MIN_PASSWORD_CHARS: usize = 14;
/// Longer input is refused before it is hashed.
pub const MAX_PASSWORD_BYTES: usize = 1024;
/// Each hash takes 64 MiB, so only a few run at the same time.
const PARALLEL_HASHES: usize = 4;
/// Sign-ins that wait in line for a free place, so four strangers cannot crowd out the last way in.
/// More, or a longer wait, answer "overloaded".
const WAITING: usize = 32;
const LONGEST_WAIT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy)]
pub struct HashCost {
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}

impl Default for HashCost {
    /// SPEC section 3.
    fn default() -> Self {
        Self {
            memory_kib: 64 * 1024,
            passes: 3,
            lanes: 1,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Hashed {
    m: u32,
    t: u32,
    p: u32,
    salt: String,
    #[serde(with = "crate::crypto::stored")]
    hash: Secret,
}

#[derive(Serialize, Deserialize)]
struct Record {
    id: String,
    password: Hashed,
    enabled: bool,
    /// Goes up when the password or the state changes: sign-ins that began before are worth nothing.
    #[serde(default)]
    generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAccount {
    pub id: String,
    pub username: String,
    pub enabled: bool,
}

pub struct LocalAccounts {
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
    cost: HashCost,
    /// Stands in for accounts that do not exist, so they cost the same work.
    decoy: Hashed,
    slots: Arc<Semaphore>,
    line: Semaphore,
    hashes_done: AtomicU64,
}

fn argon(password: &str, salt: &[u8], cost: HashCost) -> Result<Zeroizing<[u8; 32]>, AuthError> {
    let params = Params::new(cost.memory_kib, cost.passes, cost.lanes, Some(32))
        .map_err(|_| AuthError::Internal("argon2 parameters"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, out.as_mut_slice())
        .map_err(|_| AuthError::Internal("argon2"))?;
    Ok(out)
}

fn make_hash(password: &str, cost: HashCost) -> Result<Hashed, AuthError> {
    let salt = random::<16>()?;
    let hash = argon(password, salt.as_slice(), cost)?;
    Ok(Hashed {
        m: cost.memory_kib,
        t: cost.passes,
        p: cost.lanes,
        salt: STANDARD.encode(salt.as_slice()),
        hash: Secret::new(STANDARD.encode(hash.as_slice())),
    })
}

fn check_hash(password: &str, stored: &Hashed) -> Result<bool, AuthError> {
    let broken = |_| AuthError::Internal("password record");
    let salt = STANDARD.decode(&stored.salt).map_err(broken)?;
    let want = Zeroizing::new(STANDARD.decode(stored.hash.expose()).map_err(broken)?);
    let cost = HashCost {
        memory_kib: stored.m,
        passes: stored.t,
        lanes: stored.p,
    };
    Ok(same(argon(password, &salt, cost)?.as_slice(), &want))
}

/// Lower-case name of 1 to 64 letters, digits, dot, dash and underscore.
fn name_of(username: &str) -> Option<String> {
    let name = username.trim().to_ascii_lowercase();
    let ok = (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    ok.then_some(name)
}

fn check_policy(name: &str, password: &Secret) -> Result<(), AuthError> {
    let p = password.expose();
    if p.chars().count() < MIN_PASSWORD_CHARS || p.len() > MAX_PASSWORD_BYTES {
        return Err(AuthError::Config(
            "the password must have 14 or more characters".into(),
        ));
    }
    if p.to_lowercase().contains(name) && name.len() > 3 {
        return Err(AuthError::Config(
            "the password must not contain the user name".into(),
        ));
    }
    if sv_types::password::easy_to_guess(p) {
        return Err(AuthError::Config("the password is easy to guess".into()));
    }
    Ok(())
}

/// Identity of an account id.
fn identity(id: &str) -> String {
    format!("local:{id}")
}

impl LocalAccounts {
    pub fn new(
        store: Arc<dyn Store>,
        clock: Arc<dyn Clock>,
        cost: HashCost,
    ) -> Result<Self, AuthError> {
        let nobody = crate::crypto::random_token()?;
        Ok(Self {
            store,
            clock,
            cost,
            decoy: make_hash(nobody.expose(), cost)?,
            slots: Arc::new(Semaphore::new(PARALLEL_HASHES)),
            line: Semaphore::new(WAITING),
            hashes_done: AtomicU64::new(0),
        })
    }

    /// Number of password hashes computed since the start, for metrics and tests.
    #[must_use]
    pub fn hashes_done(&self) -> u64 {
        self.hashes_done.load(Ordering::Relaxed)
    }

    async fn hashing<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, AuthError> + Send + 'static,
    ) -> Result<T, AuthError> {
        let busy = |_| AuthError::Overloaded;
        let permit = if let Ok(free) = Arc::clone(&self.slots).try_acquire_owned() {
            free
        } else {
            let _place = self.line.try_acquire().map_err(busy)?;
            let turn = Arc::clone(&self.slots).acquire_owned();
            tokio::time::timeout(LONGEST_WAIT, turn)
                .await
                .map_err(|_| AuthError::Overloaded)?
                .map_err(|_| AuthError::Internal("hash slots"))?
        };
        self.hashes_done.fetch_add(1, Ordering::Relaxed);
        // The permit moves into the task: a caller that hangs up does not free the slot early.
        tokio::task::spawn_blocking(move || {
            let out = work();
            drop(permit);
            out
        })
        .await
        .map_err(|_| AuthError::Internal("hash task"))?
    }

    pub async fn create(
        &self,
        username: &str,
        password: Secret,
    ) -> Result<LocalAccount, AuthError> {
        let name = name_of(username)
            .ok_or_else(|| AuthError::Config("user name: letters, digits, dot, dash".into()))?;
        check_policy(&name, &password)?;
        let cost = self.cost;
        let hashed = self
            .hashing(move || make_hash(password.expose(), cost))
            .await?;
        let record = Record {
            id: uuid::Uuid::new_v4().to_string(),
            password: hashed,
            enabled: true,
            generation: 0,
        };
        let now = self.clock.now_ms();
        if !save_new(&*self.store, Table::LocalAccount, &name, &record, None, now)? {
            return Err(AuthError::Config("this user name exists".into()));
        }
        Ok(LocalAccount {
            id: record.id,
            username: name,
            enabled: true,
        })
    }

    /// Returns the identity of the account. From outside use
    /// [`crate::signin::SignIn::set_local_password`], which also ends its tickets and sessions.
    pub(crate) async fn set_password(
        &self,
        username: &str,
        password: Secret,
    ) -> Result<String, AuthError> {
        let name = name_of(username).ok_or(Refusal::UnknownAccount)?;
        check_policy(&name, &password)?;
        let cost = self.cost;
        let hashed = self
            .hashing(move || make_hash(password.expose(), cost))
            .await?;
        self.edit(&name, |r| r.password = hashed.clone())
    }

    pub(crate) fn set_enabled(&self, username: &str, enabled: bool) -> Result<String, AuthError> {
        let name = name_of(username).ok_or(Refusal::UnknownAccount)?;
        self.edit(&name, |r| r.enabled = enabled)
    }

    fn edit(&self, name: &str, mut f: impl FnMut(&mut Record)) -> Result<String, AuthError> {
        let now = self.clock.now_ms();
        update(
            &*self.store,
            Table::LocalAccount,
            name,
            now,
            |r: &mut Record| {
                f(r);
                r.generation = r.generation.wrapping_add(1);
                Ok::<_, AuthError>(identity(&r.id))
            },
        )?
        .ok_or_else(|| Refusal::UnknownAccount.into())
    }

    /// Returns the identity of the account that is gone.
    pub(crate) fn delete(&self, username: &str) -> Result<Option<String>, AuthError> {
        let Some(name) = name_of(username) else {
            return Ok(None);
        };
        let now = self.clock.now_ms();
        let Some(raw) = self.store.take(Table::LocalAccount, &name, now)? else {
            return Ok(None);
        };
        Ok(Some(identity(&decode::<Record>(&raw)?.id)))
    }

    /// The account still exists, is enabled and has not changed since the password was checked.
    pub(crate) fn is_current(&self, holder: &Holder) -> Result<bool, AuthError> {
        let now = self.clock.now_ms();
        let who = &holder.principal;
        let r: Option<Record> = load(&*self.store, Table::LocalAccount, &who.login, now)?;
        Ok(r.is_some_and(|r| {
            r.enabled && r.generation == holder.generation && identity(&r.id) == who.id
        }))
    }

    /// The account with this identity, if it still has this name. Reads no other record.
    pub fn of_identity(&self, id: &str, login: &str) -> Result<Option<LocalAccount>, AuthError> {
        let now = self.clock.now_ms();
        let r: Option<Record> = load(&*self.store, Table::LocalAccount, login, now)?;
        Ok(r.filter(|r| identity(&r.id) == id).map(|r| LocalAccount {
            id: r.id,
            username: login.to_owned(),
            enabled: r.enabled,
        }))
    }

    pub fn list(&self) -> Result<Vec<LocalAccount>, AuthError> {
        self.store
            .list(Table::LocalAccount, self.clock.now_ms())?
            .into_iter()
            .map(|(username, raw)| {
                let r: Record = decode(&raw)?;
                Ok(LocalAccount {
                    id: r.id,
                    username,
                    enabled: r.enabled,
                })
            })
            .collect()
    }

    /// First factor only. Unknown names, disabled accounts and wrong passwords all cost one hash.
    pub async fn check_password(
        &self,
        username: &str,
        password: &Secret,
    ) -> Result<Holder, AuthError> {
        if password.is_empty() || password.expose().len() > MAX_PASSWORD_BYTES {
            return Err(Refusal::InvalidInput.into());
        }
        let now = self.clock.now_ms();
        let name = name_of(username);
        let read: Result<Option<Record>, _> = match &name {
            Some(n) => load(&*self.store, Table::LocalAccount, n, now),
            None => Ok(None),
        };
        let stored = match &read {
            Ok(Some(r)) => r.password.clone(),
            _ => self.decoy.clone(),
        };
        let given = password.clone();
        let right = self
            .hashing(move || check_hash(given.expose(), &stored))
            .await?;
        // To the caller the same as a wrong password: that there is such an account is not told.
        let record = match unless_lost(read.map_err(AuthError::from), "break-glass account")? {
            Some(record) => record,
            None => return Err(Refusal::AccountUnreadable.into()),
        };
        match (record, name) {
            (Some(r), Some(login)) if right && r.enabled => Ok(Holder {
                principal: Principal::new(
                    identity(&r.id),
                    AuthMethod::BreakGlass,
                    login.clone(),
                    login,
                    Vec::new(),
                ),
                generation: r.generation,
                link: None,
                browser_hash: None,
            }),
            (Some(_), _) if right => Err(Refusal::AccountDisabled.into()),
            (Some(_), _) => Err(Refusal::BadCredentials.into()),
            _ => Err(Refusal::UnknownAccount.into()),
        }
    }
}
