//! Storage as this crate needs it. sv-server implements [`Store`] on the encrypted database.
use serde::{Serialize, de::DeserializeOwned};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use zeroize::Zeroizing;

/// Record groups. The value is stable: it may be used as a table label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Table {
    SamlRequest,
    SamlAssertion,
    Ticket,
    Session,
    Totp,
    TotpPending,
    EnrolCode,
    LocalAccount,
    Machine,
    MachineIndex,
    AwsKey,
    AwsReplay,
    PersonLink,
    OidcRequest,
    /// One record for each app registration, with all its signing keys.
    OidcKeys,
    /// Links of a Microsoft account that wait for an administrator.
    LinkRequest,
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("storage failed ({0})")]
pub struct StoreError(pub &'static str);

impl StoreError {
    /// A lasting record is damaged or gone, or nobody can say which one is. This never means "there is no
    /// such record": what depends on it is refused until an owner took the record out of the vault.
    #[must_use]
    pub fn is_lost(&self) -> bool {
        matches!(self.0, "integrity" | "decode")
    }
}

/// Raw record. Zeroized, because most records hold a secret.
pub type Bytes = Zeroizing<Vec<u8>>;

/// Every method is atomic. A record whose `expires_at` is at or before `now` does not exist any more.
/// Values hold secrets and keys may hold names: encrypt the first and hash the second before the disk.
pub trait Store: Send + Sync {
    fn get(&self, table: Table, key: &str, now: i64) -> Result<Option<Bytes>, StoreError>;
    /// Writes only if the key is free. False: somebody else has it.
    fn insert_new(
        &self,
        table: Table,
        key: &str,
        value: &[u8],
        expires_at: Option<i64>,
        now: i64,
    ) -> Result<bool, StoreError>;
    /// Compare and swap; keeps the expiry of the record. False: the record is gone or changed.
    fn replace(
        &self,
        table: Table,
        key: &str,
        expected: &[u8],
        value: &[u8],
        now: i64,
    ) -> Result<bool, StoreError>;
    /// Reads and removes in one step: of two callers only one gets the record.
    fn take(&self, table: Table, key: &str, now: i64) -> Result<Option<Bytes>, StoreError>;
    fn list(&self, table: Table, now: i64) -> Result<Vec<(String, Bytes)>, StoreError>;
    /// Number of records, expired ones that were not purged yet included.
    fn count(&self, table: Table) -> Result<usize, StoreError>;
    /// Removes expired records and returns how many. To be called every minute.
    fn purge_expired(&self, now: i64) -> Result<usize, StoreError>;
}

pub(crate) fn encode<T: Serialize>(value: &T) -> Result<Bytes, StoreError> {
    serde_json::to_vec(value)
        .map(Zeroizing::new)
        .map_err(|_| StoreError("encode"))
}

pub(crate) fn decode<T: DeserializeOwned>(raw: &[u8]) -> Result<T, StoreError> {
    // The serde message could quote the record, so it is dropped.
    serde_json::from_slice(raw).map_err(|_| StoreError("decode"))
}

pub(crate) fn load<T: DeserializeOwned>(
    store: &dyn Store,
    table: Table,
    key: &str,
    now: i64,
) -> Result<Option<T>, StoreError> {
    store.get(table, key, now)?.map(|b| decode(&b)).transpose()
}

pub(crate) fn save_new<T: Serialize>(
    store: &dyn Store,
    table: Table,
    key: &str,
    value: &T,
    expires_at: Option<i64>,
    now: i64,
) -> Result<bool, StoreError> {
    store.insert_new(table, key, &encode(value)?, expires_at, now)
}

/// Read, change, compare and swap, again if somebody was faster. `change` may refuse with an error;
/// None means that there is no such record.
pub(crate) fn update<T, R, E>(
    store: &dyn Store,
    table: Table,
    key: &str,
    now: i64,
    mut change: impl FnMut(&mut T) -> Result<R, E>,
) -> Result<Option<R>, E>
where
    T: Serialize + DeserializeOwned,
    E: From<StoreError>,
{
    for _ in 0..64 {
        let Some(old) = store.get(table, key, now)? else {
            return Ok(None);
        };
        let mut value: T = decode(&old)?;
        let out = change(&mut value)?;
        let new = encode(&value)?;
        if *new == *old || store.replace(table, key, &old, &new, now)? {
            return Ok(Some(out));
        }
    }
    Err(StoreError("contention").into())
}

type Rows = HashMap<(Table, String), (Bytes, Option<i64>)>;

/// Keeps everything in memory. For tests, and for records that may be lost at a restart.
#[derive(Default)]
pub struct MemoryStore(Mutex<Rows>);

impl MemoryStore {
    fn rows(&self) -> MutexGuard<'_, Rows> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn alive(expires_at: Option<i64>, now: i64) -> bool {
    expires_at.is_none_or(|e| e > now)
}

impl Store for MemoryStore {
    fn get(&self, table: Table, key: &str, now: i64) -> Result<Option<Bytes>, StoreError> {
        let rows = self.rows();
        let row = rows.get(&(table, key.to_owned()));
        Ok(row.filter(|r| alive(r.1, now)).map(|r| r.0.clone()))
    }

    fn insert_new(
        &self,
        table: Table,
        key: &str,
        value: &[u8],
        expires_at: Option<i64>,
        now: i64,
    ) -> Result<bool, StoreError> {
        let mut rows = self.rows();
        let id = (table, key.to_owned());
        if rows.get(&id).is_some_and(|r| alive(r.1, now)) {
            return Ok(false);
        }
        rows.insert(id, (Zeroizing::new(value.to_vec()), expires_at));
        Ok(true)
    }

    fn replace(
        &self,
        table: Table,
        key: &str,
        expected: &[u8],
        value: &[u8],
        now: i64,
    ) -> Result<bool, StoreError> {
        let mut rows = self.rows();
        match rows.get_mut(&(table, key.to_owned())) {
            Some(row) if alive(row.1, now) && row.0.as_slice() == expected => {
                row.0 = Zeroizing::new(value.to_vec());
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn take(&self, table: Table, key: &str, now: i64) -> Result<Option<Bytes>, StoreError> {
        let row = self.rows().remove(&(table, key.to_owned()));
        Ok(row.filter(|r| alive(r.1, now)).map(|r| r.0))
    }

    fn list(&self, table: Table, now: i64) -> Result<Vec<(String, Bytes)>, StoreError> {
        let rows = self.rows();
        let mut out: Vec<_> = rows
            .iter()
            .filter(|((t, _), row)| *t == table && alive(row.1, now))
            .map(|((_, k), row)| (k.clone(), row.0.clone()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    fn count(&self, table: Table) -> Result<usize, StoreError> {
        Ok(self.rows().keys().filter(|(t, _)| *t == table).count())
    }

    fn purge_expired(&self, now: i64) -> Result<usize, StoreError> {
        let mut rows = self.rows();
        let before = rows.len();
        rows.retain(|_, row| alive(row.1, now));
        Ok(before - rows.len())
    }
}
