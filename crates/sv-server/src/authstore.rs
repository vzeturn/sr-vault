//! Storage of `sv-auth` on the encrypted collections of `sv-core`.
//!
//! Every method is one compare-and-swap in one transaction of the vault. The row key is a hash; the real key stands
//! in front of the value inside the encrypted part, because `list` has to give it back.
//!
//! Open SAML requests, tickets between two factors and used AWS signatures stay in memory. A stranger can create
//! the first kind without signing in, so they must not reach the disk; and an answer to a request that a restart
//! has forgotten is refused, so nothing can be used twice.
//!
//! What ordinary use changes in a lasting record has a row of its own with an end, see [`crate::split`].
use crate::error::Fail;
use crate::split;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use sv_auth::store::Bytes;
use sv_auth::{MemoryStore, Store, StoreError, Table};
use sv_core::{AuditEvent, Context, Error, KvOp, SecretBytes, Vault};
use sv_types::Outcome;
use zeroize::Zeroizing;

const PAGE: usize = 1000;
/// Tries when another call changes the same record at the same time.
const TRIES: usize = 32;

thread_local! {
    /// Audit records that go into the next write of this thread, see [`audited`].
    static ATTACHED: RefCell<Option<(Context, AuditEvent)>> = const { RefCell::new(None) };
}

/// Runs one administrative change. Its audit record is written in the same transaction as the first change that
/// `change` makes: there is no moment with the change on the disk and without its record.
pub fn audited<T, E: Into<Fail>>(
    vault: &Vault,
    ctx: &Context,
    event: AuditEvent,
    change: impl FnOnce() -> Result<T, E>,
) -> Result<T, Fail> {
    ATTACHED.set(Some((ctx.clone(), event.clone())));
    let result = change().map_err(Into::into);
    let left = ATTACHED.take();
    match result {
        Ok(done) => {
            if let Some((ctx, event)) = left {
                vault.record(&ctx, event)?;
            }
            Ok(done)
        }
        Err(fail) => {
            let mut failed = event.detail("why", fail.code);
            failed.outcome = Outcome::Failure;
            vault.record(ctx, failed)?;
            Err(fail)
        }
    }
}

pub struct VaultStore {
    vault: Arc<Vault>,
    /// The time step up to which a code can have been used before this store was opened, one step ahead included.
    step_at_opening: i64,
    /// Held while a record of two rows is read and written: a new factor must not get the count of the old one.
    two_rows: Mutex<()>,
}

fn broken(e: Error) -> StoreError {
    StoreError(e.code())
}
pub fn collection(table: Table) -> String {
    format!("auth/{table:?}")
}
/// The rows with an end beside the lasting ones of a table.
fn using(table: Table) -> String {
    format!("auth/{table:?}.use")
}
fn row(key: &str) -> String {
    sv_auth::crypto::sha256_hex(key.as_bytes())
}
fn wrap(key: &str, value: &[u8]) -> SecretBytes {
    let mut out = Vec::with_capacity(4 + key.len() + value.len());
    out.extend((key.len() as u32).to_be_bytes());
    out.extend(key.as_bytes());
    out.extend(value);
    SecretBytes::new(out)
}
pub(crate) fn unwrap(stored: &SecretBytes) -> Result<(String, Bytes), StoreError> {
    let parts = || {
        let (n, rest) = stored.expose().split_first_chunk::<4>()?;
        let (key, value) = rest.split_at_checked(u32::from_be_bytes(*n) as usize)?;
        let key = std::str::from_utf8(key).ok()?.to_owned();
        Some((key, Zeroizing::new(value.to_vec())))
    };
    parts().ok_or(StoreError("integrity"))
}

struct Found {
    revision: u64,
    expires_at: Option<i64>,
    /// The whole record.
    value: Bytes,
    /// The lasting part as it is stored.
    stored: Option<Bytes>,
    /// Revision of the row beside it.
    using: Option<u64>,
}

/// One row of a table that has two for each record.
fn put(collection: String, key: &str, value: &[u8], end: Option<i64>, was: Option<u64>) -> KvOp {
    KvOp::Put {
        collection,
        key: row(key),
        value: wrap(key, value),
        expires_at: end,
        expected: was,
    }
}

impl VaultStore {
    #[must_use]
    pub fn new(vault: Arc<Vault>) -> Self {
        Self {
            step_at_opening: vault.now() / 30_000 + 1,
            two_rows: Mutex::new(()),
            vault,
        }
    }

    fn turn(&self, table: Table) -> Option<MutexGuard<'_, ()>> {
        split::is_split(table).then(|| self.two_rows.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn find(&self, table: Table, key: &str) -> Result<Option<Found>, StoreError> {
        let get = |collection: &str| {
            let item = self.vault.kv_get(collection, &row(key)).map_err(broken)?;
            let Some(item) = item else {
                return Ok(None);
            };
            let (stored_key, value) = unwrap(&item.value)?;
            if stored_key != key {
                return Err(StoreError("integrity"));
            }
            Ok(Some((item.revision, item.expires_at, value)))
        };
        // The count first: with a new record in between an old count is only too high, never too low.
        let beside = match split::is_split(table) {
            true => get(&using(table))?,
            false => None,
        };
        let Some((revision, expires_at, value)) = get(&collection(table))? else {
            return Ok(None);
        };
        let mut found = Found {
            revision,
            expires_at,
            stored: None,
            using: beside.as_ref().map(|b| b.0),
            value,
        };
        if split::is_split(table) {
            let count = beside.as_ref().map(|b| b.2.as_slice());
            found.stored = Some(found.value.clone());
            found.value = split::join(table, found.value, count, self.step_at_opening);
        }
        Ok(Some(found))
    }

    /// The rows of a record. `old` is None for a new one.
    fn rows(
        &self,
        table: Table,
        key: &str,
        value: &[u8],
        end: Option<i64>,
        old: Option<&Found>,
    ) -> Vec<KvOp> {
        let was = Some(old.map_or(0, |o| o.revision));
        let parts = match end {
            None => split::split(table, value),
            Some(_) => None,
        };
        let Some((lasting, count)) = parts else {
            return vec![put(collection(table), key, value, end, was)];
        };
        let until = Some(self.vault.now() + split::USE_MS);
        // A new record may find a count that is not in use any more, so any revision is good then.
        let beside = put(using(table), key, &count, until, old.and_then(|o| o.using));
        if old.and_then(|o| o.stored.as_ref()) == Some(&lasting) {
            return vec![beside];
        }
        vec![put(collection(table), key, &lasting, None, was), beside]
    }

    fn all(&self, collection: &str) -> Result<Vec<(String, Bytes)>, StoreError> {
        let mut out = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let page = self
                .vault
                .kv_list(collection, after.as_deref(), PAGE)
                .map_err(broken)?;
            let full = page.len() == PAGE;
            after = page.last().map(|i| i.key.clone());
            for item in &page {
                out.push(unwrap(&item.value)?);
            }
            if !full {
                return Ok(out);
            }
        }
    }

    /// False: somebody else was faster.
    fn write(&self, ops: Vec<KvOp>) -> Result<bool, StoreError> {
        let (ctx, events) = match ATTACHED.take() {
            Some((ctx, event)) => (ctx, vec![event]),
            None => (Context::system("auth"), Vec::new()),
        };
        let keep = events.first().cloned();
        match self.vault.kv_write(&ctx, ops, events) {
            Ok(_) => Ok(true),
            Err(Error::StaleRevision) => {
                // Nothing was written, so the audit record waits for the next try.
                ATTACHED.set(keep.map(|e| (ctx, e)));
                Ok(false)
            }
            Err(e) => Err(broken(e)),
        }
    }
}

impl Store for VaultStore {
    fn get(&self, table: Table, key: &str, _now: i64) -> Result<Option<Bytes>, StoreError> {
        Ok(self.find(table, key)?.map(|f| f.value))
    }

    fn insert_new(
        &self,
        table: Table,
        key: &str,
        value: &[u8],
        expires_at: Option<i64>,
        _now: i64,
    ) -> Result<bool, StoreError> {
        let _turn = self.turn(table);
        self.write(self.rows(table, key, value, expires_at, None))
    }

    fn replace(
        &self,
        table: Table,
        key: &str,
        expected: &[u8],
        value: &[u8],
        _now: i64,
    ) -> Result<bool, StoreError> {
        let _turn = self.turn(table);
        let Some(old) = self.find(table, key)? else {
            return Ok(false);
        };
        if !sv_auth::crypto::same(&old.value, expected) {
            return Ok(false);
        }
        self.write(self.rows(table, key, value, old.expires_at, Some(&old)))
    }

    fn take(&self, table: Table, key: &str, _now: i64) -> Result<Option<Bytes>, StoreError> {
        let _turn = self.turn(table);
        for _ in 0..TRIES {
            let Some(old) = self.find(table, key)? else {
                return Ok(None);
            };
            let delete = |collection: String, was: u64| KvOp::Delete {
                collection,
                key: row(key),
                expected: Some(was),
            };
            let mut ops = vec![delete(collection(table), old.revision)];
            ops.extend(old.using.map(|was| delete(using(table), was)));
            if self.write(ops)? {
                return Ok(Some(old.value));
            }
        }
        Err(StoreError("contention"))
    }

    fn list(&self, table: Table, _now: i64) -> Result<Vec<(String, Bytes)>, StoreError> {
        let _turn = self.turn(table);
        let mut out = self.all(&collection(table))?;
        if split::is_split(table) {
            let counts: HashMap<_, _> = self.all(&using(table))?.into_iter().collect();
            for (key, value) in &mut out {
                let count = counts.get(key).map(|c| c.as_slice());
                *value = split::join(table, std::mem::take(value), count, self.step_at_opening);
            }
        }
        Ok(out)
    }

    fn count(&self, table: Table) -> Result<usize, StoreError> {
        Ok(self.all(&collection(table))?.len())
    }

    fn purge_expired(&self, _now: i64) -> Result<usize, StoreError> {
        let n = self.vault.kv_purge_expired().map_err(broken)?;
        Ok(usize::try_from(n).unwrap_or(usize::MAX))
    }
}

/// Short-lived records in memory, everything else in the vault.
pub struct SplitStore {
    disk: VaultStore,
    memory: MemoryStore,
}

impl SplitStore {
    #[must_use]
    pub fn new(vault: Arc<Vault>) -> Self {
        Self {
            disk: VaultStore::new(vault),
            memory: MemoryStore::default(),
        }
    }
    fn part(&self, table: Table) -> &dyn Store {
        match table {
            Table::SamlRequest | Table::SamlAssertion | Table::Ticket | Table::AwsReplay => {
                &self.memory
            }
            _ => &self.disk,
        }
    }
}

impl Store for SplitStore {
    fn get(&self, table: Table, key: &str, now: i64) -> Result<Option<Bytes>, StoreError> {
        self.part(table).get(table, key, now)
    }
    fn insert_new(
        &self,
        table: Table,
        key: &str,
        value: &[u8],
        expires_at: Option<i64>,
        now: i64,
    ) -> Result<bool, StoreError> {
        self.part(table)
            .insert_new(table, key, value, expires_at, now)
    }
    fn replace(
        &self,
        table: Table,
        key: &str,
        expected: &[u8],
        value: &[u8],
        now: i64,
    ) -> Result<bool, StoreError> {
        self.part(table).replace(table, key, expected, value, now)
    }
    fn take(&self, table: Table, key: &str, now: i64) -> Result<Option<Bytes>, StoreError> {
        self.part(table).take(table, key, now)
    }
    fn list(&self, table: Table, now: i64) -> Result<Vec<(String, Bytes)>, StoreError> {
        self.part(table).list(table, now)
    }
    fn count(&self, table: Table) -> Result<usize, StoreError> {
        self.part(table).count(table)
    }
    fn purge_expired(&self, now: i64) -> Result<usize, StoreError> {
        Ok(self.memory.purge_expired(now)? + self.disk.purge_expired(now)?)
    }
}

#[cfg(test)]
#[path = "authstore_tests.rs"]
mod tests;
