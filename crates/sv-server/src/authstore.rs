//! Storage of `sv-auth` on the encrypted collections of `sv-core`.
//!
//! Every method is one compare-and-swap in one transaction of the vault. The row key is a hash; the real key stands
//! in front of the value inside the encrypted part, because `list` has to give it back.
//!
//! Open requests to SAML and to Microsoft, tickets between two factors and used AWS signatures stay in memory. A stranger
//! can create the first two kinds without signing in, so they must not reach the disk; and an answer to a request that a restart
//! has forgotten is refused, so nothing can be used twice.
use crate::error::Fail;
use std::cell::RefCell;
use std::sync::Arc;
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
}

fn broken(e: Error) -> StoreError {
    StoreError(e.code())
}
pub fn collection(table: Table) -> String {
    format!("auth/{table:?}")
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
fn unwrap(stored: &SecretBytes) -> Result<(String, Bytes), StoreError> {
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
    value: Bytes,
}

impl VaultStore {
    #[must_use]
    pub fn new(vault: Arc<Vault>) -> Self {
        Self { vault }
    }

    fn find(&self, table: Table, key: &str) -> Result<Option<Found>, StoreError> {
        let item = self.vault.kv_get(&collection(table), &row(key));
        let Some(item) = item.map_err(broken)? else {
            return Ok(None);
        };
        let (stored_key, value) = unwrap(&item.value)?;
        if stored_key != key {
            return Err(StoreError("integrity"));
        }
        Ok(Some(Found {
            revision: item.revision,
            expires_at: item.expires_at,
            value,
        }))
    }

    /// False: somebody else was faster.
    fn write(&self, op: KvOp) -> Result<bool, StoreError> {
        let (ctx, events) = match ATTACHED.take() {
            Some((ctx, event)) => (ctx, vec![event]),
            None => (Context::system("auth"), Vec::new()),
        };
        let keep = events.first().cloned();
        match self.vault.kv_write(&ctx, vec![op], events) {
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
        self.write(KvOp::Put {
            collection: collection(table),
            key: row(key),
            value: wrap(key, value),
            expires_at,
            expected: Some(0),
        })
    }

    fn replace(
        &self,
        table: Table,
        key: &str,
        expected: &[u8],
        value: &[u8],
        _now: i64,
    ) -> Result<bool, StoreError> {
        let Some(old) = self.find(table, key)? else {
            return Ok(false);
        };
        if !sv_auth::crypto::same(&old.value, expected) {
            return Ok(false);
        }
        self.write(KvOp::Put {
            collection: collection(table),
            key: row(key),
            value: wrap(key, value),
            expires_at: old.expires_at,
            expected: Some(old.revision),
        })
    }

    fn take(&self, table: Table, key: &str, _now: i64) -> Result<Option<Bytes>, StoreError> {
        for _ in 0..TRIES {
            let Some(old) = self.find(table, key)? else {
                return Ok(None);
            };
            let gone = self.write(KvOp::Delete {
                collection: collection(table),
                key: row(key),
                expected: Some(old.revision),
            })?;
            if gone {
                return Ok(Some(old.value));
            }
        }
        Err(StoreError("contention"))
    }

    fn list(&self, table: Table, _now: i64) -> Result<Vec<(String, Bytes)>, StoreError> {
        let mut out = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let page = self
                .vault
                .kv_list(&collection(table), after.as_deref(), PAGE)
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

    fn count(&self, table: Table) -> Result<usize, StoreError> {
        Ok(self.list(table, 0)?.len())
    }

    fn purge_expired(&self, _now: i64) -> Result<usize, StoreError> {
        let n = self.vault.kv_purge_expired().map_err(broken)?;
        Ok(usize::try_from(n).unwrap_or(usize::MAX))
    }
}

/// Short-lived records in memory, everything else in the vault.
pub struct SplitStore {
    disk: VaultStore,
    memory: Arc<MemoryStore>,
    /// Open requests to Microsoft.
    requests: MemoryStore,
}

impl SplitStore {
    #[must_use]
    pub fn new(vault: Arc<Vault>) -> Self {
        Self {
            disk: VaultStore::new(vault),
            memory: Arc::default(),
            requests: MemoryStore::default(),
        }
    }
    /// The same storage, but with open requests to Microsoft of its own: what begins at one cannot end at the other.
    #[must_use]
    pub fn beside(&self) -> Self {
        Self {
            disk: VaultStore::new(Arc::clone(&self.disk.vault)),
            memory: Arc::clone(&self.memory),
            requests: MemoryStore::default(),
        }
    }
    fn part(&self, table: Table) -> &dyn Store {
        match table {
            Table::SamlRequest | Table::SamlAssertion | Table::Ticket | Table::AwsReplay => {
                &*self.memory
            }
            Table::OidcRequest => &self.requests,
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
        let memory = self.memory.purge_expired(now)? + self.requests.purge_expired(now)?;
        Ok(memory + self.disk.purge_expired(now)?)
    }
}

#[cfg(test)]
#[path = "authstore_tests.rs"]
mod tests;
