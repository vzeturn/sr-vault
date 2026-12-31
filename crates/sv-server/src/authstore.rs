//! Storage of `sv-auth` on the encrypted collections of `sv-core`.
//!
//! Every method is one compare-and-swap in one transaction of the vault. The row key is a hash; the real key stands
//! in front of the value inside the encrypted part, because `list` has to give it back.
//!
//! Open requests to SAML and to Microsoft and tickets between two factors stay in memory. A stranger can create the
//! first two kinds without signing in, so they must not reach the disk; and an answer to a request that a seal or a
//! restart has forgotten is refused, so nothing can be used twice.
//!
//! Used AWS signatures stay in memory as well, one for each write. Here a forgotten one would be accepted again, as
//! long as its time is good. So the store knows when it began, and [`crate::aws`] refuses every write that could have
//! been signed before that.
//!
//! What ordinary use changes in a lasting record has a row of its own with an end, see [`crate::split`].
use crate::denials::Denials;
use crate::error::Fail;
use crate::split;
use crate::state::App;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use sv_auth::store::Bytes;
use sv_auth::{MemoryStore, Store, StoreError, Table};
use sv_core::{AuditEvent, Context, Error, KvOp, SecretBytes, UnprovenRow, Vault};
use sv_types::Outcome;
use zeroize::Zeroizing;

const PAGE: usize = 1000;
/// Tries when another call changes the same record at the same time.
const TRIES: usize = 32;

/// The one write that makes an administrative change true.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// The record is new or gets a new value.
    Put(Table),
    Delete(Table),
}

struct Attached {
    to: Change,
    ctx: Context,
    event: AuditEvent,
}

thread_local! {
    /// The audit record that goes into a coming write of this thread, see [`audited`].
    static ATTACHED: RefCell<Option<Attached>> = const { RefCell::new(None) };
}

/// Nothing stays attached when the change ends, not even after a panic: the thread goes on with other requests.
struct Detach;
impl Drop for Detach {
    fn drop(&mut self) {
        ATTACHED.take();
    }
}

/// Runs one administrative change. Its audit record is written in the same transaction as the write `to`: there is no
/// moment with the change on the disk and without its record. Other writes on the way, such as the "last seen" of the
/// administrator's session or an index, never carry it, so a change that ends before `to` leaves no success behind.
/// If `to` was not needed, the record says so in `nothing_changed`.
pub fn audited<T, E: Into<Fail>>(
    app: &App,
    ctx: &Context,
    to: Change,
    event: AuditEvent,
    change: impl FnOnce() -> Result<T, E>,
) -> Result<T, Fail> {
    audited_in(&app.vault, &app.denials, ctx, to, event, change)
}

/// As `audited`, for a change that proves somebody on the way: `refused` records why nothing was changed, more exactly
/// than the answer says it, and gives the answer.
pub fn audited_or<T, E: Into<Fail>>(
    app: &App,
    ctx: &Context,
    to: Change,
    event: AuditEvent,
    refused: impl FnOnce(E) -> Fail,
    change: impl FnOnce() -> Result<T, E>,
) -> Result<T, Fail> {
    audited_with(&app.vault, &app.denials, ctx, to, event, change, |e, _| {
        refused(e)
    })
}

fn audited_in<T, E: Into<Fail>>(
    vault: &Vault,
    denials: &Denials,
    ctx: &Context,
    to: Change,
    event: AuditEvent,
    change: impl FnOnce() -> Result<T, E>,
) -> Result<T, Fail> {
    audited_with(vault, denials, ctx, to, event, change, |e, mut failed| {
        let fail: Fail = e.into();
        failed = failed.detail("why", fail.code);
        failed.outcome = Outcome::Failure;
        denials.refused(vault, ctx, failed);
        fail
    })
}

fn audited_with<T, E: Into<Fail>>(
    vault: &Vault,
    denials: &Denials,
    ctx: &Context,
    to: Change,
    event: AuditEvent,
    change: impl FnOnce() -> Result<T, E>,
    unchanged: impl FnOnce(E, AuditEvent) -> Fail,
) -> Result<T, Fail> {
    let _detach = Detach;
    ATTACHED.set(Some(Attached {
        to,
        ctx: ctx.clone(),
        event: event.clone(),
    }));
    let result = change();
    let left = ATTACHED.take();
    match result {
        Ok(done) => {
            if let Some(a) = left {
                vault.record(&a.ctx, a.event.detail("nothing_changed", true))?;
            }
            Ok(done)
        }
        Err(e) if left.is_some() => Err(unchanged(e, event)),
        Err(e) => {
            // The change is on the disk with its record, but something that belongs to it did not work.
            let fail: Fail = e.into();
            let mut failed = event.detail("why", fail.code).detail("changed", "partly");
            failed.outcome = Outcome::Failure;
            denials.refused(vault, ctx, failed);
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
/// The tables with records without an end. The vault is told their names, so that it does not take the
/// loss of the only record of one of them for an empty table.
pub(crate) const LASTING: [Table; 7] = [
    Table::Totp,
    Table::LocalAccount,
    Table::Machine,
    Table::MachineIndex,
    Table::AwsKey,
    Table::PersonLink,
    Table::OidcKeys,
];
/// The rows with an end beside the lasting ones of a table.
fn using(table: Table) -> String {
    format!("auth/{table:?}.use")
}
fn row(key: &str) -> String {
    sv_auth::crypto::sha256_hex(key.as_bytes())
}
/// A lost row stands where the record of this key has to be, or nobody can say that it does not.
pub(crate) fn may_be_lost(r: &UnprovenRow, table: Table, key: &str) -> bool {
    let nameless = r.collection.is_empty() && r.item.key.is_empty();
    r.lost && (nameless || r.collection == collection(table) && r.item.key == row(key))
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
    /// `new`: an older version must not open the file after this write.
    fn write(&self, change: Change, ops: Vec<KvOp>, new: bool) -> Result<bool, StoreError> {
        let attached = ATTACHED.with_borrow_mut(|a| a.take_if(|a| a.to == change));
        let (ctx, events) = match &attached {
            Some(a) => (a.ctx.clone(), vec![a.event.clone()]),
            None => (Context::system("auth"), Vec::new()),
        };
        let done = if new {
            self.vault.kv_write_identity(&ctx, ops, events)
        } else {
            self.vault.kv_write(&ctx, ops, events)
        };
        if done.is_err() && attached.is_some() {
            // Nothing was written, so the audit record waits for the next try.
            ATTACHED.set(attached);
        }
        match done {
            Ok(_) => Ok(true),
            Err(Error::StaleRevision) => Ok(false),
            Err(e) => Err(broken(e)),
        }
    }
}

/// Limits and trusted issuers of machines: an older version would drop them (ADR 0008).
fn is_new(table: Table, value: &[u8]) -> bool {
    table == Table::Machine && sv_auth::machine::needs_new_version(value)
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
        now: i64,
    ) -> Result<bool, StoreError> {
        debug_assert!(
            expires_at.is_some() || LASTING.contains(&table),
            "{table:?} has a record without an end: name it in LASTING"
        );
        // The vault compares the end with its own time, which stands ahead after a clock was put back. The record lasts as
        // long as it should; its own fields are still compared with the clock.
        let ahead = self.vault.now().saturating_sub(now);
        let expires_at = expires_at.map(|end| end.saturating_add(ahead));
        let _turn = self.turn(table);
        let ops = self.rows(table, key, value, expires_at, None);
        self.write(Change::Put(table), ops, is_new(table, value))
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
        let ops = self.rows(table, key, value, old.expires_at, Some(&old));
        self.write(Change::Put(table), ops, is_new(table, value))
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
            if self.write(Change::Delete(table), ops, false)? {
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
    /// Milliseconds. The memory part knows nothing from before.
    pub opened_at: i64,
    /// Shared too: it has the lock for records of two rows.
    disk: Arc<VaultStore>,
    memory: Arc<MemoryStore>,
    /// Open requests to Microsoft.
    requests: MemoryStore,
}

impl SplitStore {
    #[must_use]
    pub fn new(vault: Arc<Vault>, opened_at: i64) -> Self {
        Self {
            opened_at,
            disk: Arc::new(VaultStore::new(vault)),
            memory: Arc::default(),
            requests: MemoryStore::default(),
        }
    }
    /// The same storage, but with open requests to Microsoft of its own: what begins at one cannot end at the other.
    #[must_use]
    pub fn beside(&self) -> Self {
        Self {
            opened_at: self.opened_at,
            disk: Arc::clone(&self.disk),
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
            _ => &*self.disk,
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
