//! Tables, schema version and small helpers over redb. Rows are bytes; meaning is given elsewhere.
use crate::error::{Error, Result};
use redb::{
    Database, ReadTransaction, ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction,
};
use std::{
    fs,
    ops::Deref,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
};

/// redb panics on some damaged pages. No such panic may pass this line.
pub(crate) fn border<R>(f: impl FnOnce() -> Result<R>) -> Result<R> {
    caught(f).unwrap_or(Err(Error::Storage))
}
/// None after a panic.
pub(crate) fn caught<R>(f: impl FnOnce() -> R) -> Option<R> {
    let done = catch_unwind(AssertUnwindSafe(f)).ok();
    if done.is_none() {
        tracing::error!("the storage library stopped on damaged data");
    }
    done
}

/// The database; closing it may touch damaged pages as well.
pub(crate) struct Db(Option<Database>);
impl Db {
    pub fn new(db: Database) -> Self {
        Self(Some(db))
    }
}
impl Deref for Db {
    type Target = Database;
    fn deref(&self) -> &Database {
        match &self.0 {
            Some(db) => db,
            None => unreachable!("only empty while it is dropped"),
        }
    }
}
impl Drop for Db {
    fn drop(&mut self) {
        let db = self.0.take();
        // The failure is logged in `border`; there is nobody left to tell.
        let _ = border(move || {
            drop(db);
            Ok(())
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum T {
    Meta,
    Secrets,
    Versions,
    Grants,
    Approvals,
    Kv,
    Audit,
    Checkpoints,
    Spool,
    Proofs,
}
impl T {
    /// The place in this list is the number of the table in backups and proofs: only append.
    pub const ALL: [T; 10] = [
        T::Meta,
        T::Secrets,
        T::Versions,
        T::Grants,
        T::Approvals,
        T::Kv,
        T::Audit,
        T::Checkpoints,
        T::Spool,
        T::Proofs,
    ];
    pub fn name(self) -> &'static str {
        match self {
            T::Meta => "meta",
            T::Secrets => "secrets",
            T::Versions => "versions",
            T::Grants => "grants",
            T::Approvals => "approvals",
            T::Kv => "kv",
            T::Audit => "audit",
            T::Checkpoints => "checkpoints",
            T::Spool => "spool",
            T::Proofs => "proofs",
        }
    }
    pub fn def(self) -> TableDefinition<'static, &'static [u8], &'static [u8]> {
        TableDefinition::new(self.name())
    }
}

/// Rows of the meta table. The first four are plain, the others are encrypted.
pub(crate) mod row {
    pub const SCHEMA: &[u8] = b"schema";
    pub const SEAL: &[u8] = b"seal";
    pub const SPOOL_DROPPED: &[u8] = b"spool_dropped";
    /// Written by a restore, until the recovery windows have started again.
    pub const RESTORED: &[u8] = b"restored";
    pub const HEAD: &[u8] = b"audit_head";
    pub const EPOCHS: &[u8] = b"audit_epochs";
    pub const ENCRYPTED: [&[u8]; 2] = [HEAD, EPOCHS];
}

/// Schema of a new file. The first policy brings the file to `WITH_POLICY`.
const FIRST: u32 = 1;
/// A version that knows only schema 1 would not ask a policy and would drop it at the next change of the
/// secret. It refuses a file of this schema.
pub(crate) const WITH_POLICY: u32 = 2;
/// Limits of the secret id of a machine, the issuer it trusts, and audit records of a sign-in with a signed token.
/// An older version would drop limits and trust at the next write, and it cannot read such a record.
pub(crate) const WITH_IDENTITY: u32 = 3;
/// The newest schema that this version reads.
pub(crate) const SCHEMA: u32 = WITH_IDENTITY;

pub(crate) fn open_file(path: &Path) -> Result<Database> {
    let new = !path.exists();
    drop(
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?,
    );
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    if new {
        sync_dir(path)?;
    }
    // The default cache of redb is 1 GiB, too much for an appliance.
    Ok(Database::builder().set_cache_size(64 << 20).create(path)?)
}

/// Makes a new or renamed directory entry durable.
pub(crate) fn sync_dir(path: &Path) -> Result<()> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok(fs::File::open(dir)?.sync_all()?)
}

/// Creates the tables of an empty file. Refuses a file of a newer version.
pub(crate) fn prepare(db: &Database) -> Result<()> {
    // A complete file is only read: opening must work on a full disk.
    if complete(db)? {
        return Ok(());
    }
    let txn = db.begin_write()?;
    for t in T::ALL {
        txn.open_table(t.def())?;
    }
    match read(&txn, T::Meta, row::SCHEMA)? {
        Some(v) => drop(known(&v)?),
        None => write(&txn, T::Meta, row::SCHEMA, Some(&FIRST.to_be_bytes()))?,
    }
    txn.commit()?;
    Ok(())
}

/// The number of a schema that this version reads.
fn known(row: &[u8]) -> Result<u32> {
    match u32::from_be_bytes(row.try_into().map_err(|_| Error::Integrity)?) {
        0 => Err(Error::Integrity),
        n if n > SCHEMA => Err(Error::NewerSchema),
        n => Ok(n),
    }
}

/// The schema of the file. None: a new file.
pub(crate) fn schema(txn: &ReadTransaction) -> Result<Option<u32>> {
    let row = fetch(txn, T::Meta, row::SCHEMA)?;
    row.map(|v| known(&v)).transpose()
}

fn complete(db: &Database) -> Result<bool> {
    let txn = db.begin_read()?;
    for t in T::ALL {
        match txn.open_table(t.def()) {
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
            other => drop(other?),
        }
    }
    Ok(schema(&txn)?.is_some())
}

pub(crate) fn read(txn: &WriteTransaction, t: T, key: &[u8]) -> Result<Option<Vec<u8>>> {
    let table = txn.open_table(t.def())?;
    let found = table.get(key)?.map(|v| v.value().to_vec());
    Ok(found)
}
pub(crate) fn write(txn: &WriteTransaction, t: T, key: &[u8], value: Option<&[u8]>) -> Result<()> {
    let mut table = txn.open_table(t.def())?;
    match value {
        Some(v) => table.insert(key, v)?,
        None => table.remove(key)?,
    };
    Ok(())
}
pub(crate) fn fetch(txn: &ReadTransaction, t: T, key: &[u8]) -> Result<Option<Vec<u8>>> {
    Ok(txn
        .open_table(t.def())?
        .get(key)?
        .map(|v| v.value().to_vec()))
}
/// Brings the file to schema `n` in this transaction. Never lowers it.
pub(crate) fn raise(txn: &WriteTransaction, n: u32) -> Result<()> {
    match raised(read(txn, T::Meta, row::SCHEMA)?, n)? {
        Some(new) => write(txn, T::Meta, row::SCHEMA, Some(&new)),
        None => Ok(()),
    }
}
/// The new row, when the file is below schema `n`.
pub(crate) fn raised(now: Option<Vec<u8>>, n: u32) -> Result<Option<[u8; 4]>> {
    let now = now.map_or(Ok(FIRST), |v| known(&v))?;
    Ok((now < n).then(|| n.to_be_bytes()))
}
/// Calls `f` for every row in key order.
pub(crate) fn scan(
    txn: &ReadTransaction,
    t: T,
    mut f: impl FnMut(&[u8], &[u8]) -> Result<()>,
) -> Result<()> {
    for item in txn.open_table(t.def())?.iter()? {
        let (k, v) = item?;
        f(k.value(), v.value())?;
    }
    Ok(())
}
pub(crate) fn begin_read(db: &Database) -> Result<ReadTransaction> {
    Ok(db.begin_read()?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn set(db: &Database, n: u32) {
        let txn = db.begin_write().unwrap();
        write(&txn, T::Meta, row::SCHEMA, Some(&n.to_be_bytes())).unwrap();
        txn.commit().unwrap();
    }

    #[test]
    fn a_file_keeps_its_schema_and_a_newer_one_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let db = open_file(&dir.path().join("vault.db")).unwrap();
        let now = |db: &Database| schema(&begin_read(db).unwrap());
        prepare(&db).unwrap();
        assert_eq!(now(&db).unwrap(), Some(FIRST));
        for n in [WITH_POLICY, WITH_IDENTITY] {
            set(&db, n);
            prepare(&db).unwrap();
            assert_eq!(now(&db).unwrap(), Some(n));
        }
        let txn = db.begin_write().unwrap();
        raise(&txn, WITH_POLICY).unwrap();
        txn.commit().unwrap();
        assert_eq!(now(&db).unwrap(), Some(WITH_IDENTITY), "never lowered");
        for (n, wanted) in [(SCHEMA + 1, "newer_schema"), (0, Error::Integrity.code())] {
            set(&db, n);
            assert_eq!(prepare(&db).unwrap_err().code(), wanted);
            // Also when a table is missing.
            let txn = db.begin_write().unwrap();
            txn.delete_table(T::Kv.def()).unwrap();
            txn.commit().unwrap();
            assert_eq!(prepare(&db).unwrap_err().code(), wanted);
        }
    }
}
