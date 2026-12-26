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

/// Rows of the meta table. The first three are plain, the others are encrypted.
pub(crate) mod row {
    pub const SCHEMA: &[u8] = b"schema";
    pub const SEAL: &[u8] = b"seal";
    pub const SPOOL_DROPPED: &[u8] = b"spool_dropped";
    pub const HEAD: &[u8] = b"audit_head";
    pub const EPOCHS: &[u8] = b"audit_epochs";
    pub const ENCRYPTED: [&[u8]; 2] = [HEAD, EPOCHS];
}

pub(crate) const SCHEMA: u32 = 1;
type Step = fn(&WriteTransaction) -> Result<()>;
/// Step n brings schema n+1 to n+2. Schema 1 is the first, so there is none yet.
const MIGRATIONS: &[Step] = &[];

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

pub(crate) fn prepare(db: &Database) -> Result<()> {
    prepare_with(db, SCHEMA, MIGRATIONS)
}

/// Creates the tables of an empty file, or migrates an older one, in one transaction.
fn prepare_with(db: &Database, target: u32, steps: &[Step]) -> Result<()> {
    // An up to date file is only read: opening must work on a full disk.
    if up_to_date(db, target)? {
        return Ok(());
    }
    let txn = db.begin_write()?;
    for t in T::ALL {
        txn.open_table(t.def())?;
    }
    let found = match read(&txn, T::Meta, row::SCHEMA)? {
        None => target,
        Some(v) => u32::from_be_bytes(v.as_slice().try_into().map_err(|_| Error::Integrity)?),
    };
    if found > target {
        return Err(Error::NewerSchema);
    }
    if found == 0 {
        return Err(Error::Integrity);
    }
    for step in steps
        .iter()
        .take(target as usize - 1)
        .skip(found as usize - 1)
    {
        step(&txn)?;
    }
    txn.open_table(T::Meta.def())?
        .insert(row::SCHEMA, target.to_be_bytes().as_slice())?;
    txn.commit()?;
    Ok(())
}

fn up_to_date(db: &Database, target: u32) -> Result<bool> {
    let txn = db.begin_read()?;
    for t in T::ALL {
        match txn.open_table(t.def()) {
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
            other => drop(other?),
        }
    }
    Ok(fetch(&txn, T::Meta, row::SCHEMA)?.is_some_and(|v| v == target.to_be_bytes()))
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
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use redb::backends::InMemoryBackend;

    fn db() -> Database {
        Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .unwrap()
    }
    fn schema(db: &Database) -> u32 {
        let v = fetch(&begin_read(db).unwrap(), T::Meta, row::SCHEMA).unwrap();
        u32::from_be_bytes(v.unwrap().try_into().unwrap())
    }
    fn mark(txn: &WriteTransaction) -> Result<()> {
        write(txn, T::Kv, b"mark", Some(b"1"))
    }
    fn fails(_: &WriteTransaction) -> Result<()> {
        Err(Error::Integrity)
    }

    #[test]
    fn migrates_step_by_step_and_only_once() {
        let db = db();
        prepare_with(&db, 1, &[]).unwrap();
        prepare_with(&db, 2, &[mark]).unwrap();
        assert_eq!(schema(&db), 2);
        let txn = db.begin_write().unwrap();
        write(&txn, T::Kv, b"mark", None).unwrap();
        txn.commit().unwrap();
        prepare_with(&db, 2, &[mark]).unwrap();
        assert!(
            fetch(&begin_read(&db).unwrap(), T::Kv, b"mark")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn failed_migration_changes_nothing() {
        let db = db();
        prepare_with(&db, 1, &[]).unwrap();
        assert_eq!(prepare_with(&db, 3, &[mark, fails]), Err(Error::Integrity));
        assert_eq!(schema(&db), 1);
        assert!(
            fetch(&begin_read(&db).unwrap(), T::Kv, b"mark")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn newer_schema_is_refused() {
        let db = db();
        prepare_with(&db, 2, &[mark]).unwrap();
        assert_eq!(prepare(&db), Err(Error::NewerSchema));
    }
}
