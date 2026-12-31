//! Backup: a consistent copy of all rows in one encrypted stream.
//!
//! magic | header length (4) | header JSON | chunks. A chunk is: last flag (1) | length (4) | AES-256-GCM
//! text. The nonce holds the chunk number and the last flag, the associated data is the hash of the
//! header, so chunks cannot be cut, moved, or put under another header. The stream key is random, wrapped
//! by the backup subkey of the root key, which the header holds wrapped for the recovery shares.
use crate::{
    audit::{Chain, Head},
    crypto::{
        Key, Place, Subkeys, chunk_nonce_limit, hex, open_box, open_chunk, seal_box, seal_chunk,
        sha256, unhex,
    },
    error::{Error, Result},
    model::*,
    seal::SealConfig,
    state::State,
    store::{self, T, border, row},
    unlock::ring_of,
    vault::Vault,
};
use aws_lc_rs::digest::{Context as Sha, SHA256};
use redb::{Database, WriteTransaction};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};
use sv_types::*;
use uuid::Uuid;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"SRVBAK1\n";
const CHUNK: usize = 64 * 1024;
const MAX_HEADER: usize = 64 * 1024;
const MAX_FIELD: usize = 16 << 20;
const TAG: usize = 16;
/// Ends the rows; a table number is never this high.
const END: u8 = 0xff;
const COMMIT_BYTES: usize = 8 << 20;

#[derive(Serialize, Deserialize)]
struct Header {
    id: Id,
    created_at: TimeMs,
    schema: u32,
    /// Without the machine bound key: another machine cannot use it.
    seal: SealConfig,
    epoch: u32,
    key: String,
}
impl Header {
    fn place(&self) -> Place<'_> {
        Place {
            table: "backup",
            id: self.id.as_bytes(),
            version: self.epoch,
        }
    }
}

struct Writer<'a> {
    out: &'a mut dyn Write,
    sha: Sha,
    bytes: u64,
    key: Key,
    aad: [u8; 32],
    index: u64,
    buf: Zeroizing<Vec<u8>>,
}
impl Writer<'_> {
    fn raw(&mut self, data: &[u8]) -> Result<()> {
        self.out.write_all(data)?;
        self.sha.update(data);
        self.bytes += data.len() as u64;
        Ok(())
    }
    fn put(&mut self, mut data: &[u8]) -> Result<()> {
        while self.buf.len() + data.len() > CHUNK {
            let (now, later) = data.split_at(CHUNK - self.buf.len());
            self.buf.extend_from_slice(now);
            self.flush(false)?;
            data = later;
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }
    fn flush(&mut self, last: bool) -> Result<()> {
        chunk_nonce_limit(self.index)?;
        // Encrypted in the buffer that is wiped, and taken out only after that worked.
        seal_chunk(&self.key, self.index, last, &self.aad, &mut self.buf)?;
        let data = std::mem::take(&mut *self.buf);
        self.raw(&[u8::from(last)])?;
        self.raw(&(data.len() as u32).to_be_bytes())?;
        self.raw(&data)?;
        self.index += 1;
        self.buf.reserve(CHUNK + TAG);
        Ok(())
    }
}

struct Reader<'a> {
    input: &'a mut dyn Read,
    sha: Sha,
    bytes: u64,
    key: Key,
    aad: [u8; 32],
    index: u64,
    buf: Vec<u8>,
    pos: usize,
    last: bool,
}
impl Reader<'_> {
    fn next_chunk(&mut self) -> Result<()> {
        if self.last {
            return Err(Error::Integrity);
        }
        let mut head = [0; 5];
        exact(self.input, &mut head)?;
        let n = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        if head[0] > 1 || !(TAG..=CHUNK + TAG).contains(&n) {
            return Err(Error::Integrity);
        }
        self.buf.resize(n, 0);
        exact(self.input, &mut self.buf)?;
        self.sha.update(&head);
        self.sha.update(&self.buf);
        self.bytes += (head.len() + n) as u64;
        self.last = head[0] == 1;
        open_chunk(&self.key, self.index, self.last, &self.aad, &mut self.buf)?;
        self.index += 1;
        self.pos = 0;
        Ok(())
    }
    fn take(&mut self, n: usize) -> Result<Vec<u8>> {
        if n > MAX_FIELD {
            return Err(Error::Integrity);
        }
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            if self.pos == self.buf.len() {
                self.next_chunk()?;
            }
            let end = self.buf.len().min(self.pos + n - out.len());
            out.extend_from_slice(&self.buf[self.pos..end]);
            self.pos = end;
        }
        Ok(out)
    }
    fn number(&mut self) -> Result<usize> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
    }
}

/// A short file is damage, other failures are the disk or the network.
fn exact(input: &mut dyn Read, buf: &mut [u8]) -> Result<()> {
    input.read_exact(buf).map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => Error::Integrity,
        _ => e.into(),
    })
}

impl Vault {
    /// Consistent encrypted copy. Restoring needs the recovery shares. Owner, admin, operator or system.
    pub fn backup(&self, ctx: &Context, out: &mut dyn Write) -> Result<BackupInfo> {
        self.shared.guarded(|| self.write_backup(ctx, out))
    }
    fn write_backup(&self, ctx: &Context, out: &mut dyn Write) -> Result<BackupInfo> {
        use SystemRole::*;
        self.authorize(ctx, &[Owner, Admin, Operator], "backup.create")?;
        let id = Uuid::new_v4().to_string();
        let start = AuditEvent::new("backup.create", Outcome::Success).target(&id, None);
        self.record(ctx, start)?;

        let long = self.shared.long_job();
        let txn = store::begin_read(&self.shared.db)?;
        let ring = self.shared.ring()?;
        let config = store::fetch(&txn, T::Meta, row::SEAL)?.ok_or(Error::Integrity)?;
        let mut seal: SealConfig = serde_json::from_slice(&config).map_err(|_| Error::Integrity)?;
        seal.roots.iter_mut().for_each(|r| r.by_auto = None);
        seal.pending = None;
        let keys = &ring.current;
        if !seal.roots.iter().any(|r| r.epoch == keys.epoch) {
            // The root key changed between the two lines above.
            return Err(Error::Busy);
        }
        let key = Key::random()?;
        let mut header = Header {
            id: id.clone(),
            created_at: self.shared.now(),
            schema: store::schema(&txn)?.ok_or(Error::Integrity)?,
            seal,
            epoch: keys.epoch,
            key: String::new(),
        };
        header.key = hex(&seal_box(
            &keys.backup,
            keys.epoch,
            header.place(),
            key.bytes(),
        )?);
        // A long copy must not keep the root key in memory after a seal.
        drop(ring);
        let json = serde_json::to_vec(&header).map_err(|_| Error::Crypto)?;
        let mut w = Writer {
            out,
            sha: Sha::new(&SHA256),
            bytes: 0,
            key,
            aad: sha256(&json),
            index: 0,
            buf: Zeroizing::new(Vec::with_capacity(CHUNK + TAG)),
        };
        w.raw(MAGIC)?;
        w.raw(&(json.len() as u32).to_be_bytes())?;
        w.raw(&json)?;
        let mut rows = 0;
        for (number, t) in T::ALL.into_iter().enumerate() {
            store::scan(&txn, t, |k, v| {
                long.check()?;
                if t == T::Meta && k == row::SEAL {
                    return Ok(());
                }
                w.put(&[number as u8])?;
                for part in [k, v] {
                    w.put(&(part.len() as u32).to_be_bytes())?;
                    w.put(part)?;
                }
                rows += 1;
                Ok(())
            })?;
        }
        w.put(&[END])?;
        w.flush(true)?;
        w.out.flush()?;
        let info = BackupInfo {
            id,
            created_at: header.created_at,
            rows,
            bytes: w.bytes,
            sha256: hex(w.sha.finish().as_ref()),
        };
        let done = AuditEvent::new("backup.finished", Outcome::Success)
            .target(&info.id, None)
            .detail("rows", rows)
            .detail("sha256", &info.sha256);
        self.record(ctx, done)?;
        Ok(info)
    }
}

fn head(input: &mut dyn Read) -> Result<([u8; 12], Vec<u8>, Header)> {
    let mut magic = [0; 12];
    exact(input, &mut magic)?;
    let n = u32::from_be_bytes([magic[8], magic[9], magic[10], magic[11]]) as usize;
    if magic[..8] != MAGIC[..] || n > MAX_HEADER {
        return Err(Error::Integrity);
    }
    let mut json = vec![0; n];
    exact(input, &mut json)?;
    let header: Header = serde_json::from_slice(&json).map_err(|_| Error::Integrity)?;
    if header.schema > store::SCHEMA {
        return Err(Error::NewerSchema);
    }
    Ok((magic, json, header))
}

impl Vault {
    /// Does this backup name the vault and the share set in use? Anybody can write that into a file, so a yes proves
    /// nothing: [`Vault::proves_shares`] decides. A no saves the holders from giving shares for nothing.
    pub fn backup_names_our_shares(&self, input: &mut dyn Read) -> Result<bool> {
        let seal = head(input)?.2.seal;
        let ours = self.writer.alone_urgent(|e| e.config())?;
        Ok(seal.vault_id == ours.vault_id && seal.set_id == ours.set_id)
    }
}

/// Restores a backup into an empty directory as `file`. Refused when `file` exists. Nothing is left on
/// failure. The vault is sealed afterwards; the shares of the backup open it.
pub fn restore_backup(input: &mut dyn Read, shares: &[&str], file: &Path) -> Result<BackupInfo> {
    if fs::symlink_metadata(file).is_ok() {
        return Err(Error::Conflict("there is already a vault here"));
    }
    let (magic, json, header) = head(input)?;
    // The shares first: nothing touches the disk before they are proven.
    let (_, roots) = header.seal.open_texts(shares)?;
    let root = roots.iter().find(|(e, _)| *e == header.epoch);
    let (epoch, root) = root.ok_or(Error::Integrity)?;
    let keys = Subkeys::new(*epoch, root.clone())?;
    let key = Key::from_slice(&open_box(
        &keys.backup,
        header.place(),
        &unhex(&header.key)?,
    )?)?;
    let mut sha = Sha::new(&SHA256);
    sha.update(&magic);
    sha.update(&json);
    let mut reader = Reader {
        input,
        sha,
        bytes: (magic.len() + json.len()) as u64,
        key,
        aad: sha256(&json),
        index: 0,
        buf: Vec::with_capacity(CHUNK + TAG),
        pos: 0,
        last: false,
    };

    let name = file.file_name().ok_or(Error::Invalid("file name"))?;
    let mut part = name.to_owned();
    part.push(".restoring");
    let part = file.with_file_name(part);
    remove_if_there(&part)?; // left by an interrupted restore
    let done = border(|| fill(&part, &mut reader, &header, roots)).and_then(|rows| {
        // A hard link fails when the target exists, so a vault is never overwritten.
        fs::hard_link(&part, file)?;
        Ok(rows)
    });
    remove_if_there(&part)?;
    let rows = done?;
    store::sync_dir(file)?;
    Ok(BackupInfo {
        id: header.id,
        created_at: header.created_at,
        rows,
        bytes: reader.bytes,
        sha256: hex(reader.sha.finish().as_ref()),
    })
}

fn remove_if_there(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

fn fill(path: &Path, r: &mut Reader<'_>, header: &Header, roots: Vec<(u32, Key)>) -> Result<u64> {
    let db: Database = store::open_file(path)?;
    store::prepare(&db)?;
    let mut rows = 0;
    let mut end = false;
    while !end {
        let txn = db.begin_write()?;
        end = fill_part(&txn, r, &mut rows)?;
        txn.commit()?;
    }
    // Something after the end is not part of the backup.
    if !r.last || r.pos != r.buf.len() || r.input.read(&mut [0; 1])? != 0 {
        return Err(Error::Integrity);
    }
    // The restored chain and state must open with these keys, otherwise the file is of no use.
    let ring = ring_of(roots)?;
    let read = store::begin_read(&db)?;
    let head = Head::read(&read, &ring)?;
    let root = head.as_ref().and_then(Head::root);
    let (mut state, whole) = State::load(&read, &ring.current.state, root)?;
    let proven = |v: &[u8]| state.check(T::Meta, row::EPOCHS, v).is_ok();
    let loaded = Chain::load(&read, &ring, head, proven)?;
    if !whole || !loaded.head_good || loaded.keys_lost {
        return Err(Error::Integrity);
    }
    drop(read);
    let mut chain = loaded.chain;
    let mut seal = header.seal.clone();
    // These shares have just opened it.
    seal.confirmed = true;
    let seal = serde_json::to_vec(&seal).map_err(|_| Error::Crypto)?;
    let event = AuditEvent::new("backup.restored", Outcome::Success)
        .target(&header.id, None)
        .detail("backup_time", header.created_at)
        .detail("rows", rows);
    let options = Options::default();
    let now = (options.clock)();
    let txn = db.begin_write()?;
    state.put(&txn, T::Meta, row::SEAL, Some(&seal))?;
    store::write(&txn, T::Meta, row::RESTORED, Some(&[1]))?;
    let record = vec![chain.append(&Context::system("restore"), &event, now)?];
    chain.finish(&txn, &ring, &mut state, record, now, true)?;
    txn.commit()?;
    db.close()?;
    fs::File::open(path)?.sync_all()?;
    Ok(rows)
}

/// Writes rows until about 8 MiB are in the transaction. True at the end of the rows.
fn fill_part(txn: &WriteTransaction, r: &mut Reader<'_>, rows: &mut u64) -> Result<bool> {
    let mut size = 0;
    while size < COMMIT_BYTES {
        let number = r.take(1)?[0];
        if number == END {
            return Ok(true);
        }
        let t = *T::ALL.get(usize::from(number)).ok_or(Error::Integrity)?;
        let n = r.number()?;
        let key = r.take(n)?;
        let n = r.number()?;
        let value = r.take(n)?;
        store::write(txn, t, &key, Some(&value))?;
        size += key.len() + value.len();
        *rows += 1;
    }
    Ok(false)
}
