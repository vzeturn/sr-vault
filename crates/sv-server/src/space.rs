//! Room on the data partition. A file from outside or a backup that fills it would stop the audit, and with it the vault.
use crate::Config;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

const MIB: u64 = 1 << 20;
/// Bytes between two looks at the disk.
const STEP: u64 = 8 * MIB;

fn free(dir: &Path) -> io::Result<u64> {
    let s = rustix::fs::statvfs(dir)?;
    Ok(s.f_bavail.saturating_mul(s.f_frsize))
}

/// What a file from here leaves to the vault, in bytes.
#[must_use]
pub fn reserve(config: &Config) -> u64 {
    config.disk_reserve_mib.saturating_mul(MIB)
}

/// Fails with `StorageFull` when `bytes` more would touch the reserve.
pub fn check(dir: &Path, bytes: u64, reserve: u64) -> io::Result<()> {
    if free(dir)? < bytes.saturating_add(reserve) {
        return Err(ErrorKind::StorageFull.into());
    }
    Ok(())
}

/// Looks at the disk again after every few megabytes, because others write too.
pub struct Room {
    dir: PathBuf,
    reserve: u64,
    since: u64,
}

impl Room {
    pub fn new(dir: &Path, reserve: u64) -> io::Result<Self> {
        check(dir, STEP, reserve)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            reserve,
            since: 0,
        })
    }
    /// Before so many bytes are written.
    pub fn take(&mut self, bytes: u64) -> io::Result<()> {
        if self.since >= STEP {
            check(&self.dir, STEP, self.reserve)?;
            self.since = 0;
        }
        self.since = self.since.saturating_add(bytes);
        Ok(())
    }
}

/// A writer that leaves the reserve free.
pub struct Careful<W> {
    inner: W,
    room: Room,
}

impl<W> Careful<W> {
    pub fn new(inner: W, dir: &Path, reserve: u64) -> io::Result<Self> {
        let room = Room::new(dir, reserve)?;
        Ok(Self { inner, room })
    }
    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for Careful<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.room.take(data.len() as u64)?;
        self.inner.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_reserve_is_not_touched() {
        let dir = std::env::temp_dir();
        check(&dir, 0, 0).unwrap();
        for (bytes, reserve) in [(u64::MAX, 0), (0, u64::MAX), (u64::MAX, u64::MAX)] {
            let e = check(&dir, bytes, reserve).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::StorageFull);
        }
        assert!(Careful::new(Vec::<u8>::new(), &dir, u64::MAX).is_err());
        // It gets full while a file is written.
        let mut w = Careful::new(Vec::new(), &dir, 0).unwrap();
        let part = vec![0; usize::try_from(STEP).unwrap()];
        w.write_all(&part).unwrap();
        w.room.reserve = u64::MAX;
        let e = w.write_all(b"x").unwrap_err();
        assert_eq!(e.kind(), ErrorKind::StorageFull);
        assert_eq!(w.into_inner().len(), part.len());
    }
}
