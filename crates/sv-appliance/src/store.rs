//! Small JSON files that are either the old or the new version after a power cut, never half of one.
use serde::{Serialize, de::DeserializeOwned};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const MAX: u64 = 4 * 1024 * 1024;

/// Writes beside the target, syncs, renames, syncs the directory.
pub fn write_bytes(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::other("no parent directory"))?;
    let tmp = path.with_extension("tmp");
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    File::open(dir)?.sync_all()
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    write_bytes(path, &serde_json::to_vec_pretty(value)?, 0o600)
}

pub fn read_limited(path: &Path) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    File::open(path)?.take(MAX + 1).read_to_end(&mut out)?;
    if out.len() as u64 > MAX {
        return Err(io::Error::other("file is too large"));
    }
    Ok(out)
}

/// A small file in a folder of a program with fewer rights: links are not followed, only a regular file counts, longer ones are refused.
pub fn read_owned_by_others(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let f = File::options()
        .read(true)
        .custom_flags((nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK).bits())
        .open(path)?;
    let mut out = Vec::new();
    if f.metadata()?.is_file() {
        f.take(max + 1).read_to_end(&mut out)?;
    }
    if out.is_empty() || out.len() as u64 > max {
        return Err(io::Error::other("not a small regular file"));
    }
    Ok(out)
}

/// None when the file does not exist; an error when it cannot be read or parsed.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match read_limited(path) {
        Ok(b) => Ok(Some(serde_json::from_slice(&b)?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Removing twice is fine.
pub fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => match path.parent() {
            Some(d) => File::open(d)?.sync_all(),
            None => Ok(()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn write_read_remove() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.json");
        assert_eq!(read_json::<u32>(&p).unwrap(), None);
        fs::write(d.path().join("x.tmp"), "half").unwrap();
        write_json(&p, &7u32).unwrap();
        assert_eq!(read_json::<u32>(&p).unwrap(), Some(7));
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::write(&p, "{").unwrap();
        assert!(read_json::<u32>(&p).is_err());
        remove(&p).unwrap();
        remove(&p).unwrap();
    }
}
