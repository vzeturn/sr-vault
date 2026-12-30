//! Signed system image: the same manifest is used on the ISO (files beside it) and in an update bundle (one stream).
//!
//! Bundle: `SVUPDATE1\n`, length of the manifest (u32, big endian), manifest (JSON), Ed25519 signature (64 bytes), then the files in
//! the order of the manifest, then nothing. The signature covers a fixed prefix and the manifest; the manifest holds size and
//! SHA-256 of each file.
use aws_lc_rs::digest;
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use semver::Version;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

pub const MAGIC: &[u8; 10] = b"SVUPDATE1\n";
const DOMAIN: &[u8] = b"sr-vault/system-image/v1\0";
const MAX_MANIFEST: usize = 64 * 1024;
pub const SLOT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const BOOT_BYTES: u64 = 400 * 1024 * 1024;
pub const ARCH: &str = "amd64";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    Kernel,
    Initrd,
    Root,
}
pub const ORDER: [Part; 3] = [Part::Kernel, Part::Initrd, Part::Root];

impl Part {
    pub fn file_name(self) -> &'static str {
        match self {
            Part::Kernel => "vmlinuz",
            Part::Initrd => "initrd.img",
            Part::Root => "filesystem.squashfs",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub part: Part,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: u32,
    pub version: Version,
    pub arch: String,
    pub files: Vec<Entry>,
}

#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    #[error("this is not an SR Vault update file")]
    Format,
    #[error("the signature is not valid")]
    Signature,
    #[error("the content is damaged: {0}")]
    Damaged(&'static str),
    #[error("version {new} is not newer than the installed {installed}")]
    Downgrade { new: Version, installed: Version },
    /// The new system could not open the data partition: it must not be started.
    #[error("the new system cannot be entered in the TPM: {0}")]
    Tpm(String),
    #[error("read or write error: {0}")]
    Io(#[from] io::Error),
}

pub fn signed_bytes(manifest: &[u8]) -> Vec<u8> {
    [DOMAIN, manifest].concat()
}

/// Checks the signature before anything in the manifest is read.
pub fn verify_manifest(
    manifest: &[u8],
    signature: &[u8],
    key: &[u8],
) -> Result<Manifest, BundleError> {
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&signed_bytes(manifest), signature)
        .map_err(|_| BundleError::Signature)?;
    let m: Manifest = serde_json::from_slice(manifest).map_err(|_| BundleError::Format)?;
    let order: Vec<Part> = m.files.iter().map(|f| f.part).collect();
    if m.format != 1 || m.arch != ARCH || order != ORDER {
        return Err(BundleError::Format);
    }
    let boot = m.files[0]
        .size
        .checked_add(m.files[1].size)
        .ok_or(BundleError::Format)?;
    if m.files.iter().any(|f| f.size == 0 || f.sha256.len() != 64)
        || boot > BOOT_BYTES
        || m.files[2].size > SLOT_BYTES
    {
        return Err(BundleError::Format);
    }
    Ok(m)
}

/// The same version again is refused as well: it would only wear out the way back.
pub fn check_version(
    m: &Manifest,
    installed: &Version,
    allow_downgrade: bool,
) -> Result<(), BundleError> {
    if m.version > *installed || allow_downgrade {
        return Ok(());
    }
    Err(BundleError::Downgrade {
        new: m.version.clone(),
        installed: installed.clone(),
    })
}

/// Copies exactly the file of `entry` and checks its hash. The target must not be used when this fails.
pub fn copy_checked(
    from: &mut impl Read,
    to: &mut impl Write,
    entry: &Entry,
) -> Result<(), BundleError> {
    let mut hash = digest::Context::new(&digest::SHA256);
    let mut left = entry.size;
    let mut buf = vec![0u8; 1024 * 1024];
    while left > 0 {
        let want = usize::try_from(left).unwrap_or(usize::MAX).min(buf.len());
        let n = from.read(&mut buf[..want])?;
        if n == 0 {
            return Err(BundleError::Damaged("the file is cut off"));
        }
        hash.update(&buf[..n]);
        to.write_all(&buf[..n])?;
        left -= n as u64;
    }
    to.flush()?;
    if crate::secret::hex(hash.finish().as_ref()) != entry.sha256.to_ascii_lowercase() {
        return Err(BundleError::Damaged("a checksum is wrong"));
    }
    Ok(())
}

pub struct Bundle<R> {
    pub manifest: Manifest,
    pub manifest_bytes: Vec<u8>,
    pub signature: [u8; 64],
    reader: R,
}

impl<R: Read> Bundle<R> {
    pub fn open(mut reader: R, key: &[u8]) -> Result<Self, BundleError> {
        let short = |e: io::Error| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                BundleError::Format
            } else {
                e.into()
            }
        };
        let mut magic = [0u8; 10];
        reader.read_exact(&mut magic).map_err(short)?;
        let mut len = [0u8; 4];
        reader.read_exact(&mut len).map_err(short)?;
        let len = u32::from_be_bytes(len) as usize;
        if &magic != MAGIC || len == 0 || len > MAX_MANIFEST {
            return Err(BundleError::Format);
        }
        let mut manifest_bytes = vec![0u8; len];
        reader.read_exact(&mut manifest_bytes).map_err(short)?;
        let mut signature = [0u8; 64];
        reader.read_exact(&mut signature).map_err(short)?;
        let manifest = verify_manifest(&manifest_bytes, &signature, key)?;
        Ok(Self {
            manifest,
            manifest_bytes,
            signature,
            reader,
        })
    }

    /// Must be called once per manifest entry, in order.
    pub fn next_file(&mut self, entry: &Entry, to: &mut impl Write) -> Result<(), BundleError> {
        copy_checked(&mut self.reader, to, entry)
    }

    pub fn finish(mut self) -> Result<(), BundleError> {
        let mut one = [0u8; 1];
        if self.reader.read(&mut one)? != 0 {
            return Err(BundleError::Damaged("there is extra data at the end"));
        }
        Ok(())
    }
}

/// Everything of a bundle that comes before the files.
pub fn header(manifest: &[u8], signature: &[u8]) -> io::Result<Vec<u8>> {
    let len = u32::try_from(manifest.len()).map_err(io::Error::other)?;
    Ok([MAGIC.as_slice(), &len.to_be_bytes(), manifest, signature].concat())
}

pub fn entry_of(part: Part, from: &mut impl Read) -> io::Result<Entry> {
    let mut hash = digest::Context::new(&digest::SHA256);
    let mut buf = vec![0u8; 1024 * 1024];
    let mut size = 0u64;
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 {
            return Ok(Entry {
                part,
                size,
                sha256: crate::secret::hex(hash.finish().as_ref()),
            });
        }
        hash.update(&buf[..n]);
        size += n as u64;
    }
}
