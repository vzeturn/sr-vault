//! Envelope encryption on aws-lc-rs. No primitive is written here, only composed:
//! every box uses its own key (HKDF of the subkey with a random salt) and a random nonce, so the
//! number of boxes under one subkey is not limited by the 96-bit nonce of AES-GCM.
use crate::error::{Error, Result};
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, Tag, UnboundKey},
    constant_time, hkdf, hmac,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Bytes that are wiped on drop, compared in constant time and never printed.
#[derive(Clone, Default)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);
impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}
impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        constant_time::verify_slices_are_equal(&self.0, &other.0).is_ok()
    }
}
impl Eq for SecretBytes {}
impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBytes(..)")
    }
}

/// A 256-bit key on the heap, so that moving it leaves no copy behind.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key(Box<[u8; 32]>);
impl Key {
    pub fn random() -> Result<Self> {
        let mut k = Self(Box::new([0; 32]));
        aws_lc_rs::rand::fill(k.0.as_mut())?;
        Ok(k)
    }
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 {
            return Err(Error::Crypto);
        }
        let mut k = Self(Box::new([0; 32]));
        k.0.copy_from_slice(bytes);
        Ok(k)
    }
    pub fn bytes(&self) -> &[u8] {
        self.0.as_ref()
    }
    /// HKDF-SHA-256 with a salt and a fixed label.
    pub(crate) fn derive(&self, salt: &[u8], label: &[u8]) -> Result<Key> {
        let mut out = Key(Box::new([0; 32]));
        hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
            .extract(self.bytes())
            .expand(&[label], hkdf::HKDF_SHA256)?
            .fill(out.0.as_mut())?;
        Ok(out)
    }
    pub(crate) fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut ctx = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, self.bytes()));
        parts.iter().for_each(|p| ctx.update(p));
        let mut out = [0; 32];
        out.copy_from_slice(ctx.sign().as_ref());
        out
    }
    fn aead(&self) -> Result<LessSafeKey> {
        Ok(LessSafeKey::new(UnboundKey::new(
            &AES_256_GCM,
            self.bytes(),
        )?))
    }
}
impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(..)")
    }
}

/// What a box belongs to. A box opened for another place fails.
#[derive(Clone, Copy)]
pub struct Place<'a> {
    pub table: &'a str,
    pub id: &'a [u8],
    pub version: u32,
}
impl Place<'_> {
    fn aad(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.table.len() + self.id.len() + 13);
        v.push(FORMAT);
        for part in [self.table.as_bytes(), self.id] {
            v.extend((part.len() as u32).to_be_bytes());
            v.extend(part);
        }
        v.extend(self.version.to_be_bytes());
        v
    }
}

/// Record format, part of every box and of its associated data.
const FORMAT: u8 = 1;
const SALT: usize = 16;
const HEAD: usize = 1 + 4 + SALT + NONCE_LEN;

/// format | key epoch | salt | nonce | ciphertext | tag
pub fn seal_box(key: &Key, epoch: u32, place: Place<'_>, plain: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(HEAD + plain.len() + 16);
    out.push(FORMAT);
    out.extend(epoch.to_be_bytes());
    let mut random = [0u8; SALT + NONCE_LEN];
    aws_lc_rs::rand::fill(&mut random)?;
    out.extend(random);
    let mut nonce = [0; NONCE_LEN];
    nonce.copy_from_slice(&random[SALT..]);
    let one = key.derive(&random[..SALT], b"sv/v1/box")?.aead()?;
    add_encrypted(&mut out, plain, |text| {
        let nonce = Nonce::assume_unique_for_key(nonce);
        Ok(one.seal_in_place_separate_tag(nonce, Aad::from(place.aad()), text)?)
    })?;
    Ok(out)
}
/// Copies the plain text to the end of `out` and encrypts it there. When that fails, nothing of it stays in
/// the memory. `out` must have room for the text and its tag, so that it never moves.
fn add_encrypted(
    out: &mut Vec<u8>,
    plain: &[u8],
    encrypt: impl FnOnce(&mut [u8]) -> Result<Tag>,
) -> Result<()> {
    let start = out.len();
    out.extend(plain);
    let tag = encrypt(&mut out[start..]).inspect_err(|_| out.zeroize())?;
    out.extend(tag.as_ref());
    Ok(())
}

/// The key epoch written in a box, or None when it is not a box.
pub fn box_epoch(sealed: &[u8]) -> Option<u32> {
    if sealed.len() < HEAD + 16 || sealed[0] != FORMAT {
        return None;
    }
    Some(u32::from_be_bytes(sealed[1..5].try_into().ok()?))
}

pub fn open_box(key: &Key, place: Place<'_>, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    box_epoch(sealed).ok_or(Error::Integrity)?;
    let mut nonce = [0; NONCE_LEN];
    nonce.copy_from_slice(&sealed[5 + SALT..HEAD]);
    let one = key.derive(&sealed[5..5 + SALT], b"sv/v1/box")?;
    let mut buf = Zeroizing::new(sealed[HEAD..].to_vec());
    let n = one
        .aead()?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(place.aad()),
            &mut buf,
        )
        .map_err(|_| Error::Integrity)?
        .len();
    buf.truncate(n);
    Ok(buf)
}

/// Seals or opens one chunk of a stream. The key must be used for one stream only.
pub(crate) fn chunk_nonce(index: u64, last: bool) -> Nonce {
    let mut n = [0; NONCE_LEN];
    n[..8].copy_from_slice(&index.to_be_bytes());
    n[8] = u8::from(last);
    Nonce::assume_unique_for_key(n)
}
/// 2^32 chunks of 64 KiB are 256 TiB, within the limits of AES-GCM for one key.
pub(crate) fn chunk_nonce_limit(index: u64) -> Result<()> {
    match index < 1 << 32 {
        true => Ok(()),
        false => Err(Error::Crypto),
    }
}
pub(crate) fn seal_chunk(
    key: &Key,
    index: u64,
    last: bool,
    aad: &[u8],
    data: &mut Vec<u8>,
) -> Result<()> {
    key.aead()?
        .seal_in_place_append_tag(chunk_nonce(index, last), Aad::from(aad), data)
        .map_err(|_| Error::Crypto)
}
pub(crate) fn open_chunk(
    key: &Key,
    index: u64,
    last: bool,
    aad: &[u8],
    data: &mut Vec<u8>,
) -> Result<()> {
    let n = key
        .aead()?
        .open_in_place(chunk_nonce(index, last), Aad::from(aad), data)
        .map_err(|_| Error::Integrity)?
        .len();
    data.truncate(n);
    Ok(())
}

/// The root key of one epoch and its subkeys (labels fixed by SPEC section 3).
pub(crate) struct Subkeys {
    pub epoch: u32,
    pub root: Key,
    pub kek: Key,
    pub meta: Key,
    pub audit: Key,
    pub session: Key,
    pub backup: Key,
    pub state: Key,
}
impl Subkeys {
    pub fn new(epoch: u32, root: Key) -> Result<Self> {
        let sub = |label: &[u8]| root.derive(b"", label);
        Ok(Self {
            epoch,
            kek: sub(b"sv/v1/kek")?,
            meta: sub(b"sv/v1/meta")?,
            audit: sub(b"sv/v1/audit")?,
            session: sub(b"sv/v1/session")?,
            backup: sub(b"sv/v1/backup")?,
            state: sub(b"sv/v1/state")?,
            root,
        })
    }
}

/// Tells a right root key from a wrong one before any data is opened. Safe in clear: the key is random.
pub(crate) fn root_check(root: &Key, vault_id: &str, epoch: u32) -> Result<String> {
    let key = root.derive(b"", b"sv/v1/check")?;
    Ok(hex(&key.mac(&[&epoch.to_be_bytes(), vault_id.as_bytes()])))
}

/// Current keys, and the older ones while a root key rotation is not finished.
pub(crate) struct KeyRing {
    pub current: Subkeys,
    pub older: Option<Subkeys>,
}
impl KeyRing {
    fn by_epoch(&self, sealed: &[u8]) -> Result<&Subkeys> {
        let e = box_epoch(sealed).ok_or(Error::Integrity)?;
        std::iter::once(&self.current)
            .chain(&self.older)
            .find(|k| k.epoch == e)
            .ok_or(Error::Integrity)
    }
    pub fn seal_meta(&self, place: Place<'_>, plain: &[u8]) -> Result<Vec<u8>> {
        seal_box(&self.current.meta, self.current.epoch, place, plain)
    }
    pub fn open_meta(&self, place: Place<'_>, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        open_box(&self.by_epoch(sealed)?.meta, place, sealed)
    }

    /// Secret values: length of the wrapped key | key wrapped by the KEK | values under that key.
    pub fn seal_value(&self, id: &[u8], version: u32, plain: &[u8]) -> Result<Vec<u8>> {
        let dek = Key::random()?;
        let mut out = self.wrap(&dek, id, version)?;
        out.extend(seal_box(&dek, 0, value_place(id, version), plain)?);
        Ok(out)
    }
    pub fn open_value(&self, id: &[u8], version: u32, row: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (wrapped, body) = split_value(row)?;
        open_box(
            &self.unwrap_dek(id, version, wrapped)?,
            value_place(id, version),
            body,
        )
    }
    /// The same values with their key wrapped by the current KEK.
    pub fn rewrap_value(&self, id: &[u8], version: u32, row: &[u8]) -> Result<Vec<u8>> {
        let (wrapped, body) = split_value(row)?;
        let mut out = self.wrap(&self.unwrap_dek(id, version, wrapped)?, id, version)?;
        out.extend(body);
        Ok(out)
    }
    fn wrap(&self, dek: &Key, id: &[u8], version: u32) -> Result<Vec<u8>> {
        let k = &self.current;
        let boxed = seal_box(&k.kek, k.epoch, dek_place(id, version), dek.bytes())?;
        let mut out = (boxed.len() as u16).to_be_bytes().to_vec();
        out.extend(boxed);
        Ok(out)
    }
    fn unwrap_dek(&self, id: &[u8], version: u32, wrapped: &[u8]) -> Result<Key> {
        let kek = &self.by_epoch(wrapped)?.kek;
        Key::from_slice(&open_box(kek, dek_place(id, version), wrapped)?)
    }
}

fn dek_place(id: &[u8], version: u32) -> Place<'_> {
    Place {
        table: "versions.key",
        id,
        version,
    }
}
fn value_place(id: &[u8], version: u32) -> Place<'_> {
    Place {
        table: "versions",
        id,
        version,
    }
}
/// Splits a value row into wrapped key and body.
pub(crate) fn split_value(row: &[u8]) -> Result<(&[u8], &[u8])> {
    let n = row
        .get(..2)
        .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
        .ok_or(Error::Integrity)?;
    row[2..].split_at_checked(n).ok_or(Error::Integrity)
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data).as_ref());
    out
}
pub(crate) fn hex(data: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(data)
}
pub(crate) fn unhex(text: &str) -> Result<Vec<u8>> {
    data_encoding::HEXLOWER
        .decode(text.as_bytes())
        .map_err(|_| Error::Integrity)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_failed_encryption_leaves_no_plain_text() {
        let mut out = Vec::with_capacity(100);
        out.extend(b"head");
        let failed = add_encrypted(&mut out, b"plain text", |text| {
            assert_eq!(text, b"plain text");
            Err(Error::Crypto)
        });
        assert_eq!(failed, Err(Error::Crypto));
        assert!(out.is_empty(), "wiped");
    }
}
