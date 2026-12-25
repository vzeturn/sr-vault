//! Thin helpers over aws-lc-rs. No primitive is written here.
use crate::error::AuthError;
use aws_lc_rs::{constant_time, digest, hmac, rand};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::fmt;
use zeroize::Zeroizing;

/// Text that must not leak: zeroized on drop, no content in Debug, compared in constant time.
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
    /// The content. Do not log it, do not put it in an error.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    #[must_use]
    pub fn matches(&self, other: &str) -> bool {
        same(self.0.as_bytes(), other.as_bytes())
    }
}

impl From<&str> for Secret {
    fn from(value: &str) -> Self {
        Self::new(value.to_owned())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(hidden)")
    }
}

/// Serde for records that go into the encrypted store. Named on each field on purpose, so a
/// [`Secret`] cannot end up in an API answer by accident.
pub(crate) mod stored {
    use super::Secret;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(v: &Secret, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(v.expose())
    }
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Secret, D::Error> {
        String::deserialize(d).map(Secret::new)
    }
}

/// Constant-time comparison (the length is not secret).
#[must_use]
pub fn same(a: &[u8], b: &[u8]) -> bool {
    constant_time::verify_slices_are_equal(a, b).is_ok()
}

pub fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, AuthError> {
    let mut out = Zeroizing::new([0u8; N]);
    rand::fill(out.as_mut_slice()).map_err(|_| AuthError::Internal("random"))?;
    Ok(out)
}

/// 256 random bits as base64url text.
pub fn random_token() -> Result<Secret, AuthError> {
    let raw = random::<32>()?;
    Ok(Secret::new(URL_SAFE_NO_PAD.encode(raw.as_slice())))
}

#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, data).as_ref());
    out
}

#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex(&sha256(data))
}

#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data);
    out.copy_from_slice(tag.as_ref());
    out
}

#[must_use]
pub fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    data.iter()
        .flat_map(|b| [b >> 4, b & 15])
        .map(|n| char::from(DIGITS[usize::from(n)]))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_never_prints_its_content() -> Result<(), AuthError> {
        let s = random_token()?;
        assert!(!format!("{s:?}").contains(s.expose()));
        assert!(s.matches(s.expose()) && !s.matches("") && !s.matches(&s.expose()[1..]));
        Ok(())
    }

    #[test]
    fn tokens_are_long_and_differ() -> Result<(), AuthError> {
        let (a, b) = (random_token()?, random_token()?);
        assert_eq!(a.expose().len(), 43);
        assert_ne!(a.expose(), b.expose());
        assert_eq!(hex(&[0, 15, 255]), "000fff");
        Ok(())
    }
}
