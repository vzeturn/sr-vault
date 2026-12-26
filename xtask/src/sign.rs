//! The Ed25519 release key. It lives outside the repository; only its public half goes into the image.
use crate::{Res, root, say};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

fn path() -> Res<PathBuf> {
    outside(match std::env::var_os("SV_SIGNING_KEY") {
        Some(p) => PathBuf::from(p),
        None => match std::env::var_os("XDG_CONFIG_HOME") {
            Some(c) => PathBuf::from(c),
            None => PathBuf::from(std::env::var_os("HOME").ok_or("no HOME")?).join(".config"),
        }
        .join("sr-vault/signing.p8"),
    })
}

fn outside(p: PathBuf) -> Res<PathBuf> {
    let p = std::path::absolute(p)?;
    // Follow links of the folder: a key inside the working copy would be one "git add" away from being public.
    let real = p
        .parent()
        .and_then(|d| d.canonicalize().ok())
        .unwrap_or_else(|| p.clone());
    if real.starts_with(root().canonicalize()?) {
        return Err("the signing key must not be inside the repository".into());
    }
    Ok(p)
}

pub fn keygen() -> Res<()> {
    make(&path()?)
}

fn make(p: &Path) -> Res<()> {
    if let Some(d) = p.parent() {
        fs::create_dir_all(d)?;
    }
    let key =
        Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| "no key could be made")?;
    // create_new: an existing key is never replaced, because installed machines accept only updates signed with it.
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    f.write_all(key.as_ref())?;
    f.sync_all()?;
    say(&format!(
        "new signing key in {}. Keep a copy in a safe place: without it no update can be made.",
        p.display()
    ));
    Ok(())
}

pub struct Key(Ed25519KeyPair);

impl Key {
    pub fn load() -> Res<Self> {
        Self::read(&path()?)
    }
    fn read(p: &Path) -> Res<Self> {
        let hint =
            |e: std::io::Error| format!("{}: {e} (cargo xtask keygen makes a key)", p.display());
        if fs::metadata(p).map_err(hint)?.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "{} can be read by others, change its mode to 600",
                p.display()
            )
            .into());
        }
        let bytes = fs::read(p).map_err(hint)?;
        Ok(Self(
            Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| "the signing key cannot be read")?,
        ))
    }
    pub fn public(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        self.0.sign(data).as_ref().to_vec()
    }
    /// For openssl pkeyutl -verify -pubin -keyform DER -rawin.
    pub fn public_der(&self) -> Vec<u8> {
        const HEAD: [u8; 12] = [
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        [&HEAD[..], self.public()].concat()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn key_stays_outside_and_is_never_replaced() {
        assert!(outside(root().join("key.p8")).is_err());
        assert!(outside(root().join("xtask/../key.p8")).is_err());
        let d = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(root(), d.path().join("link")).unwrap();
        assert!(outside(d.path().join("link/key.p8")).is_err());

        let p = outside(d.path().join("new/key.p8")).unwrap();
        make(&p).unwrap();
        let key = Key::read(&p).unwrap();
        assert!(make(&p).is_err(), "a second call must not replace the key");
        assert_eq!(Key::read(&p).unwrap().public(), key.public());
        let s = key.sign(b"text");
        aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, key.public())
            .verify(b"text", &s)
            .unwrap();

        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Key::read(&p).is_err());
        assert!(Key::read(&d.path().join("missing")).is_err());
    }
}
