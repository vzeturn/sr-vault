//! Rules of a release: which tag may start one, which key signs it, which files belong to it and what the notes say.
use crate::Res;
use crate::run::{git, line};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use base64::{Engine, engine::general_purpose::STANDARD};
use semver::Version;
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Public half of the release key, in the repository as soon as the key exists.
pub const PUBLIC_KEY: &str = "docs/release-key.der";
const KEY_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
/// A file of a GitHub release must be smaller than 2 GiB.
const MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

pub fn tag(repository: &Path, tag: &str) -> Res<()> {
    let v = version_of(tag)?;
    let own: Version = env!("CARGO_PKG_VERSION").parse()?;
    if (v.major, v.minor, v.patch) != (own.major, own.minor, own.patch) {
        return Err(format!("the tag says {v}, but the workspace has the version {own}").into());
    }
    on_main(repository, tag)?;
    println!("version={v}\nprerelease={}", !v.pre.is_empty());
    Ok(())
}

fn version_of(tag: &str) -> Res<Version> {
    let v: Version = tag
        .strip_prefix('v')
        .ok_or("a release tag starts with v")?
        .parse()
        .map_err(|e| format!("{tag}: {e}"))?;
    if v.build.is_empty() {
        Ok(v)
    } else {
        Err("a release tag has no part after +".into())
    }
}

fn on_main(repository: &Path, tag: &str) -> Res<()> {
    let head = line(git(repository, &["rev-parse", "HEAD"])?)?;
    let name = format!("refs/tags/{tag}^{{commit}}");
    let tagged = line(git(
        repository,
        &["rev-parse", "--verify", "--quiet", &name],
    )?)?;
    if head != tagged {
        return Err(
            format!("the tag {tag} does not point to the commit that is checked out").into(),
        );
    }
    let main = "refs/remotes/origin/main";
    git(repository, &["rev-parse", "--verify", "--quiet", main])
        .map_err(|_| "origin/main is not here")?;
    git(repository, &["merge-base", "--is-ancestor", &head, main])
        .map_err(|_| format!("the tag {tag} is not on main"))?;
    Ok(())
}

/// Writes the key for this run. The release key and its public half belong together: one without the other is a mistake that would give
/// machines which accept no later update, so it stops the release.
pub fn key(repository: &Path, file: &Path) -> Res<()> {
    let secret = std::env::var("SV_SIGNING_KEY_PEM").unwrap_or_default();
    let public = match fs::read(repository.join(PUBLIC_KEY)) {
        Ok(p) => Some(p),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("{PUBLIC_KEY}: {e}").into()),
    };
    let (key, signed) = choose(secret.trim(), public.as_deref())?;
    let place = std::path::absolute(file)?;
    let folder = place.parent().ok_or("no folder")?;
    fs::create_dir_all(folder)?;
    if folder
        .canonicalize()?
        .starts_with(repository.canonicalize()?)
    {
        return Err("the signing key must not be inside the repository".into());
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&place)
        .map_err(|e| format!("{}: {e}", place.display()))?;
    f.write_all(&key)?;
    println!("signed={signed}");
    Ok(())
}

fn choose(secret: &str, public: Option<&[u8]>) -> Res<(Vec<u8>, bool)> {
    match (secret.is_empty(), public) {
        (true, None) => {
            let k = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .map_err(|_| "no key could be made")?;
            Ok((k.as_ref().to_vec(), false))
        }
        (false, Some(public)) => {
            // No detail of the text goes into an error.
            let body: String = secret.lines().filter(|l| !l.starts_with("-----")).map(str::trim).collect();
            let bytes = STANDARD.decode(body).map_err(|_| "SV_SIGNING_KEY_PEM is not a PEM text")?;
            let pair = Ed25519KeyPair::from_pkcs8(&bytes)
                .map_err(|_| "SV_SIGNING_KEY_PEM is not an Ed25519 key in PKCS#8")?;
            if [&KEY_HEAD[..], pair.public_key().as_ref()].concat() != public {
                return Err(format!("SV_SIGNING_KEY_PEM does not belong to {PUBLIC_KEY}").into());
            }
            Ok((bytes, true))
        }
        (true, Some(_)) => Err(format!(
            "{PUBLIC_KEY} is there, but the secret SV_SIGNING_KEY_PEM is missing: machines in use accept only updates signed with it"
        )
        .into()),
        (false, None) => {
            Err(format!("SV_SIGNING_KEY_PEM is set, but {PUBLIC_KEY} is not in the repository").into())
        }
    }
}

/// Copies the files of the release out of the folder of the build. Everything is named; a missing or an unknown file stops the release.
pub fn collect(repository: &Path, dist: &Path, to: &Path, version: &str, signed: bool) -> Res<()> {
    let iso = format!("sr-vault-{version}-amd64.iso");
    let bom = format!("sr-vault-{version}-amd64.cdx.json");
    let bundle = format!("sr-vault-{version}.svu");
    let mut wanted = BTreeSet::from([iso, bom.clone()]);
    if signed {
        wanted.insert(bundle);
    }
    let text =
        fs::read_to_string(dist.join("SHA256SUMS")).map_err(|e| format!("SHA256SUMS: {e}"))?;
    let mut listed = BTreeSet::new();
    for l in text.lines() {
        let (sum, name) = l
            .split_once("  ")
            .ok_or("SHA256SUMS: a line without two parts")?;
        if !wanted.contains(name) || !listed.insert(name.to_owned()) {
            return Err(format!("SHA256SUMS: {name} is not expected here").into());
        }
        let bytes = fs::read(dist.join(name)).map_err(|e| format!("{name}: {e}"))?;
        if bytes.is_empty() || bytes.len() as u64 >= MAX_BYTES {
            return Err(format!("{name}: {} bytes", bytes.len()).into());
        }
        let real: String = digest(&SHA256, &bytes)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if real != sum {
            return Err(format!("{name} does not fit its line in SHA256SUMS").into());
        }
        println!("{sum}  {name}  {} bytes", bytes.len());
    }
    if listed != wanted {
        return Err(format!("missing in SHA256SUMS: {:?}", &wanted - &listed).into());
    }
    let list: serde_json::Value = serde_json::from_slice(&fs::read(dist.join(&bom))?)?;
    if list["bomFormat"] != "CycloneDX" || list["components"].as_array().is_none_or(Vec::is_empty) {
        return Err(format!("{bom} is not a filled CycloneDX list").into());
    }
    // GitHub refuses to attest a list without them, and that step comes last.
    for field in ["specVersion", "serialNumber"] {
        if list[field].as_str().is_none_or(str::is_empty) {
            return Err(format!("{bom} has no {field}").into());
        }
    }
    wanted.insert("SHA256SUMS".into());
    if signed {
        let public = fs::read(repository.join(PUBLIC_KEY))?;
        let raw = public
            .strip_prefix(&KEY_HEAD)
            .ok_or("the public key has another form")?;
        let signature = fs::read(dist.join("SHA256SUMS.sig"))?;
        UnparsedPublicKey::new(&ED25519, raw)
            .verify(text.as_bytes(), &signature)
            .map_err(|_| format!("SHA256SUMS.sig does not fit {PUBLIC_KEY}"))?;
        if fs::read(dist.join("release-key.der"))? != public {
            return Err("the build used another key".into());
        }
        wanted.extend(["SHA256SUMS.sig".into(), "release-key.der".into()]);
    }
    // Without the release key the signature and its key are left out: they would come from a key that nobody has.
    fs::create_dir(to)?;
    for name in &wanted {
        fs::copy(dist.join(name), to.join(name)).map_err(|e| format!("{name}: {e}"))?;
    }
    Ok(())
}

/// Fills the template. Blocks stand between <!-- if NAME --> and <!-- end -->; NAME is signed, unsigned or trial.
pub fn notes(template: &str, version: &str, signed: bool) -> Res<String> {
    let v: Version = version.parse()?;
    let mut out = String::new();
    let mut open: Option<bool> = None;
    for l in template.lines() {
        let mark = l
            .trim()
            .strip_prefix("<!-- ")
            .and_then(|m| m.strip_suffix(" -->"));
        match (mark.map(|m| m.strip_prefix("if ").unwrap_or(m)), open) {
            (Some("end"), Some(_)) => open = None,
            (Some(name), None) => {
                open = Some(match name {
                    "signed" => signed,
                    "unsigned" => !signed,
                    "trial" => !v.pre.is_empty(),
                    _ => return Err(format!("unknown mark in the template: {name}").into()),
                });
            }
            (Some(name), Some(_)) => return Err(format!("mark inside of a block: {name}").into()),
            (None, Some(false)) => {}
            (None, _) => {
                out.push_str(&l.replace("{version}", version));
                out.push('\n');
            }
        }
    }
    if open.is_some() {
        return Err("a block of the template is not closed".into());
    }
    Ok(out)
}

#[cfg(test)]
#[path = "release_tests.rs"]
mod tests;
