//! Opens the LUKS2 data partition: key file on the root disk, TPM, or the recovery key typed at the console.
use crate::cmd::Runner;
use crate::secret::SecretText;
use crate::slots::{DATA, DiskId, KEY};
use std::fs::{self, File};
use std::io::{self, Read};
use zeroize::Zeroizing;

pub const MAPPER: &str = "sv-data";
/// The key partition starts with this when it holds a key; with a TPM it holds noise.
pub const KEY_MAGIC: &[u8; 8] = b"SVKEYv1\n";
pub const KEY_BYTES: usize = 64;

/// The key file, when this machine has one.
pub fn key_file(device: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut b = Zeroizing::new(vec![0u8; 8 + KEY_BYTES]);
    File::open(device)?.read_exact(&mut b)?;
    Ok(b.starts_with(KEY_MAGIC)
        .then(|| Zeroizing::new(b[8..].to_vec())))
}

fn mounted() -> bool {
    fs::read_to_string("/proc/mounts")
        .is_ok_and(|t| t.lines().any(|l| l.split(' ').nth(1) == Some(crate::DATA)))
}

/// Opens with what the machine has. Ok(kind of key) when /data is mounted.
pub fn automatic<R: Runner>(r: &R, id: &DiskId) -> Result<&'static str, (&'static str, String)> {
    let device = id.device(DATA);
    for _ in 0..60 {
        if fs::exists(&device).unwrap_or(false) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    let key = key_file(&id.device(KEY)).map_err(|e| ("key_file", format!("key partition: {e}")))?;
    let kind = if key.is_some() { "key_file" } else { "tpm" };
    let fail = |e: String| (kind, e);
    if mounted() {
        return Ok(kind);
    }
    if !fs::exists(format!("/dev/mapper/{MAPPER}")).unwrap_or(false) {
        match key {
            Some(k) => r.run(
                "cryptsetup",
                &[
                    "open",
                    "--type",
                    "luks2",
                    "--key-file",
                    "-",
                    &device,
                    MAPPER,
                ],
                Some(&k),
            ),
            None => r.run(
                "systemd-cryptsetup",
                &[
                    "attach",
                    MAPPER,
                    &device,
                    "-",
                    "luks,tpm2-device=auto,headless=true,tries=1",
                ],
                None,
            ),
        }
        .map_err(|e| fail(e.to_string()))?;
    }
    mount(r).map_err(fail)?;
    Ok(kind)
}

fn mount<R: Runner>(r: &R) -> Result<(), String> {
    match r.run("e2fsck", &["-p", "/dev/mapper/sv-data"], None) {
        // 1: errors were repaired.
        Err(e) if e.code != Some(1) => return Err(e.to_string()),
        _ => {}
    }
    r.run("systemctl", &["start", "data.mount"], None)
        .map(drop)
        .map_err(|e| e.to_string())
}

/// With the recovery key; binds the TPM again so that the next start needs nobody.
pub fn with_recovery<R: Runner>(r: &R, id: &DiskId, typed: &SecretText) -> Result<(), String> {
    let device = id.device(DATA);
    let key = crate::secret::normal_code(typed.expose());
    let key = key.expose().as_bytes();
    r.run(
        "cryptsetup",
        &[
            "open",
            "--type",
            "luks2",
            "--key-file",
            "-",
            &device,
            MAPPER,
        ],
        Some(key),
    )
    .map_err(|e| e.to_string())?;
    mount(r)?;
    if let Err(e) = bind_tpm(r, &device, key) {
        super::note(&format!("the TPM could not be bound again: {e}"));
    }
    Ok(())
}

/// Replaces the TPM slot. PCR 7 is the state of Secure Boot: another boot chain cannot open the partition.
pub fn bind_tpm<R: Runner>(r: &R, device: &str, key: &[u8]) -> Result<(), String> {
    r.run(
        "systemd-cryptenroll",
        &[
            "--wipe-slot=tpm2",
            "--unlock-key-file=/dev/stdin",
            "--tpm2-device=auto",
            "--tpm2-pcrs=7",
            device,
        ],
        Some(key),
    )
    .map(drop)
    .map_err(|e| e.to_string())
}
