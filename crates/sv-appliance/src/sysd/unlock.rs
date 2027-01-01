//! Opens the LUKS2 data partition: key file on the root disk, TPM, or the recovery key typed at the console.
use super::core::{Answer, Core, done, error};
use crate::cmd::Runner;
use crate::measure::{self, Tpm};
use crate::proto::{DataState, ErrorCode};
use crate::secret::SecretText;
use crate::slots::{DATA, DiskId, KEY, Slot};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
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

impl<R: Runner> Core<R> {
    /// The recovery key, typed at the console.
    pub(super) fn unlock_data(&mut self, by: &str, typed: &SecretText) -> Answer {
        if self.data != DataState::Locked {
            return Err(error(
                ErrorCode::Failed,
                "the data partition is already open",
            ));
        }
        self.slow_down()?;
        let keep_other = self.not_current();
        if let Err(e) = with_recovery(&self.runner, &self.boot.id, typed, keep_other) {
            super::note(&format!("recovery key: {e}"));
            self.event("data.unlock", by, false, "wrong recovery key".into());
            return Err(self.wrong_answer());
        }
        self.wrong = 0;
        self.by_recovery = true;
        self.opened();
        self.event("data.unlock", by, true, "recovery key".into());
        done()
    }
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

/// With the recovery key; binds the TPM again so that the next start needs nobody. During a trial start the entries of the confirmed slot
/// stay, or the way back would need the recovery key too.
pub fn with_recovery<R: Runner>(
    r: &R,
    id: &DiskId,
    typed: &SecretText,
    trial: bool,
) -> Result<(), String> {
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
    let entries = if trial { Entries::Add } else { Entries::New };
    if let Err(e) = bind_tpm(r, &device, Some(key), measure::RUNNING, entries) {
        super::note(&format!("the TPM could not be bound again: {e}"));
    }
    Ok(())
}

/// What happens to the TPM entries that the partition already has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entries {
    Add,
    /// The others go after the new one works.
    Replace,
    /// All go first. An entry of another TPM looks the same to systemd-cryptenroll when the registers have the same values, and it would
    /// keep that useless entry instead of making a new one.
    New,
}

/// Lets the TPM open the partition under `policy`. Without a key the TPM itself must be able to open it now.
pub fn bind_tpm<R: Runner>(
    r: &R,
    device: &str,
    key: Option<&[u8]>,
    policy: &str,
    entries: Entries,
) -> Result<(), String> {
    const PROGRAM: &str = "systemd-cryptenroll";
    let run = |args: &[&str], key| {
        r.run(PROGRAM, args, key)
            .map(drop)
            .map_err(|e| e.to_string())
    };
    if entries == Entries::New {
        run(&["--wipe-slot=tpm2", device], None)?;
    }
    let pcrs = format!("--tpm2-pcrs={policy}");
    let mut args = vec!["--tpm2-device=auto", &pcrs];
    args.push(match key {
        Some(_) => "--unlock-key-file=/dev/stdin",
        None => "--unlock-tpm2-device=auto",
    });
    if entries == Entries::Replace {
        args.push("--wipe-slot=tpm2");
    }
    args.push(device);
    run(&args, key)
}

/// After a start with the TPM: the policy of the installation becomes the complete one. True when something was changed.
pub fn complete_policy<R: Runner>(r: &R, id: &DiskId) -> Result<bool, String> {
    let device = id.device(DATA);
    let args = ["luksDump", "--dump-json-metadata", &device];
    let header = r
        .run("cryptsetup", &args, None)
        .map_err(|e| e.to_string())?;
    if measure::complete(&header) {
        return Ok(false);
    }
    bind_tpm(r, &device, None, measure::RUNNING, Entries::Replace)?;
    Ok(true)
}

/// Before the trial start of the slot `to`: afterwards the TPM opens the partition for the running system and for the new one, and for
/// nothing else. An error means that the new system must not be started.
pub fn bind_update<R: Runner>(
    r: &R,
    tpm: &Tpm,
    id: &DiskId,
    esp: &Path,
    from: Slot,
    to: Slot,
) -> Result<(), String> {
    // The machine has lost its TPM: every start needs the recovery key anyway.
    if !tpm.present() {
        return Ok(());
    }
    let device = id.device(DATA);
    let policy = tpm.next_policy(esp, from, to)?;
    bind_tpm(r, &device, None, measure::RUNNING, Entries::Replace)?;
    bind_tpm(r, &device, None, &policy, Entries::Add)
}
