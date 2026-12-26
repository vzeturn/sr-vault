//! What the TPM holds after a start from the disk, calculated before that start (docs/adr/0004).
//!
//! The data partition opens only when three registers of the TPM have the right values:
//! 4 is the chain of started programs (shim, GRUB, kernel), 7 the state of Secure Boot, 9 everything that GRUB and the kernel read:
//! grub.cfg, kernel, initramfs and the command line. The root file system is held by dm-verity; its hash is in the initramfs.
use crate::slots::{Slot, other_cmdline};
use aws_lc_rs::digest;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Registers of the complete policy.
pub const PCRS: [u8; 3] = [4, 7, 9];
/// The complete policy with the values of the running system.
pub const RUNNING: &str = "4:sha256+7:sha256+9:sha256";

pub type Digest = [u8; 32];

pub fn sha256(data: &[u8]) -> Digest {
    let mut d = [0; 32];
    d.copy_from_slice(digest::digest(&digest::SHA256, data).as_ref());
    d
}

fn replay<'a>(events: impl IntoIterator<Item = &'a Digest>) -> Digest {
    events
        .into_iter()
        .fold([0; 32], |old, new| sha256(&[old, *new].concat()))
}

/// The files that GRUB reads for one slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Files {
    pub config: Digest,
    pub kernel: Digest,
    pub initrd: Digest,
}

/// Register 9. GRUB measures a file each time it opens it, and it opens grub.cfg twice; the kernel measures its command line (UTF-16) and
/// the initramfs once more. grubenv is the only file that is read unmeasured, see [`crate::slots::grub_cfg`].
pub fn pcr9(f: &Files, cmdline: &str) -> Digest {
    let options: Vec<u8> = cmdline.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let options = sha256(&options);
    replay(&[f.config, f.config, f.kernel, f.initrd, options, f.initrd])
}

/// Policy for a new installation in slot a. Register 4 also depends on how the firmware starts programs, which is known only after the
/// first start from the disk; the helper then completes the policy, before the vault holds anything.
pub fn first_policy(esp: &Path, cmdline: &str) -> io::Result<String> {
    let (files, _) = files_of(esp, Slot::A)?;
    let nine = crate::secret::hex(&pcr9(&files, cmdline));
    Ok(format!("7:sha256+9:sha256={nine}"))
}

/// Hashes for one slot, and the kernel itself.
fn files_of(esp: &Path, slot: Slot) -> io::Result<(Files, Vec<u8>)> {
    let dir = esp.join("sv").join(slot.letter());
    let kernel = read(&dir.join("vmlinuz"))?;
    let files = Files {
        config: sha256(&read(&esp.join("EFI/debian/grub.cfg"))?),
        kernel: sha256(&kernel),
        initrd: sha256(&read(&dir.join("initrd.img"))?),
    };
    Ok((files, kernel))
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = b.split_at_checked(n)?;
    *b = tail;
    Some(head)
}
fn u16_of(b: &mut &[u8]) -> Option<u16> {
    take(b, 2)?.try_into().ok().map(u16::from_le_bytes)
}
fn u32_of(b: &mut &[u8]) -> Option<u32> {
    take(b, 4)?.try_into().ok().map(u32::from_le_bytes)
}

/// SHA-256 values that were measured into one register, from the log of the firmware (TCG PC Client profile, crypto agile form).
pub fn events_of(log: &[u8], pcr: u32) -> Option<Vec<Digest>> {
    const NO_ACTION: u32 = 3;
    const SHA256: u16 = 0x000b;
    let b = &mut &log[..];
    // The first record has the old form and describes the algorithms of the others.
    let _ = (u32_of(b)?, u32_of(b)?, take(b, 20)?);
    let size = u32_of(b)? as usize;
    let head = &mut take(b, size)?;
    if take(head, 16)? != b"Spec ID Event03\0" {
        return None;
    }
    take(head, 8)?;
    let mut sizes = Vec::new();
    for _ in 0..u32_of(head)?.min(16) {
        sizes.push((u16_of(head)?, usize::from(u16_of(head)?)));
    }
    let mut out = Vec::new();
    while !b.is_empty() {
        let (register, kind, count) = (u32_of(b)?, u32_of(b)?, u32_of(b)?);
        if count as usize > sizes.len() {
            return None;
        }
        for _ in 0..count {
            let id = u16_of(b)?;
            let d = take(b, sizes.iter().find(|s| s.0 == id)?.1)?;
            if id == SHA256 && register == pcr && kind != NO_ACTION {
                out.push(d.try_into().ok()?);
            }
        }
        let data = u32_of(b)? as usize;
        take(b, data)?;
    }
    Some(out)
}

/// Hash of a program as the firmware and shim measure it: without the check sum, the entry of the signature and the signature.
pub fn authenticode(file: &[u8]) -> Option<Digest> {
    let at = |p: usize, n: usize| file.get(p..p.checked_add(n)?);
    let word = |p: usize| Some(u32::from_le_bytes(at(p, 4)?.try_into().ok()?) as usize);
    let pe = word(0x3c)?;
    if at(0, 2)? != b"MZ" || at(pe, 4)? != b"PE\0\0" {
        return None;
    }
    let optional = pe.checked_add(24)?;
    let directory = match at(optional, 2)? {
        [0x0b, 0x02] => 112,
        [0x0b, 0x01] => 96,
        _ => return None,
    };
    let sum = optional + 64;
    let entry = optional + directory + 4 * 8;
    let (start, size) = (word(entry)?, word(entry + 4)?);
    let end = match (start, size) {
        (0, 0) => file.len(),
        // The signature is the end of the file. Anything else is measured in another way than here.
        (a, n) if a >= entry + 8 && a.checked_add(n) == Some(file.len()) => a,
        _ => return None,
    };
    let mut h = digest::Context::new(&digest::SHA256);
    h.update(at(0, sum)?);
    h.update(file.get(sum + 4..entry)?);
    h.update(file.get(entry + 8..end)?);
    h.finish().as_ref().try_into().ok()
}

/// Register 4 after a start of the other kernel. `events` must explain the value that the register has now. Without Secure Boot nobody
/// measures the kernel here (GRUB still does it in register 9), then the value stays.
fn next_pcr4(events: &[Digest], now: &Digest, old: &Digest, new: &Digest) -> Option<Digest> {
    if replay(events) != *now {
        return None;
    }
    Some(replay(
        events.iter().map(|e| if e == old { new } else { e }),
    ))
}

/// Where the kernel shows the TPM and its log.
#[derive(Debug, Clone)]
pub struct Tpm {
    pub registers: PathBuf,
    pub log: PathBuf,
    pub cmdline: PathBuf,
}

impl Tpm {
    pub fn system() -> Self {
        Self {
            registers: "/sys/class/tpm/tpm0/pcr-sha256".into(),
            log: "/sys/kernel/security/tpm0/binary_bios_measurements".into(),
            cmdline: "/proc/cmdline".into(),
        }
    }
    pub fn present(&self) -> bool {
        self.registers.exists()
    }
    fn register(&self, n: u8) -> io::Result<Digest> {
        let t = fs::read_to_string(self.registers.join(n.to_string()))?;
        let mut d = [0; 32];
        let t = t.trim();
        if t.len() != 64 || !t.is_ascii() {
            return Err(io::Error::other("unexpected value"));
        }
        for (i, b) in d.iter_mut().enumerate() {
            *b = u8::from_str_radix(&t[2 * i..2 * i + 2], 16).map_err(io::Error::other)?;
        }
        Ok(d)
    }

    /// Policy under which the system in the slot `to` will open the data partition. `from` is the running slot: only when the
    /// calculation gives the values of the running system, it is used for the next one.
    pub fn next_policy(&self, esp: &Path, from: Slot, to: Slot) -> Result<String, String> {
        let text = |e: io::Error| e.to_string();
        let (old, old_kernel) = files_of(esp, from).map_err(text)?;
        let (new, new_kernel) = files_of(esp, to).map_err(text)?;
        let line = fs::read_to_string(&self.cmdline).map_err(text)?;
        let line = line.trim_end_matches('\n');
        if self.register(9).map_err(text)? != pcr9(&old, line) {
            return Err(
                "register 9 of the TPM is not explained by the files of this system".into(),
            );
        }
        let next_line = other_cmdline(line, from, to).ok_or("unknown command line")?;
        let log = read(&self.log).map_err(text)?;
        let events = events_of(&log, 4).ok_or("the log of the firmware cannot be read")?;
        let now = self.register(4).map_err(text)?;
        let program = |k: &[u8]| authenticode(k).ok_or("the kernel is no signed program");
        let four = next_pcr4(
            &events,
            &now,
            &program(&old_kernel)?,
            &program(&new_kernel)?,
        )
        .ok_or("register 4 of the TPM is not explained by the log of the firmware")?;
        Ok(format!(
            "4:sha256={}+7:sha256+9:sha256={}",
            crate::secret::hex(&four),
            crate::secret::hex(&pcr9(&new, &next_line))
        ))
    }
}

fn read(p: &Path) -> io::Result<Vec<u8>> {
    let mut b = Vec::new();
    let limit = crate::bundle::BOOT_BYTES + 1;
    io::Read::read_to_end(&mut io::Read::take(fs::File::open(p)?, limit), &mut b)?;
    if b.len() as u64 == limit {
        return Err(io::Error::other("the file is too large"));
    }
    Ok(b)
}

/// True when every TPM entry of the partition (output of cryptsetup luksDump --dump-json-metadata) has the complete policy.
pub fn complete(header: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(header) else {
        return false;
    };
    let mut entries = v["tokens"]
        .as_object()
        .into_iter()
        .flat_map(|t| t.values())
        .filter(|t| t["type"] == "systemd-tpm2")
        .peekable();
    entries.peek().is_some()
        && entries.all(|t| {
            let mut have: Vec<u64> = t["tpm2-pcrs"]
                .as_array()
                .map(|a| a.iter().filter_map(serde_json::Value::as_u64).collect())
                .unwrap_or_default();
            have.sort_unstable();
            have == PCRS.map(u64::from)
        })
}

#[cfg(test)]
#[path = "measure_tests.rs"]
mod tests;
