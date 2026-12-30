//! Finding disks through sysfs, and the rules for choosing the one that is erased.
use std::fs;
use std::path::{Path, PathBuf};

pub const MIN_BYTES: u64 = 12 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    /// Kernel name, for example sda.
    pub name: String,
    pub bytes: u64,
    pub serial: Option<String>,
    pub model: String,
    pub read_only: bool,
    pub partitions: Vec<String>,
}
impl Disk {
    pub fn path(&self) -> String {
        format!("/dev/{}", self.name)
    }
    pub fn describe(&self) -> String {
        let serial = self.serial.as_deref().unwrap_or("-");
        format!(
            "{}  {} GiB  {}  serial {serial}",
            self.path(),
            self.bytes >> 30,
            self.model
        )
    }
}

fn text(p: PathBuf) -> Option<String> {
    let raw = fs::read(p).ok()?;
    // Page 80 of the vital product data starts with 4 bytes that are not text.
    let s: String = String::from_utf8_lossy(&raw)
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .collect();
    let s = s.trim().to_owned();
    (!s.is_empty()).then_some(s)
}

/// All disks that could hold the system. `sys` is /sys/block.
pub fn list(sys: &Path) -> std::io::Result<Vec<Disk>> {
    let mut out = Vec::new();
    for e in fs::read_dir(sys)? {
        let e = e?;
        let Ok(name) = e.file_name().into_string() else {
            continue;
        };
        let kind = ["sd", "vd", "xvd", "nvme", "mmcblk", "hd"]
            .iter()
            .any(|p| name.starts_with(p));
        if !kind || !name.bytes().all(|c| c.is_ascii_alphanumeric()) || name.contains("boot") {
            continue;
        }
        let d = e.path();
        let bytes = text(d.join("size"))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0)
            .saturating_mul(512);
        if bytes == 0 {
            continue;
        }
        let vpd = fs::read(d.join("device/vpd_pg80"))
            .ok()
            .filter(|v| v.len() > 4)
            .map(|v| String::from_utf8_lossy(&v[4..]).trim().to_owned());
        let serial = text(d.join("serial"))
            .or_else(|| text(d.join("device/serial")))
            .or(vpd)
            .filter(|s| !s.is_empty());
        let mut partitions: Vec<String> = fs::read_dir(&d)?
            .filter_map(|p| p.ok()?.file_name().into_string().ok())
            .filter(|p| p.starts_with(&name))
            .collect();
        partitions.sort();
        out.push(Disk {
            bytes,
            serial,
            model: text(d.join("device/model")).unwrap_or_default(),
            read_only: text(d.join("ro")).is_some_and(|v| v != "0"),
            partitions,
            name,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DiskError {
    #[error("the disk name matches {0} disks, it must match exactly one")]
    Matches(usize),
    #[error("this disk holds the installation medium")]
    Medium,
    #[error("this disk is read-only")]
    ReadOnly,
    #[error("this disk is too small, 12 GiB are needed")]
    TooSmall,
    #[error("this disk is not empty and the setup file does not say erase for it")]
    NotEmpty,
}

/// Finds the disk by device path (also /dev/disk/by-id/...) or by serial number.
pub fn find<'a>(
    disks: &'a [Disk],
    want: &str,
    resolve: &dyn Fn(&str) -> Option<String>,
) -> Result<&'a Disk, DiskError> {
    let hits: Vec<&Disk> = if want.starts_with("/dev/") {
        let real = resolve(want).unwrap_or_default();
        disks.iter().filter(|d| d.path() == real).collect()
    } else {
        disks
            .iter()
            .filter(|d| !want.is_empty() && d.serial.as_deref() == Some(want))
            .collect()
    };
    match hits[..] {
        [d] => Ok(d),
        _ => Err(DiskError::Matches(hits.len())),
    }
}

/// `medium` is the disk the installer runs from (kernel name), if it is one.
pub fn usable(d: &Disk, medium: Option<&str>) -> Result<(), DiskError> {
    if medium == Some(d.name.as_str()) {
        return Err(DiskError::Medium);
    }
    if d.read_only {
        return Err(DiskError::ReadOnly);
    }
    if d.bytes < MIN_BYTES {
        return Err(DiskError::TooSmall);
    }
    Ok(())
}

pub fn may_erase(empty: bool, want: &str, erase: Option<&str>) -> Result<(), DiskError> {
    if empty || erase == Some(want) {
        Ok(())
    } else {
        Err(DiskError::NotEmpty)
    }
}
