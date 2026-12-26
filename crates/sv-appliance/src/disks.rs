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

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn disk(name: &str, serial: &str) -> Disk {
        Disk {
            name: name.into(),
            bytes: MIN_BYTES,
            serial: Some(serial.into()),
            model: "m".into(),
            read_only: false,
            partitions: vec![],
        }
    }

    #[test]
    fn sysfs() {
        let d = tempfile::tempdir().unwrap();
        let mk = |n: &str, f: &[(&str, &str)]| {
            for (k, v) in f {
                let p = d.path().join(n).join(k);
                fs::create_dir_all(p.parent().unwrap()).unwrap();
                fs::write(p, v).unwrap();
            }
        };
        mk(
            "sda",
            &[
                ("size", "41943040\n"),
                ("ro", "0\n"),
                ("device/model", "Virtual Disk \n"),
                ("device/vpd_pg80", "\0\u{1}\0\u{4}AB12"),
                ("sda1/start", "1"),
            ],
        );
        mk("vda", &[("size", "8\n"), ("ro", "1\n"), ("serial", "S1")]);
        mk("sr0", &[("size", "100")]);
        mk("loop0", &[("size", "100")]);
        mk("sdb", &[("size", "0")]);
        let l = list(d.path()).unwrap();
        assert_eq!(
            l.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(),
            ["sda", "vda"]
        );
        assert_eq!(
            (l[0].bytes, l[0].serial.as_deref(), l[0].partitions.len()),
            (20 << 30, Some("AB12"), 1)
        );
        assert!(l[1].read_only);
    }

    #[test]
    fn choice() {
        let l = [disk("sda", "S1"), disk("sdb", "S2"), disk("sdc", "S2")];
        let r = |p: &str| {
            if p == "/dev/disk/by-id/x" {
                Some("/dev/sdb".to_string())
            } else {
                Some(p.to_string())
            }
        };
        assert_eq!(find(&l, "/dev/sda", &r).unwrap().name, "sda");
        assert_eq!(find(&l, "/dev/disk/by-id/x", &r).unwrap().name, "sdb");
        assert_eq!(find(&l, "S1", &r).unwrap().name, "sda");
        assert_eq!(find(&l, "S2", &r), Err(DiskError::Matches(2)));
        for w in ["", "S9", "/dev/sdz", "sda"] {
            assert_eq!(find(&l, w, &r), Err(DiskError::Matches(0)), "{w}");
        }
        assert_eq!(usable(&l[0], Some("sda")), Err(DiskError::Medium));
        assert_eq!(
            usable(
                &Disk {
                    bytes: 1,
                    ..l[0].clone()
                },
                None
            ),
            Err(DiskError::TooSmall)
        );
        assert_eq!(
            usable(
                &Disk {
                    read_only: true,
                    ..l[0].clone()
                },
                None
            ),
            Err(DiskError::ReadOnly)
        );
        assert!(may_erase(true, "S1", None).is_ok() && may_erase(false, "S1", Some("S1")).is_ok());
        assert!(
            may_erase(false, "S1", None).is_err()
                && may_erase(false, "S1", Some("S2")).is_err()
                && may_erase(false, "S1", Some("")).is_err()
        );
    }
}
