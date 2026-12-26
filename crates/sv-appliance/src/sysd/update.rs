//! Writes a signed image to the idle slot, and decides after a trial start whether it stays.
use super::core::Core;
use super::{lock, note, unlock};
use crate::bundle::{self, Bundle, BundleError, Entry, Part};
use crate::cmd::Runner;
use crate::measure::Tpm;
use crate::proto::{UpdateSource, UpdateState};
use crate::slots::{ESP, GrubEnv, Slot};
use semver::Version;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

const TRIAL_SECONDS: u32 = 300;
const TRIAL_STEP: u32 = 5;
const GOOD_IN_A_ROW: u32 = 3;

#[derive(Debug, Clone)]
pub struct Job {
    pub source: UpdateSource,
    pub allow_downgrade: bool,
}

pub fn read_env(esp: &Path) -> io::Result<GrubEnv> {
    GrubEnv::parse(&crate::store::read_limited(&esp.join("sv/grubenv"))?)
        .ok_or_else(|| io::Error::other("grubenv is damaged"))
}

/// In place: the file is one cluster and its content one sector.
pub fn write_env(esp: &Path, env: &GrubEnv) -> io::Result<()> {
    let data = env
        .render()
        .ok_or_else(|| io::Error::other("grubenv is full"))?;
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(esp.join("sv/grubenv"))?;
    f.write_all(&data)?;
    f.set_len(data.len() as u64)?;
    f.sync_all()
}

/// Mounts the EFI partition only while it is needed.
pub fn with_esp<R: Runner, T>(
    r: &R,
    device: &str,
    dir: &str,
    f: impl FnOnce(&Path) -> io::Result<T>,
) -> io::Result<T> {
    fs::create_dir_all(dir)?;
    let io = |e: crate::cmd::CmdError| io::Error::other(e.to_string());
    // Left over from a helper that was killed while it had the partition open.
    let _ = r.run("umount", &["-q", dir], None);
    r.run(
        "mount",
        &[
            "-t",
            "vfat",
            "-o",
            "umask=0077,nosuid,nodev,noexec",
            device,
            dir,
        ],
        None,
    )
    .map_err(io)?;
    let out = f(Path::new(dir));
    r.run("umount", &[dir], None).map_err(io)?;
    out
}

pub struct Target<'a> {
    pub esp: &'a Path,
    pub root_device: &'a Path,
    pub slot: Slot,
    pub installed: &'a Version,
    pub key: &'a [u8],
    /// Drops the page cache of the slot so that reading back really reads the disk.
    pub flush: &'a dyn Fn() -> io::Result<()>,
    /// Lets the new system open the data partition; gets the folder of the EFI partition.
    pub bind: &'a dyn Fn(&Path) -> Result<(), String>,
}

fn write_part<R: Read>(b: &mut Bundle<R>, e: &Entry, f: &mut File) -> Result<(), BundleError> {
    b.next_file(e, f)?;
    f.sync_all()?;
    Ok(())
}

/// After this returned Ok the next start tries the new slot once.
pub fn install(
    from: impl Read,
    allow_downgrade: bool,
    t: &Target<'_>,
    progress: &dyn Fn(&Version),
) -> Result<Version, BundleError> {
    let mut b = Bundle::open(from, t.key)?;
    bundle::check_version(&b.manifest, t.installed, allow_downgrade)?;
    let version = b.manifest.version.clone();
    progress(&version);
    // First take away the way into the slot, then write to it.
    let mut env = read_env(t.esp)?;
    env.forget_other();
    write_env(t.esp, &env)?;
    let dir = t.esp.join("sv").join(t.slot.letter());
    fs::create_dir_all(&dir)?;
    let entries = b.manifest.files.clone();
    let path_of = |p: Part| {
        if p == Part::Root {
            t.root_device.to_path_buf()
        } else {
            dir.join(p.file_name())
        }
    };
    for e in &entries {
        let root = e.part == Part::Root;
        let mut f = OpenOptions::new()
            .write(true)
            .create(!root)
            .truncate(!root)
            .open(path_of(e.part))?;
        write_part(&mut b, e, &mut f)?;
    }
    let (manifest, signature) = (b.manifest_bytes.clone(), b.signature);
    b.finish()?;
    (t.flush)()?;
    for e in &entries {
        let mut f = File::open(path_of(e.part))?;
        f.seek(SeekFrom::Start(0))?;
        bundle::copy_checked(&mut f, &mut io::sink(), e)
            .map_err(|_| BundleError::Damaged("the disk did not keep the data"))?;
    }
    fs::write(dir.join("manifest.json"), manifest)?;
    fs::write(dir.join("manifest.sig"), signature)?;
    for f in ["manifest.json", "manifest.sig"] {
        File::open(dir.join(f))?.sync_all()?;
    }
    (t.bind)(t.esp).map_err(BundleError::Tpm)?;
    env.set_trial(t.slot);
    write_env(t.esp, &env)?;
    Ok(version)
}

pub fn valid_upload_name(n: &str) -> bool {
    (1..=64).contains(&n.len())
        && !n.starts_with('.')
        && n.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
}

/// Opens a bundle that sr-vaultd stored. The name is not a path, links are not followed, only regular files count.
pub fn open_upload(dir: &str, name: &str) -> io::Result<File> {
    if !valid_upload_name(name) {
        return Err(io::Error::other("bad file name"));
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags((nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK).bits())
        .open(PathBuf::from(dir).join(name))?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(f)
}

/// Runs in its own thread: writing takes minutes and the console must go on.
pub fn work<R: Runner + Clone>(core: &Mutex<Core<R>>, job: &Job) {
    let (r, paths, boot, installed, uses_tpm) = {
        let c = lock(core);
        (
            c.runner.clone(),
            c.paths.clone(),
            c.boot.clone(),
            c.version.clone(),
            c.uses_tpm(),
        )
    };
    let slot = boot.slot.other();
    let device = boot.id.device(slot.partition());
    let medium = "/run/sv-update";
    let run = || -> Result<Version, BundleError> {
        let key = crate::store::read_limited(Path::new(&paths.update_key))?;
        let from = match &job.source {
            UpdateSource::Uploaded(n) => open_upload(&paths.staging, n)?,
            UpdateSource::Medium => {
                fs::create_dir_all(medium)?;
                let _ = r.run("umount", &["-q", medium], None);
                r.run(
                    "mount",
                    &[
                        "-o",
                        "ro,nosuid,nodev,noexec",
                        "/dev/disk/by-label/SVUPDATE",
                        medium,
                    ],
                    None,
                )
                .map_err(|_| io::Error::other("there is no medium with the label SVUPDATE"))?;
                File::open(Path::new(medium).join("update.svu"))?
            }
        };
        let flush = || {
            r.run("blockdev", &["--flushbufs", &device], None)
                .map(drop)
                .map_err(|e| io::Error::other(e.to_string()))
        };
        let bind = |esp: &Path| {
            if !uses_tpm {
                return Ok(());
            }
            unlock::bind_update(&r, &Tpm::system(), &boot.id, esp, boot.slot, slot)
        };
        let mut result = Ok(Version::new(0, 0, 0));
        with_esp(&r, &boot.id.device(ESP), &paths.esp, |esp| {
            let t = Target {
                esp,
                root_device: Path::new(&device),
                slot,
                installed: &installed,
                key: &key,
                flush: &flush,
                bind: &bind,
            };
            result = install(from, job.allow_downgrade, &t, &|v| {
                lock(core).set_update(UpdateState::Writing {
                    version: v.to_string(),
                })
            });
            Ok(())
        })?;
        result
    };
    let result = run();
    if job.source == UpdateSource::Medium {
        let _ = r.run("umount", &["-q", medium], None);
    }
    let mut c = lock(core);
    match result {
        Ok(v) => {
            c.event(
                "update.write",
                "system",
                true,
                format!("version {v}, slot {}", slot.letter()),
            );
            c.set_update(UpdateState::Ready {
                version: v.to_string(),
            });
        }
        Err(e) => {
            c.event("update.write", "system", false, e.to_string());
            c.set_update(UpdateState::Failed {
                message: e.to_string(),
            });
        }
    }
    c.busy = false;
}

/// Confirms a trial start when sr-vaultd stays healthy, or starts the old slot again.
pub fn watch_trial<R: Runner + Clone>(core: &Mutex<Core<R>>) {
    // Not `in_trial`: what the update wanted is known only after the data partition is open.
    if !lock(core).not_current() {
        return;
    }
    let mut good = 0;
    for _ in 0..TRIAL_SECONDS / TRIAL_STEP {
        std::thread::sleep(Duration::from_secs(TRIAL_STEP.into()));
        {
            let c = lock(core);
            if !c.data_locked() && !c.in_trial() {
                return;
            }
        }
        let healthy = crate::https::healthy() && lock(core).data_open();
        good = if healthy { good + 1 } else { 0 };
        if good >= GOOD_IN_A_ROW {
            match lock(core).keep_trial() {
                Ok(()) => return,
                Err(e) => {
                    note(&format!("the new version could not be confirmed: {e}"));
                    good = 0;
                }
            }
        }
    }
    let r = {
        let mut c = lock(core);
        c.event(
            "update.trial",
            "system",
            false,
            "not healthy in 5 minutes, the old version comes back".into(),
        );
        c.runner.clone()
    };
    note("the new version is not healthy, starting the old one");
    if let Err(e) = r.run("systemctl", &["reboot"], None) {
        note(&e.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::tests::{key, make};
    use aws_lc_rs::signature::KeyPair;

    fn try_install(
        data: &[u8],
        version: &str,
        down: bool,
        disk_ok: bool,
    ) -> (Result<Version, BundleError>, tempfile::TempDir) {
        try_bind(data, version, down, disk_ok, true)
    }
    fn try_bind(
        data: &[u8],
        version: &str,
        down: bool,
        disk_ok: bool,
        bound: bool,
    ) -> (Result<Version, BundleError>, tempfile::TempDir) {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("sv")).unwrap();
        let mut env = GrubEnv::first(Slot::A);
        env.set_slot(Slot::A, true);
        write_env(d.path(), &env).unwrap();
        let root = d.path().join("root");
        fs::write(&root, [0u8; 64]).unwrap();
        let k = key(1);
        let flush = || {
            if disk_ok {
                Ok(())
            } else {
                fs::write(&root, [1u8; 64])
            }
        };
        let t = Target {
            esp: d.path(),
            root_device: &root,
            slot: Slot::B,
            installed: &version.parse().unwrap(),
            key: k.public_key().as_ref(),
            flush: &flush,
            bind: &|esp| {
                assert!(esp.join("sv/b/vmlinuz").exists());
                if bound { Ok(()) } else { Err("no".into()) }
            },
        };
        (install(data, down, &t, &|_| {}), d)
    }

    #[test]
    fn good_update_is_marked_for_one_trial() {
        let (r, d) = try_install(&make("1.1.0", &key(1), |_| {}), "1.0.0", false, true);
        assert_eq!(r.unwrap(), Version::new(1, 1, 0));
        let env = read_env(d.path()).unwrap();
        assert_eq!(
            (env.slot(), env.trial(), env.other_usable()),
            (Some(Slot::A), Some(Slot::B), false)
        );
        assert!(
            fs::read(d.path().join("root"))
                .unwrap()
                .starts_with(b"root image\0")
        );
        assert_eq!(fs::read(d.path().join("sv/b/vmlinuz")).unwrap(), b"kernel");
    }

    #[test]
    fn a_system_that_the_tpm_would_not_know_never_starts() {
        let good = make("1.1.0", &key(1), |_| {});
        let (r, d) = try_bind(&good, "1.0.0", false, true, false);
        assert!(matches!(r, Err(BundleError::Tpm(_))));
        let env = read_env(d.path()).unwrap();
        assert_eq!((env.trial(), env.other_usable()), (None, false));
    }

    #[test]
    fn bad_updates_never_start() {
        let good = make("1.1.0", &key(1), |_| {});
        let cases: Vec<(Vec<u8>, bool, bool)> = vec![
            (good[..good.len() - 1].to_vec(), false, true),
            ([good.clone(), vec![0]].concat(), false, true),
            (make("1.1.0", &key(2), |_| {}), false, true),
            (make("0.9.0", &key(1), |_| {}), false, true),
            (good, false, false),
        ];
        for (i, (data, down, disk)) in cases.into_iter().enumerate() {
            let (r, d) = try_install(&data, "1.0.0", down, disk);
            assert!(r.is_err(), "{i}");
            let env = read_env(d.path()).unwrap();
            assert_eq!((env.slot(), env.trial()), (Some(Slot::A), None), "{i}");
            // The old content of the slot is still promised only when nothing was written.
            assert_eq!(env.other_usable(), i == 2 || i == 3, "{i}");
        }
        assert!(
            try_install(&make("0.9.0", &key(1), |_| {}), "1.0.0", true, true)
                .0
                .is_ok()
        );
    }

    #[test]
    fn uploads() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().to_str().unwrap();
        fs::write(d.path().join("a.svu"), "x").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", d.path().join("link")).unwrap();
        fs::create_dir(d.path().join("sub")).unwrap();
        assert!(open_upload(dir, "a.svu").is_ok());
        for n in [
            "../a.svu",
            "/etc/passwd",
            "link",
            "sub",
            "",
            ".x",
            "a b",
            "none",
        ] {
            assert!(open_upload(dir, n).is_err(), "{n}");
        }
    }
}
