//! The installation itself. Everything that can say no comes before the first command that writes to the disk.
use crate::bundle::{self, Manifest, Part};
use crate::cmd::{CmdError, Runner};
use crate::disks::{self, Disk};
use crate::secret;
use crate::setup::Plan;
use crate::slots::{self, BIOS, DATA, DiskId, ESP, GrubEnv, KEY, ROOT_A, ROOT_B, Slot};
use crate::sysd::unlock::{Entries, KEY_BYTES, KEY_MAGIC, bind_tpm};
use crate::{UID_VAULT, measure, store};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum InstallError {
    #[error("{0}")]
    Refused(String),
    #[error("{0}")]
    Command(#[from] CmdError),
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("the system image on the installation medium: {0}")]
    Image(#[from] bundle::BundleError),
}
fn refused(s: impl ToString) -> InstallError {
    InstallError::Refused(s.to_string())
}

/// Folder "live" of the installation medium.
pub const PAYLOAD: &str = "/run/live/medium/live";
const WORK: &str = "/run/sv-install";

/// Asks the network with ARP. arping -D: 0 nobody answered, 1 somebody uses the address.
pub fn address_free<R: Runner>(
    r: &R,
    interface: &str,
    ip: std::net::Ipv4Addr,
) -> Result<bool, CmdError> {
    match r.run(
        "arping",
        &[
            "-D",
            "-q",
            "-c",
            "2",
            "-w",
            "3",
            "-I",
            interface,
            &ip.to_string(),
        ],
        None,
    ) {
        Ok(_) => Ok(true),
        Err(e) if e.code == Some(1) => Ok(false),
        Err(e) => Err(e),
    }
}

/// blkid -p ends with 2 when it finds nothing at all. Any other failure counts as "not empty".
pub fn is_empty<R: Runner>(r: &R, d: &Disk) -> bool {
    d.partitions.is_empty()
        && matches!(r.run("blkid", &["-p", &d.path()], None), Err(e) if e.code == Some(2))
}

/// True when this disk already holds an installation made with the same setup file.
pub fn installed_by<R: Runner>(r: &R, d: &Disk, source: &str) -> bool {
    let Some(esp) = d.partitions.iter().find(|p| {
        p.strip_prefix(&d.name)
            .is_some_and(|n| n.trim_start_matches('p') == "2")
    }) else {
        return false;
    };
    let device = format!("/dev/{esp}");
    let dir = format!("{WORK}/old");
    if fs::create_dir_all(&dir).is_err()
        || r.run(
            "mount",
            &["-t", "vfat", "-o", "ro,nosuid,nodev,noexec", &device, &dir],
            None,
        )
        .is_err()
    {
        return false;
    }
    let same =
        fs::read_to_string(format!("{dir}/sv/installed-by")).is_ok_and(|s| s.trim() == source);
    let _ = r.run("umount", &[&dir], None);
    same
}

/// Reads the whole image once, so that a damaged medium is found before the disk is erased.
pub fn check_image(dir: &Path, key: &Path) -> Result<Manifest, InstallError> {
    let read = |n: &str| store::read_limited(&dir.join(n));
    let m = bundle::verify_manifest(
        &read("manifest.json")?,
        &read("manifest.sig")?,
        &store::read_limited(key)?,
    )?;
    for e in &m.files {
        bundle::copy_checked(
            &mut File::open(dir.join(e.part.file_name()))?,
            &mut io::sink(),
            e,
        )?;
    }
    Ok(m)
}

pub struct Installer<'a, R: Runner> {
    pub runner: &'a R,
    pub payload: PathBuf,
    pub update_key: PathBuf,
    pub progress: &'a mut dyn FnMut(&str),
}

impl<R: Runner> Installer<'_, R> {
    /// Checks that do not write. The disk rules were applied when the plan was made; the state of the disk can have changed since.
    pub fn check(&mut self, p: &Plan) -> Result<Manifest, InstallError> {
        (self.progress)("check: settings and network");
        p.config.check().map_err(refused)?;
        disks::usable(&p.disk, None).map_err(refused)?;
        let n = &p.config.network;
        if let (Some(ip), None) = (n.static_ip(), n.vlan) {
            // Without a cable the question cannot be asked; networkd asks again at the first start.
            let _ = self.runner.run(
                "ip",
                &["link", "set", "dev", n.interface.as_str(), "up"],
                None,
            );
            let carrier = format!("/sys/class/net/{}/carrier", n.interface);
            for _ in 0..10 {
                if !matches!(fs::read_to_string(&carrier), Ok(c) if c.trim() != "1") {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            match address_free(self.runner, n.interface.as_str(), ip) {
                Ok(false) => {
                    return Err(refused(format!(
                        "address {ip} is already used by another machine"
                    )));
                }
                Ok(true) => {}
                Err(e) => (self.progress)(&format!("! the address could not be checked: {e}")),
            }
        }
        (self.progress)("check: system image");
        check_image(&self.payload, &self.update_key)
    }

    pub fn install(&mut self, p: &Plan) -> Result<(), InstallError> {
        let manifest = self.check(p)?;
        let id = DiskId::parse(&secret::uuid()?).ok_or_else(|| refused("no disk id"))?;
        let result = self.write(p, &manifest, &id);
        let ends: [(&'static str, &[&str]); 3] = [
            ("umount", &["-q", "/run/sv-install/data"]),
            ("cryptsetup", &["close", "sv-data"]),
            ("umount", &["-q", "/run/sv-install/esp"]),
        ];
        for (program, args) in ends {
            let e = self.runner.run(program, args, None);
            if result.is_ok() {
                e?;
            }
        }
        nix::unistd::sync();
        result
    }

    fn write(&mut self, p: &Plan, manifest: &Manifest, id: &DiskId) -> Result<(), InstallError> {
        let r = self.runner;
        let disk = p.disk.path();
        (self.progress)(&format!("disk: erasing {disk}"));
        r.run("wipefs", &["--all", "--force", &disk], None)?;
        r.run(
            "sfdisk",
            &[
                "--wipe",
                "always",
                "--wipe-partitions",
                "always",
                "--label",
                "gpt",
                &disk,
            ],
            Some(table(id).as_bytes()),
        )?;
        r.run("udevadm", &["settle", "--timeout=30"], None)?;

        (self.progress)("system: writing the image");
        self.copy(manifest, Part::Root, Path::new(&id.device(ROOT_A)), false)?;
        r.run("blockdev", &["--flushbufs", &id.device(ROOT_A)], None)?;
        let root = manifest
            .files
            .iter()
            .find(|f| f.part == Part::Root)
            .ok_or_else(|| refused("no system image"))?;
        bundle::copy_checked(&mut File::open(id.device(ROOT_A))?, &mut io::sink(), root)?;

        (self.progress)("boot: writing the start files");
        let fs_id = secret::hex(&secret::random::<4>()?).to_ascii_uppercase();
        r.run(
            "mkfs.vfat",
            &["-F", "32", "-i", &fs_id, "-n", "SVBOOT", &id.device(ESP)],
            None,
        )?;
        let esp = format!("{WORK}/esp");
        fs::create_dir_all(&esp)?;
        r.run(
            "mount",
            &["-t", "vfat", "-o", "umask=0077", &id.device(ESP), &esp],
            None,
        )?;
        let esp = PathBuf::from(esp);
        let policy = self.boot_files(
            p,
            manifest,
            id,
            &esp,
            &format!("{}-{}", &fs_id[..4], &fs_id[4..]),
        )?;
        let boot_dir = format!("--boot-directory={}", esp.display());
        r.run(
            "grub-install",
            &[
                "--target=i386-pc",
                &boot_dir,
                "--no-floppy",
                "--modules=part_gpt fat search_fs_uuid loadenv",
                &disk,
            ],
            None,
        )?;

        (self.progress)("data: making the encrypted partition");
        self.data(p, id, &policy)?;
        // Last: from here on the same setup file is refused for this disk.
        if let Some(s) = &p.source {
            fs::write(esp.join("sv/installed-by"), s)?;
        }
        Ok(())
    }

    fn copy(&self, m: &Manifest, part: Part, to: &Path, create: bool) -> Result<(), InstallError> {
        let e = m
            .files
            .iter()
            .find(|f| f.part == part)
            .ok_or_else(|| refused("the image is not complete"))?;
        let mut out = OpenOptions::new()
            .write(true)
            .create(create)
            .truncate(create)
            .open(to)?;
        bundle::copy_checked(
            &mut File::open(self.payload.join(part.file_name()))?,
            &mut out,
            e,
        )?;
        out.sync_all()?;
        Ok(())
    }

    fn boot_files(
        &self,
        p: &Plan,
        m: &Manifest,
        id: &DiskId,
        esp: &Path,
        fs_uuid: &str,
    ) -> Result<String, InstallError> {
        for d in ["EFI/BOOT", "EFI/debian", "grub", "sv/a", "sv/b"] {
            fs::create_dir_all(esp.join(d))?;
        }
        self.copy(m, Part::Kernel, &esp.join("sv/a/vmlinuz"), true)?;
        self.copy(m, Part::Initrd, &esp.join("sv/a/initrd.img"), true)?;
        for (from, to) in [
            ("/usr/lib/shim/shimx64.efi.signed", "BOOTX64.EFI"),
            (
                "/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed",
                "grubx64.efi",
            ),
            ("/usr/lib/shim/mmx64.efi.signed", "mmx64.efi"),
        ] {
            fs::copy(from, esp.join("EFI/BOOT").join(to))
                .map_err(|e| io::Error::other(format!("{from}: {e}")))?;
        }
        let machine = secret::hex(&secret::random::<16>()?);
        let cfg = slots::grub_cfg(id, fs_uuid, &machine, p.serial_console);
        for f in ["EFI/debian/grub.cfg", "grub/grub.cfg"] {
            fs::write(esp.join(f), &cfg)?;
        }
        let env = GrubEnv::first(Slot::A)
            .render()
            .ok_or_else(|| refused("boot settings"))?;
        fs::write(esp.join("sv/grubenv"), env)?;
        let line = slots::cmdline(id, &machine, p.serial_console, Slot::A);
        Ok(measure::first_policy(esp, &line)?)
    }

    /// `policy`: what the TPM asks for before it gives the key.
    fn data(&mut self, p: &Plan, id: &DiskId, policy: &str) -> Result<(), InstallError> {
        let r = self.runner;
        let device = id.device(DATA);
        let key = Zeroizing::new(secret::random::<KEY_BYTES>()?);
        // The key has 512 random bits: a slow key derivation would add nothing.
        let format = [
            "luksFormat",
            "--batch-mode",
            "--type",
            "luks2",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "512",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
            "--key-file",
            "-",
            &device,
        ];
        r.run("cryptsetup", &format, Some(&key[..]))?;
        r.run(
            "cryptsetup",
            &[
                "open",
                "--type",
                "luks2",
                "--key-file",
                "-",
                &device,
                "sv-data",
            ],
            Some(&key[..]),
        )?;
        let mut key_part = OpenOptions::new().write(true).open(id.device(KEY))?;
        if let Some(recovery) = &p.recovery_key {
            (self.progress)("data: binding to the TPM");
            let first = PathBuf::from(format!("{WORK}/first-key"));
            store::write_bytes(&first, &key[..], 0o600)?;
            let path = first.display().to_string();
            let add = [
                "luksAddKey",
                "--batch-mode",
                "--pbkdf",
                "argon2id",
                "--key-file",
                &path,
                &device,
                "-",
            ];
            let added = r.run("cryptsetup", &add, Some(recovery.expose().as_bytes()));
            fs::remove_file(&first)?;
            added?;
            let recovery = recovery.expose().as_bytes();
            bind_tpm(r, &device, Some(recovery), policy, Entries::Add).map_err(refused)?;
            r.run(
                "cryptsetup",
                &["luksRemoveKey", "--batch-mode", "--key-file", "-", &device],
                Some(&key[..]),
            )?;
            key_part.write_all(&[0u8; 8 + KEY_BYTES])?;
        } else {
            (self.progress)(
                "! no TPM in use: the key of the data partition lies on the same disk. Whoever copies the whole disk can open the partition; the secrets in it stay protected by the seal of the vault.",
            );
            let content = Zeroizing::new([&KEY_MAGIC[..], &key[..]].concat());
            key_part.write_all(&content)?;
        }
        key_part.sync_all()?;
        r.run(
            "mkfs.ext4",
            &["-q", "-F", "-L", "sv-data", "/dev/mapper/sv-data"],
            None,
        )?;
        let data = format!("{WORK}/data");
        fs::create_dir_all(&data)?;
        r.run("mount", &["-t", "ext4", "/dev/mapper/sv-data", &data], None)?;
        write_state(p, Path::new(&data), true)?;
        Ok(())
    }
}

/// First content of the data partition.
pub fn write_state(p: &Plan, data: &Path, owners: bool) -> io::Result<()> {
    for (dir, mode, owner) in [
        ("sysd", 0o700, 0),
        ("vault", 0o700, UID_VAULT),
        ("updates", 0o700, UID_VAULT),
    ] {
        let d = data.join(dir);
        fs::create_dir_all(&d)?;
        fs::set_permissions(&d, fs::Permissions::from_mode(mode))?;
        if owners {
            std::os::unix::fs::chown(&d, Some(owner), Some(owner))?;
        }
    }
    let s = data.join("sysd");
    store::write_json(&s.join("config.json"), &p.config)?;
    store::write_json(&s.join("config.prev.json"), &p.config)?;
    store::write_json(&s.join("console.json"), &p.password_hash)?;
    store::write_json(&s.join("language.json"), &p.language)
}

fn table(id: &DiskId) -> String {
    const LINUX: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
    let rows = [
        (
            BIOS,
            "size=1MiB, ",
            "21686148-6449-6E6F-744E-656564454649",
            "sv-bios",
        ),
        (
            ESP,
            "size=1GiB, ",
            "C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
            "sv-boot",
        ),
        (ROOT_A, "size=2GiB, ", LINUX, "sv-root-a"),
        (ROOT_B, "size=2GiB, ", LINUX, "sv-root-b"),
        (KEY, "size=1MiB, ", LINUX, "sv-key"),
        (DATA, "", "CA7D7CCB-63ED-4C53-861C-1742536059CC", "sv-data"),
    ];
    let mut t = format!("label: gpt\nlabel-id: {}\n", id.as_str());
    for (n, size, kind, name) in rows {
        t.push_str(&format!(
            "{size}type={kind}, uuid={}, name=\"{name}\"\n",
            id.partuuid(n)
        ));
    }
    t
}

#[cfg(test)]
#[path = "install_tests.rs"]
mod tests;
