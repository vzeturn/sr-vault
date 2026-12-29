//! What goes into the root file system, and what is taken out again.

/// Day of the Debian package snapshot. Change it to take over security updates; it is the only thing that fixes package versions.
pub const SNAPSHOT: &str = "20261224T000000Z";
/// Same moment in seconds: time stamp of all files in the image.
pub const EPOCH: &str = "1798070400";
/// Rust on Debian 13, so that the programs are linked against the C library that is in the image.
pub const BUILDER: &str =
    "rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f";
pub const TOOLCHAIN: &str = "1.100.1";

pub fn sources() -> Vec<String> {
    [("debian", "trixie"), ("debian", "trixie-updates"), ("debian-security", "trixie-security")]
        .iter()
        .map(|(archive, suite)| format!("deb [check-valid-until=no] http://snapshot.debian.org/archive/{archive}/{SNAPSHOT} {suite} main"))
        .collect()
}

pub const TOOLS: &[&str] = &[
    "mmdebstrap",
    "squashfs-tools",
    "xorriso",
    "mtools",
    "dosfstools",
    "grub-common",
    "grub-pc-bin",
    "cryptsetup-bin",
    "cmake",
    "clang",
    "pkg-config",
    "zstd",
];

/// Installed with their dependencies, without recommended packages.
pub const PACKAGES: &[&str] = &[
    "systemd",
    "systemd-sysv",
    "systemd-timesyncd",
    "systemd-cryptsetup",
    "udev",
    "linux-image-amd64",
    "initramfs-tools",
    "live-boot",
    "live-boot-initramfs-tools",
    "zstd",
    "cryptsetup-bin",
    "libtss2-esys-3.0.2-0t64",
    "libtss2-mu-4.0.1-0t64",
    "libtss2-rc0t64",
    "libtss2-tcti-device0t64",
    "fdisk",
    "dosfstools",
    "e2fsprogs",
    "grub2-common",
    "grub-pc-bin",
    "iproute2",
    "nftables",
    "iputils-arping",
    "kbd",
    "tzdata",
    // hwclock
    "util-linux-extra",
];

/// Only single files are taken from these: installing them would bring debconf, dbus or keyboard programs.
pub const UNPACKED: &[(&str, &[(&str, &str)])] = &[
    (
        "shim-signed",
        &[(
            "usr/lib/shim/shimx64.efi.signed",
            "usr/lib/shim/shimx64.efi.signed",
        )],
    ),
    (
        "shim-helpers-amd64-signed",
        &[(
            "usr/lib/shim/mmx64.efi.signed",
            "usr/lib/shim/mmx64.efi.signed",
        )],
    ),
    (
        "grub-efi-amd64-signed",
        &[(
            "usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed",
            "usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed",
        )],
    ),
    // The only 16 line font family of Debian with all letters of Vietnamese and the frame lines.
    (
        "console-setup-linux",
        &[(
            "usr/share/consolefonts/Vietnamese-Fixed16.psf.gz",
            "usr/lib/sv/console.psf.gz",
        )],
    ),
    // Copyright of the font. The package of the font only has a link to this folder.
    (
        "keyboard-configuration",
        &[(
            "usr/share/doc/keyboard-configuration/copyright.fonts.gz",
            "usr/share/doc/console-setup-linux/copyright.fonts.gz",
        )],
    ),
];

/// Kernel modules that a virtual machine without screen sound, radio or cameras never needs.
pub const MODULES_OUT: &[&str] = &[
    "sound",
    "net/bluetooth",
    "net/wireless",
    "net/mac80211",
    "net/nfc",
    "net/sctp",
    "net/dccp",
    "net/tipc",
    "net/rds",
    "net/can",
    "net/ax25",
    "net/batman-adv",
    "drivers/bluetooth",
    "drivers/media",
    "drivers/net/wireless",
    "drivers/net/can",
    "drivers/net/usb",
    "drivers/nfc",
    "drivers/infiniband",
    "drivers/staging",
    "drivers/iio",
    "drivers/isdn",
    "drivers/firewire",
    "drivers/thunderbolt",
    "drivers/pcmcia",
    "drivers/gpu/drm/amd",
    "drivers/gpu/drm/i915",
    "drivers/gpu/drm/xe",
    "drivers/gpu/drm/nouveau",
    "drivers/gpu/drm/radeon",
    "drivers/input/joystick",
    "drivers/input/tablet",
    "drivers/input/touchscreen",
];

/// Units that would give a shell, a login or an unwanted restart.
pub const MASKED: &[&str] = &[
    "getty@.service",
    "serial-getty@.service",
    "console-getty.service",
    "container-getty@.service",
    "autovt@.service",
    "getty.target",
    "rescue.service",
    "rescue.target",
    "emergency.service",
    "emergency.target",
    "debug-shell.service",
    "ctrl-alt-del.target",
    "systemd-firstboot.service",
    "systemd-logind.service",
    "systemd-networkd-wait-online.service",
    "systemd-ask-password-wall.service",
    "systemd-ask-password-console.service",
    "systemd-ask-password-wall.path",
    "systemd-ask-password-console.path",
];

/// Removed after the packages are set up. The copyright files stay, the licences ask for that.
pub const REMOVED: &[&str] = &[
    "boot",
    "etc/apt",
    "etc/dpkg",
    "etc/initramfs-tools",
    "etc/kernel",
    "etc/cron.d",
    "etc/cron.daily",
    "root/.bashrc",
    "root/.profile",
    "usr/bin/apt",
    "usr/bin/bash",
    "usr/bin/chsh",
    "usr/bin/chfn",
    "usr/bin/dpkg",
    "usr/bin/dpkg-deb",
    "usr/bin/dpkg-divert",
    "usr/bin/dpkg-query",
    "usr/bin/dpkg-split",
    "usr/bin/dpkg-statoverride",
    "usr/bin/dpkg-trigger",
    "usr/bin/dpkg-maintscript-helper",
    "usr/bin/dpkg-realpath",
    "usr/bin/perl",
    "usr/bin/su",
    "usr/bin/systemd-run",
    "usr/sbin/dpkg-preconfigure",
    "usr/sbin/dpkg-reconfigure",
    "usr/lib/apt",
    "usr/lib/dpkg",
    "usr/lib/live",
    "usr/lib/initramfs-tools",
    "usr/lib/x86_64-linux-gnu/perl-base",
    "usr/share/bash-completion",
    "usr/share/debconf",
    "usr/share/dpkg",
    "usr/share/info",
    "usr/share/initramfs-tools",
    "usr/share/lintian",
    "usr/share/locale",
    "usr/share/man",
    "usr/share/perl5",
    "usr/share/zsh",
    "var/lib/dpkg",
    "var/lib/apt",
    "var/cache",
    "var/log",
];

/// Virtual hardware that a start needs: in the initramfs or in the kernel itself. Hyper-V, VMware (all disk controllers, network cards
/// and CD drives it offers), KVM and Proxmox.
pub const BOOT_DRIVERS: &[&str] = &[
    "hv_vmbus",
    "hv_storvsc",
    "hv_netvsc",
    "hyperv_keyboard",
    "vmw_pvscsi",
    "mptspi",
    "mptsas",
    "vmxnet3",
    "e1000",
    "e1000e",
    "virtio_pci",
    "virtio_blk",
    "virtio_scsi",
    "virtio_net",
    "ata_piix",
    "ahci",
    "nvme",
    "sd_mod",
    "sr_mod",
    "tpm_tis",
    "tpm_crb",
    "dm_mod",
    "dm_verity",
    "squashfs",
    "overlay",
    "loop",
    "vfat",
    "isofs",
    "softdog",
];
/// Needed after the start only: the screens of the same machines, the time of the host.
pub const SYSTEM_DRIVERS: &[&str] = &["vmwgfx", "hyperv_drm", "virtio_gpu", "hv_utils"];

/// Drivers that are neither a file in `files` nor part of the kernel (`modules.builtin`). Both are lists of paths, one in a line.
pub fn missing_drivers(wanted: &[&str], files: &str, builtin: &str) -> Vec<String> {
    let there: std::collections::HashSet<String> = files
        .lines()
        .chain(builtin.lines())
        .filter_map(|l| {
            let (name, end) = l.trim().rsplit('/').next()?.split_once(".ko")?;
            (end.is_empty() || end.starts_with('.')).then(|| name.replace('-', "_"))
        })
        .collect();
    wanted
        .iter()
        .filter(|w| !there.contains(**w))
        .map(ToString::to_string)
        .collect()
}

/// Must not exist in the finished image.
pub const FORBIDDEN: &[&str] = &[
    "usr/sbin/sshd",
    "usr/bin/ssh",
    "usr/bin/gcc",
    "usr/bin/cc",
    "usr/bin/ld",
    "usr/bin/apt",
    "usr/bin/apt-get",
    "usr/bin/dpkg",
    "usr/bin/perl",
    "usr/bin/python3",
    "usr/bin/bash",
    "usr/bin/su",
    "usr/bin/sudo",
    "usr/bin/curl",
    "usr/bin/wget",
    "usr/bin/dbus-daemon",
];

/// Must exist: a renamed package or path is found at build time, not at the customer.
pub const NEEDED: &[&str] = &[
    "usr/bin/sr-vaultd",
    "usr/bin/sv-console",
    "usr/sbin/sv-sysd",
    "usr/sbin/sv-installer",
    "usr/lib/sv/update.pub",
    "usr/lib/sv/version",
    "usr/lib/sv/closed.nft",
    "usr/lib/sv/console.psf.gz",
    "usr/share/doc/console-setup-linux/copyright.fonts.gz",
    "usr/lib/shim/shimx64.efi.signed",
    "usr/lib/shim/mmx64.efi.signed",
    "usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed",
    "usr/lib/grub/i386-pc/modinfo.sh",
    "usr/lib/systemd/systemd-cryptsetup",
    "usr/lib/systemd/systemd-socket-proxyd",
    "usr/bin/systemd-cryptenroll",
    "usr/sbin/cryptsetup",
    "usr/sbin/sfdisk",
    "usr/sbin/wipefs",
    "usr/sbin/blkid",
    "usr/sbin/blockdev",
    "usr/sbin/mkfs.vfat",
    "usr/sbin/mkfs.ext4",
    "usr/sbin/e2fsck",
    "usr/sbin/grub-install",
    "usr/sbin/nft",
    "usr/sbin/hwclock",
    "usr/bin/arping",
    "usr/bin/setfont",
    "usr/share/zoneinfo/Asia/Ho_Chi_Minh",
    "etc/systemd/system/sr-vaultd.service",
    "etc/systemd/system/data.mount",
    "etc/systemd/system/sv-recover.service",
    "etc/systemd/system/sockets.target.wants/sv-recover.socket",
    "etc/systemd/system/multi-user.target.wants/sv-sysd.service",
    "etc/systemd/system/multi-user.target.wants/sv-console.service",
    "etc/systemd/system/multi-user.target.wants/sv-installer.service",
    "etc/systemd/system/sysinit.target.wants/sv-firewall.service",
];

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn every_source_is_a_fixed_snapshot() {
        let day = SNAPSHOT.trim_end_matches('Z');
        assert_eq!((day.len(), sources().len()), (15, 3));
        assert!(
            sources()
                .iter()
                .all(|s| s.contains(SNAPSHOT) && s.ends_with(" main"))
        );
        assert!(BUILDER.contains("@sha256:") && BUILDER.contains(TOOLCHAIN));
    }

    #[test]
    fn the_boot_does_not_wait_for_the_data_partition() {
        let unit = |n: &str| {
            let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/rootfs/etc/systemd/system/");
            std::fs::read_to_string(format!("{dir}{n}")).unwrap()
        };
        assert!(unit("data.mount").contains("\nDefaultDependencies=no\n"));
        for n in ["data.mount", "sr-vaultd.service"] {
            assert!(!unit(n).contains("\n[Install]"), "{n} is part of the boot");
        }
        // "InaccessiblePaths=-/data" is no dependency.
        for n in [
            "sv-sysd.service",
            "sv-console.service",
            "sv-console-serial.service",
            "sv-firewall.service",
        ] {
            assert!(
                !unit(n)
                    .lines()
                    .any(|l| l.contains("data") && !l.starts_with(['#', 'I'])),
                "{n} waits for /data"
            );
        }
    }

    #[test]
    fn the_way_to_the_recovery_is_for_the_console_alone() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/rootfs/");
        let text = |n: &str| std::fs::read_to_string(format!("{root}{n}")).unwrap();
        let socket = text("etc/systemd/system/sv-recover.socket");
        for line in [
            "ListenStream=/run/sv/recover.sock",
            "SocketUser=sv-console",
            "SocketGroup=sv-console",
            "SocketMode=0600",
        ] {
            assert!(socket.lines().any(|l| l == line), "{line}");
        }
        let service = text("etc/systemd/system/sv-recover.service");
        for line in ["User=sv-vault", "Group=sv-vault", "CapabilityBoundingSet="] {
            assert!(service.lines().any(|l| l == line), "{line}");
        }
        let preset = text("usr/lib/systemd/system-preset/00-sv.preset");
        assert!(preset.contains("\nenable sv-recover.socket\n"));
    }

    /// The helper keeps its events for the audit chain, and the console opens the break-glass account through a file.
    /// Both are empty words when the server never asks for them.
    #[test]
    fn reader_the_server_takes_what_the_helper_offers() {
        fn sources(dir: &std::path::Path, all: &mut String) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    sources(&p, all);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    all.push_str(&std::fs::read_to_string(&p).unwrap());
                }
            }
        }
        let read = |dir: &str| {
            let mut all = String::new();
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
            sources(&root.join(dir), &mut all);
            all
        };
        let (server, appliance) = (
            read("crates/sv-server/src"),
            read("crates/sv-appliance/src"),
        );
        assert!(server.contains("fn "), "the server was not found");
        let mut missing = Vec::new();
        // Login, unlocking, network, update and way back at the console: who tells the audit chain?
        if appliance.contains("Request::Events") && !server.contains("SV_SYSD_SOCKET") {
            missing.push("events of the helper");
        }
        if appliance.contains("Request::BreakGlass") && !server.contains("break-glass.json") {
            missing.push("time limit of the break-glass account");
        }
        assert!(missing.is_empty(), "the server never reads: {missing:?}");
    }

    #[test]
    fn lists_do_not_contradict_each_other() {
        let removed = |p: &str| {
            REMOVED
                .iter()
                .any(|r| p == *r || p.starts_with(&format!("{r}/")))
        };
        for p in NEEDED {
            assert!(!removed(p) && !FORBIDDEN.contains(p), "{p}");
        }
        for (_, files) in UNPACKED {
            for (_, to) in *files {
                assert!(NEEDED.contains(to), "{to} is not checked");
            }
        }
        // Absolute paths would leave the new root.
        assert!(
            REMOVED
                .iter()
                .chain(MODULES_OUT)
                .all(|p| !p.starts_with('/') && !p.contains("..") && !p.is_empty())
        );
    }

    #[test]
    fn a_missing_driver_is_found() {
        let files = "usr/lib/modules/6/kernel/drivers/scsi/vmw_pvscsi.ko.xz\nusr/lib/modules/6/kernel/drivers/md/dm-verity.ko\nusr/lib/modules/6/x/ahci.kobold\nusr/share/nvme";
        let builtin = "kernel/drivers/char/tpm/tpm_crb.ko\n";
        let wanted = [
            "vmw_pvscsi",
            "dm_verity",
            "tpm_crb",
            "vmxnet3",
            "ahci",
            "nvme",
        ];
        assert_eq!(
            missing_drivers(&wanted, files, builtin),
            ["vmxnet3", "ahci", "nvme"]
        );
        assert_eq!(missing_drivers(&wanted, "", "").len(), wanted.len());
    }

    #[test]
    fn every_module_named_for_the_initramfs_is_checked() {
        let list = include_str!("../rootfs/etc/initramfs-tools/modules");
        for m in list
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            assert!(BOOT_DRIVERS.contains(&m), "{m}");
        }
    }

    #[test]
    fn no_way_to_a_shell() {
        for u in [
            "getty@.service",
            "serial-getty@.service",
            "emergency.service",
            "rescue.service",
            "debug-shell.service",
        ] {
            assert!(MASKED.contains(&u), "{u}");
        }
        for p in ["openssh", "gcc", "bash", "dbus", "sudo", "systemd-resolved"] {
            assert!(PACKAGES.iter().all(|x| !x.starts_with(p)), "{p}");
        }
    }
}
