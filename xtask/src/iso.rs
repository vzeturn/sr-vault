//! Puts the image on an ISO that starts under UEFI (Secure Boot through the Debian signed shim) and BIOS, from CD or USB.
use crate::image::{Builder, Image, Server};
use crate::rootfs::EPOCH;
use crate::{Res, root, say, sign::Key, version};
use aws_lc_rs::digest::{SHA256, digest};
use std::fs;
use std::path::PathBuf;

const GRUB: &str = r#"set superusers="locked"
export superusers
set default=0
set timeout=5
insmod all_video
menuentry "SR Vault - cai dat / install" --unrestricted {
	linux /live/vmlinuz boot=live components=none noeject sv.mode=install console=tty0 quiet loglevel=4 panic=30 systemd.show_status=0 systemd.gpt_auto=0 systemd.import_credentials=no
	initrd /live/initrd.img
}
menuentry "SR Vault - install over serial port COM1" --unrestricted {
	linux /live/vmlinuz boot=live components=none noeject sv.mode=install-serial console=ttyS0,115200n8 console=tty0 quiet loglevel=4 panic=30 systemd.show_status=0 systemd.gpt_auto=0 systemd.import_credentials=no
	initrd /live/initrd.img
}
"#;
/// The signed GRUB reads /EFI/debian/grub.cfg from the device it was started from. From a CD that is the ISO itself, from a USB stick the
/// small EFI image. The same file is on both and goes on with the menu on the ISO.
const EFI_GRUB: &str = "search --no-floppy --set=root --file /live/manifest.sig\nset prefix=($root)/boot/grub\nconfigfile ($root)/boot/grub/grub.cfg\n";
const BIOS_MODULES: &[&str] = &[
    "biosdisk",
    "iso9660",
    "part_msdos",
    "part_gpt",
    "normal",
    "configfile",
    "linux",
    "search",
    "search_fs_file",
    "test",
    "echo",
    "all_video",
    "ls",
    "minicmd",
    "loadenv",
];

fn dist() -> Res<PathBuf> {
    let d = root().join("dist");
    fs::create_dir_all(&d)?;
    Ok(d)
}

pub fn build() -> Res<()> {
    let v = version()?;
    let b = Builder::new()?;
    let image = b.image(&v, Server::Real)?;
    let iso = make(&b, &image)?;
    let bom = format!("sr-vault-{v}-amd64.cdx.json");
    fs::copy(image.dir.join("sbom.cdx.json"), dist()?.join(&bom))?;
    sums(&b.key)?;
    say(&format!("done: {}", iso.display()));
    Ok(())
}

pub fn update_bundle() -> Res<()> {
    let v = version()?;
    let b = Builder::new()?;
    let to = dist()?.join(format!("sr-vault-{v}.svu"));
    b.image(&v, Server::Real)?.write_bundle(&to)?;
    sums(&b.key)?;
    say(&format!("done: {}", to.display()));
    Ok(())
}

/// Assembles the ISO in the build container, which still holds the files of this image.
pub fn make(b: &Builder, image: &Image) -> Res<PathBuf> {
    say("assembling the ISO");
    let c = &b.box_;
    let work = root().join("build");
    c.run(&["rm", "-rf", "/w/iso", "/w/efi.img"])?;
    c.run(&[
        "mkdir",
        "-p",
        "/w/iso/live",
        "/w/iso/boot/grub",
        "/w/iso/EFI/debian",
    ])?;
    for part in sv_appliance::bundle::ORDER {
        // Saves two copies of large files between the machines. The hashes prove that this is still the same image.
        c.run(&[
            "cp",
            &format!("/w/image/{}", part.file_name()),
            "/w/iso/live/",
        ])?;
    }
    for f in ["manifest.json", "manifest.sig", "sbom.cdx.json"] {
        c.copy_in(&image.dir.join(f), &format!("/w/iso/live/{f}"))?;
    }
    let m: sv_appliance::bundle::Manifest =
        serde_json::from_slice(&fs::read(image.dir.join("manifest.json"))?)?;
    for e in &m.files {
        let sum = c.output(&["sha256sum", &format!("/w/iso/live/{}", e.part.file_name())])?;
        if !sum.starts_with(&e.sha256) {
            return Err(format!("{} on the ISO is not the signed one", e.part.file_name()).into());
        }
    }
    for (name, text, to) in [
        ("iso-grub.cfg", GRUB, "/w/iso/boot/grub/grub.cfg"),
        ("efi-grub.cfg", EFI_GRUB, "/w/efi-grub.cfg"),
        ("efi-grub.cfg", EFI_GRUB, "/w/iso/EFI/debian/grub.cfg"),
    ] {
        fs::write(work.join(name), text)?;
        c.copy_in(&work.join(name), to)?;
    }
    let env = [("SOURCE_DATE_EPOCH", EPOCH)];
    let lib = "/usr/lib/grub/i386-pc";
    let mut a = vec![
        "grub-mkimage",
        "-O",
        "i386-pc-eltorito",
        "-d",
        lib,
        "-p",
        "/boot/grub",
        "-o",
        "/w/iso/boot/grub/eltorito.img",
    ];
    a.extend(BIOS_MODULES);
    c.quiet(&env, &a)?;

    c.quiet(
        &env,
        &[
            "mkfs.vfat",
            "-C",
            "--invariant",
            "-n",
            "SVEFI",
            "/w/efi.img",
            "8192",
        ],
    )?;
    c.quiet(
        &env,
        &[
            "mmd",
            "-i",
            "/w/efi.img",
            "::/EFI",
            "::/EFI/BOOT",
            "::/EFI/debian",
        ],
    )?;
    for (from, to) in [
        (
            "/w/rootfs/usr/lib/shim/shimx64.efi.signed",
            "::/EFI/BOOT/BOOTX64.EFI",
        ),
        (
            "/w/rootfs/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed",
            "::/EFI/BOOT/grubx64.efi",
        ),
        (
            "/w/rootfs/usr/lib/shim/mmx64.efi.signed",
            "::/EFI/BOOT/mmx64.efi",
        ),
        ("/w/efi-grub.cfg", "::/EFI/debian/grub.cfg"),
    ] {
        c.quiet(&env, &["mcopy", "-i", "/w/efi.img", "-m", from, to])?;
    }
    c.run(&["chown", "-R", "0:0", "/w/iso"])?;
    c.run(&[
        "find",
        "/w/iso",
        "/w/efi.img",
        "-exec",
        "touch",
        "-h",
        "-d",
        &format!("@{EPOCH}"),
        "{}",
        "+",
    ])?;
    let hybrid = format!("{lib}/boot_hybrid.img");
    c.quiet(
        &env,
        &[
            "xorriso",
            "-as",
            "mkisofs",
            "-quiet",
            "-r",
            "-J",
            "-V",
            "SRVAULT",
            "-o",
            "/w/out.iso",
            "--grub2-mbr",
            &hybrid,
            "-partition_offset",
            "16",
            "--mbr-force-bootable",
            "-append_partition",
            "2",
            "0xef",
            "/w/efi.img",
            "-appended_part_as_gpt",
            "-c",
            "/boot/boot.cat",
            "-b",
            "/boot/grub/eltorito.img",
            "-no-emul-boot",
            "-boot-load-size",
            "4",
            "-boot-info-table",
            "--grub2-boot-info",
            "-eltorito-alt-boot",
            "-e",
            "--interval:appended_partition_2:all::",
            "-no-emul-boot",
            "/w/iso",
        ],
    )?;
    let to = dist()?.join(format!("sr-vault-{}-amd64.iso", image.version));
    c.copy_out("/w/out.iso", &to)?;
    Ok(to)
}

/// SHA256SUMS over everything in dist, its Ed25519 signature and the public key.
fn sums(key: &Key) -> Res<()> {
    let d = dist()?;
    let mut lines = Vec::new();
    for e in fs::read_dir(&d)? {
        let p = e?.path();
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("file name")?
            .to_owned();
        if name.starts_with("sr-vault-") && p.is_file() {
            lines.push(format!("{}  {name}\n", hash(&p)?));
        }
    }
    lines.sort_by(|a, b| a[64..].cmp(&b[64..]));
    let text = lines.concat();
    fs::write(d.join("SHA256SUMS"), &text)?;
    fs::write(d.join("SHA256SUMS.sig"), key.sign(text.as_bytes()))?;
    fs::write(d.join("release-key.der"), key.public_der())?;
    Ok(())
}

pub fn hash(p: &std::path::Path) -> Res<String> {
    let e =
        sv_appliance::bundle::entry_of(sv_appliance::bundle::Part::Root, &mut fs::File::open(p)?)?;
    debug_assert_eq!(e.sha256.len(), digest(&SHA256, b"").as_ref().len() * 2);
    Ok(e.sha256)
}
