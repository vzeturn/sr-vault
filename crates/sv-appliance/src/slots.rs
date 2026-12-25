//! A/B slots: partition names, GRUB environment block and GRUB configuration.
//!
//! `slot` is the confirmed slot. `try` asks GRUB to start the other slot once: GRUB clears it before it starts the kernel, so a
//! crash, a hang with a reset, or a power cut always ends in the confirmed slot.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Slot {
    A,
    B,
}
impl Slot {
    pub fn letter(self) -> &'static str {
        match self {
            Slot::A => "a",
            Slot::B => "b",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "a" => Some(Slot::A),
            "b" => Some(Slot::B),
            _ => None,
        }
    }
    pub fn other(self) -> Self {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }
    pub fn partition(self) -> u8 {
        match self {
            Slot::A => ROOT_A,
            Slot::B => ROOT_B,
        }
    }
}

pub const BIOS: u8 = 1;
pub const ESP: u8 = 2;
pub const ROOT_A: u8 = 3;
pub const ROOT_B: u8 = 4;
pub const KEY: u8 = 5;
pub const DATA: u8 = 6;

/// Partition UUIDs share one random base and end with the partition number, so a second disk is never mistaken for ours.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskId(String);

impl DiskId {
    /// Text of a UUID; the last digit is not used.
    pub fn parse(s: &str) -> Option<Self> {
        let ok = s.len() == 36
            && s.bytes().enumerate().all(|(i, c)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    c == b'-'
                } else {
                    c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
                }
            });
        ok.then(|| Self(format!("{}0", &s[..35])))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn partuuid(&self, n: u8) -> String {
        format!("{}{:x}", &self.0[..35], n & 15)
    }
    pub fn device(&self, n: u8) -> String {
        format!("/dev/disk/by-partuuid/{}", self.partuuid(n))
    }
}

/// The parts of the kernel command line that belong to us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Boot {
    pub id: DiskId,
    pub slot: Slot,
}
impl Boot {
    pub fn from_cmdline(line: &str) -> Option<Self> {
        let get = |k: &str| {
            line.split_ascii_whitespace()
                .find_map(|w| w.strip_prefix(k))
        };
        Some(Self {
            id: DiskId::parse(get("sv.id=")?)?,
            slot: Slot::parse(get("sv.slot=")?)?,
        })
    }
}

const ENV_SIZE: usize = 1024;
const ENV_HEAD: &str = "# GRUB Environment Block\n";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GrubEnv(BTreeMap<String, String>);

impl GrubEnv {
    pub fn parse(data: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(data).ok()?;
        if data.len() != ENV_SIZE || !text.starts_with(ENV_HEAD) {
            return None;
        }
        let pairs = text
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| l.split_once('='));
        Some(Self(
            pairs.map(|(k, v)| (k.to_owned(), v.to_owned())).collect(),
        ))
    }
    /// The used part stays within the first 512 bytes: one sector, so writing it in place is all or nothing.
    pub fn render(&self) -> Option<Vec<u8>> {
        let mut t = String::from(ENV_HEAD);
        for (k, v) in &self.0 {
            let _ = writeln!(t, "{k}={v}");
        }
        if t.len() > 512 {
            return None;
        }
        let mut b = t.into_bytes();
        b.resize(ENV_SIZE, b'#');
        Some(b)
    }
    fn get(&self, k: &str) -> Option<Slot> {
        Slot::parse(self.0.get(k)?)
    }
    pub fn slot(&self) -> Option<Slot> {
        self.get("slot")
    }
    pub fn trial(&self) -> Option<Slot> {
        self.get("try")
    }
    pub fn other_usable(&self) -> bool {
        self.0.get("other").is_some_and(|v| v == "1")
    }
    pub fn first(slot: Slot) -> Self {
        let mut e = Self::default();
        e.set_slot(slot, false);
        e
    }
    /// `slot` is confirmed. `other`: the other slot holds a system that worked before.
    pub fn set_slot(&mut self, slot: Slot, other: bool) {
        self.0.insert("slot".into(), slot.letter().into());
        self.0.insert("try".into(), String::new());
        self.0
            .insert("other".into(), if other { "1" } else { "0" }.into());
    }
    pub fn set_trial(&mut self, slot: Slot) {
        self.0.insert("try".into(), slot.letter().into());
    }
    /// The other slot is about to be overwritten.
    pub fn forget_other(&mut self) {
        self.0.insert("other".into(), "0".into());
        self.0.insert("try".into(), String::new());
    }
}

/// `import_credentials=no`: the hypervisor must not be able to add units or passwords through SMBIOS or fw_cfg.
pub const HARDENING: &str = "systemd.import_credentials=no init_on_alloc=1 slab_nomerge page_alloc.shuffle=1 randomize_kstack_offset=on vsyscall=none debugfs=off";

/// What GRUB gives to the kernel. `slot` is a letter or the GRUB variable that holds it.
fn arguments(id: &DiskId, machine_id: &str, serial: bool, slot: &str) -> String {
    let console = if serial {
        "console=ttyS0,115200n8 console=tty0 sv.serial=1"
    } else {
        "console=tty0"
    };
    // panic=30 also turns off the rescue shell of the initramfs. The root file system is opened by the script sv-root in the initramfs,
    // which finds the partition through sv.id and sv.slot; without that initramfs there is nothing to start.
    format!(
        "root=/dev/mapper/sv-root rootfstype=squashfs ro {console} quiet loglevel=4 panic=30 systemd.gpt_auto=0 systemd.show_status=0 systemd.machine_id={machine_id} sv.id={id} sv.slot={slot} {HARDENING}",
        id = id.as_str(),
    )
}

/// The whole command line as the kernel sees and measures it.
pub fn cmdline(id: &DiskId, machine_id: &str, serial: bool, slot: Slot) -> String {
    let s = slot.letter();
    format!(
        "BOOT_IMAGE=/sv/{s}/vmlinuz {}",
        arguments(id, machine_id, serial, s)
    )
}

/// The command line of a running system, changed to the other slot. None when it does not name the slot `from` exactly once in each place.
pub fn other_cmdline(line: &str, from: Slot, to: Slot) -> Option<String> {
    let mut out = line.to_owned();
    for (before, after) in [("BOOT_IMAGE=/sv/", "/vmlinuz "), (" sv.slot=", " ")] {
        let part = |s: Slot| format!("{before}{}{after}", s.letter());
        if out.matches(before).count() != 1 || !out.contains(&part(from)) {
            return None;
        }
        out = out.replace(&part(from), &part(to));
    }
    Some(out)
}

/// /EFI/debian/grub.cfg and /grub/grub.cfg on the EFI partition. `fs_uuid` looks like ABCD-1234.
///
/// The TPM holds the hash of this file, so it is written once by the installation and is the same for both slots. Everything that changes
/// is in grubenv, which is read unmeasured (`-s`): only three names are taken from it, and they can only choose between the two slots.
pub fn grub_cfg(id: &DiskId, fs_uuid: &str, machine_id: &str, serial: bool) -> String {
    let args = arguments(id, machine_id, serial, "$boot");
    let entry = |title: &str, extra: &str| {
        format!(
            "menuentry \"{title}\" --unrestricted {{\n{extra}\tlinux /sv/$boot/vmlinuz {args}\n\tinitrd /sv/$boot/initrd.img\n}}\n"
        )
    };
    let swap = "\tif [ \"$boot\" = \"a\" ]; then\n\t\tset boot=b\n\telse\n\t\tset boot=a\n\tfi\n";
    let mut o = String::from("# Written by sv-installer. Slots are chosen through /sv/grubenv.\n");
    if serial {
        o.push_str("serial --unit=0 --speed=115200\nterminal_input console serial\nterminal_output console serial\n");
    }
    // A user that does not exist: entries start freely, but nobody can edit them or get the GRUB prompt.
    o.push_str("set superusers=\"locked\"\nexport superusers\n");
    let _ = write!(
        o,
        "search --no-floppy --fs-uuid --set=root {fs_uuid}\nset slot=a\nset try=\nset other=0\nload_env -s -f /sv/grubenv slot try other\n\
         if [ \"$slot\" != \"b\" ]; then set slot=a; fi\nset boot=$slot\n\
         if [ \"$try\" = \"a\" -o \"$try\" = \"b\" ]; then\n\tset want=$try\n\tset try=\n\tif save_env -f /sv/grubenv try; then set boot=$want; fi\nfi\n\
         set default=0\nset timeout=3\n"
    );
    o.push_str(&entry("SR Vault", ""));
    let _ = writeln!(
        o,
        "if [ \"$other\" = \"1\" ]; then\n{}fi",
        entry("SR Vault (previous version, for this start only)", swap)
    );
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "0123abcd-1111-4222-8333-44445555666f";

    #[test]
    fn ids_and_cmdline() {
        let id = DiskId::parse(ID).unwrap();
        assert_eq!(id.partuuid(ROOT_B), "0123abcd-1111-4222-8333-444455556664");
        assert!(DiskId::parse("0123abcd-1111-4222-8333-44445555666").is_none());
        assert!(DiskId::parse("../3abcd-1111-4222-8333-44445555666f").is_none());
        let b = Boot::from_cmdline(&format!("quiet sv.id={ID} sv.slot=b")).unwrap();
        assert_eq!((b.slot, b.id), (Slot::B, id));
        assert!(
            Boot::from_cmdline("sv.slot=b").is_none()
                && Boot::from_cmdline(&format!("sv.id={ID} sv.slot=c")).is_none()
        );
    }

    #[test]
    fn env_round_trip_and_damage() {
        let mut e = GrubEnv::first(Slot::A);
        e.0.insert("later".into(), "x".into());
        e.set_trial(Slot::B);
        let b = e.render().unwrap();
        assert_eq!(b.len(), 1024);
        assert_eq!(GrubEnv::parse(&b).unwrap(), e);
        assert_eq!(
            (e.slot(), e.trial(), e.other_usable()),
            (Some(Slot::A), Some(Slot::B), false)
        );
        e.set_slot(Slot::B, true);
        assert_eq!(
            (e.slot(), e.trial(), e.other_usable()),
            (Some(Slot::B), None, true)
        );
        assert!(GrubEnv::parse(&b[..1000]).is_none() && GrubEnv::parse(&[b'x'; 1024]).is_none());
        e.0.insert("big".into(), "y".repeat(600));
        assert!(e.render().is_none());
    }

    #[test]
    fn the_command_line_is_the_one_of_grub_and_can_change_the_slot() {
        let id = DiskId::parse(ID).unwrap();
        let machine = "0".repeat(32);
        for serial in [true, false] {
            let line = |s| cmdline(&id, &machine, serial, s);
            let config = grub_cfg(&id, "ABCD-1234", &machine, serial);
            for s in [Slot::A, Slot::B] {
                let from_grub = config
                    .lines()
                    .filter_map(|l| l.strip_prefix("\tlinux "))
                    .map(|l| format!("BOOT_IMAGE={}", l.replace("$boot", s.letter())));
                assert!(from_grub.clone().count() == 2 && from_grub.clone().all(|l| l == line(s)));
                assert_eq!(
                    other_cmdline(&line(s), s, s.other()).unwrap(),
                    line(s.other())
                );
                assert!(other_cmdline(&line(s), s.other(), s).is_none());
            }
        }
        let l = cmdline(&id, &machine, true, Slot::A);
        assert!(other_cmdline(&format!("{l} sv.slot=a x"), Slot::A, Slot::B).is_none());
        assert!(other_cmdline("quiet", Slot::A, Slot::B).is_none());
    }

    #[test]
    fn grub_config() {
        let t = grub_cfg(
            &DiskId::parse(ID).unwrap(),
            "ABCD-1234",
            &"0".repeat(32),
            true,
        );
        assert!(t.contains("root=/dev/mapper/sv-root ") && !t.contains("$part"));
        // Only these names come from the unmeasured file.
        assert!(t.contains("load_env -s -f /sv/grubenv slot try other\n"));
        assert_eq!(t.matches("load_env").count(), 1);
        assert!(
            t.contains("sv.id=0123abcd-1111-4222-8333-444455556660")
                && t.contains("superusers")
                && t.contains("sv.serial=1")
                && t.contains("systemd.import_credentials=no")
        );
        assert_eq!(
            t.matches("--unrestricted").count(),
            t.matches("menuentry").count()
        );
        assert!(t.find("save_env").unwrap() < t.find("menuentry").unwrap());
        assert_eq!(t.matches('{').count(), t.matches('}').count());
    }
}
