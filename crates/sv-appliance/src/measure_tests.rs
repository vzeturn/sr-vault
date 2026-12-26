use super::*;
use crate::slots::{DiskId, cmdline};

/// Records of a real start from a disk (Debian shim, GRUB 2.12, Linux 6.12 with Secure Boot, OVMF, software TPM), only registers 4 and 9.
const LOG: &[u8] = include_bytes!("testdata/start-from-disk.eventlog");
const FOUR: &str = "cdf384847de0499c4a64adaf53dcb93aaa9b31b1f2198f0b525cc392370b9a7a";
const NINE: &str = "d53083f629f0ee78afce8a12f129f423382a93ad4b461da1fa6fe9f104a8315b";
const LINE: &str = "BOOT_IMAGE=/sv/b/vmlinuz root=/dev/mapper/sv-root ro console=ttyS0,115200n8 console=tty0 quiet sv.slot=b";
const KERNEL_PROGRAM: &str = "f429f66753caf7324a9bfb6a9c3f66f91ce7439f25b6ec3a885fb0424550a501";

fn d(hex: &str) -> Digest {
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}
fn real() -> Files {
    Files {
        config: d("aec9b2f5cbb7674556c6957b984c9c9c01e59d20097115448223702a06deef2f"),
        kernel: d("13ded5fca1b02fa7d147024193ada49840330bbd75383be2559ad0d68a49a04b"),
        initrd: d("5410ee1a820f63701d849e45d848f1bcf86fdd6bcf28fefb64f1ca6e333278b8"),
    }
}

#[test]
fn register_9_of_a_real_start() {
    assert_eq!(pcr9(&real(), LINE), d(NINE));
    assert_eq!(replay(&events_of(LOG, 9).unwrap()), d(NINE));
    let other = |change: fn(&mut Files)| {
        let mut f = real();
        change(&mut f);
        pcr9(&f, LINE)
    };
    // Attack: every single thing that was changed on the disk gives another value.
    for v in [
        other(|f| f.config[0] ^= 1),
        other(|f| f.kernel[0] ^= 1),
        other(|f| f.initrd[0] ^= 1),
        pcr9(&real(), &format!("{LINE} init=/bin/sh")),
        pcr9(&real(), &LINE.replace("quiet", "quiet ")),
    ] {
        assert_ne!(v, d(NINE));
    }
}

#[test]
fn register_4_of_a_real_start_and_the_next_kernel() {
    let e = events_of(LOG, 4).unwrap();
    let (now, old, new) = (d(FOUR), d(KERNEL_PROGRAM), [7; 32]);
    assert_eq!((e.len(), replay(&e)), (5, now));
    let mut expected = e.clone();
    *expected.last_mut().unwrap() = new;
    assert_eq!(next_pcr4(&e, &now, &old, &new), Some(replay(&expected)));
    assert_eq!(next_pcr4(&e, &now, &old, &old), Some(now));
    // Without Secure Boot the kernel is not in this register.
    assert_eq!(
        next_pcr4(&e[..4], &replay(&e[..4]), &old, &new),
        Some(replay(&e[..4]))
    );
    assert_eq!(next_pcr4(&e[..4], &now, &old, &new), None);
}

#[test]
fn a_damaged_log_is_refused_and_never_stops_the_helper() {
    for n in 0..LOG.len() {
        // A cut between two records cannot be seen here; the comparison with the register finds it.
        if let Some(e) = events_of(&LOG[..n], 4) {
            assert!(e.len() <= 5);
        }
        let mut bad = LOG.to_vec();
        bad[n] = 0xff;
        let _ = events_of(&bad, 4);
    }
    assert!(events_of(b"", 4).is_none());
}

/// Smallest file with the fields that are looked at; the last bytes are the signature.
fn program(body: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 0x40 + 24 + 240];
    f[..2].copy_from_slice(b"MZ");
    f[0x3c] = 0x40;
    f[0x40..0x44].copy_from_slice(b"PE\0\0");
    f[0x58..0x5a].copy_from_slice(&[0x0b, 0x02]);
    f.extend(body);
    if !signature.is_empty() {
        let at = u32::try_from(f.len()).unwrap().to_le_bytes();
        let n = u32::try_from(signature.len()).unwrap().to_le_bytes();
        f[0x58 + 144..0x58 + 148].copy_from_slice(&at);
        f[0x58 + 148..0x58 + 152].copy_from_slice(&n);
        f.extend(signature);
    }
    f
}

#[test]
fn hash_of_a_program() {
    let h = authenticode(&program(b"code", b"signature")).unwrap();
    assert_eq!(h, authenticode(&program(b"code", b"other")).unwrap());
    assert_eq!(h, authenticode(&program(b"code", b"")).unwrap());
    assert_ne!(h, authenticode(&program(b"c0de", b"signature")).unwrap());
    let mut sum = program(b"code", b"signature");
    sum[0x58 + 64] = 9;
    assert_eq!(h, authenticode(&sum).unwrap());
    // Data behind the signature would be started but not be in this hash.
    let more = [program(b"code", b"signature"), vec![1]].concat();
    assert!(authenticode(&more).is_none());
    for n in 0..more.len() {
        let _ = authenticode(&more[..n]);
    }
    for n in 0..more.len() {
        let mut bad = more.clone();
        bad[n] = 0xff;
        let _ = authenticode(&bad);
    }
    assert!(authenticode(b"kernel").is_none());
}

/// EFI partition with two slots and the TPM of a machine that runs slot a.
fn machine() -> (tempfile::TempDir, Tpm, String) {
    let t = tempfile::tempdir().unwrap();
    let p = |n: &str| t.path().join(n);
    for f in ["EFI/debian", "sv/a", "sv/b", "tpm"] {
        fs::create_dir_all(p(f)).unwrap();
    }
    let id = DiskId::parse("0123abcd-1111-4222-8333-444455556660").unwrap();
    let line = cmdline(&id, &"0".repeat(32), true, Slot::A);
    fs::write(p("EFI/debian/grub.cfg"), "config").unwrap();
    for s in ["a", "b"] {
        fs::write(p(&format!("sv/{s}/vmlinuz")), program(s.as_bytes(), b"sig")).unwrap();
        fs::write(p(&format!("sv/{s}/initrd.img")), format!("initrd {s}")).unwrap();
    }
    // Head of the real log, then one record: the kernel in register 4.
    let kernel = authenticode(&program(b"a", b"sig")).unwrap();
    let head = 32 + u32::from_le_bytes(LOG[28..32].try_into().unwrap()) as usize;
    let mut log = LOG[..head].to_vec();
    for n in [4u32, 0x8000_0003, 1] {
        log.extend(n.to_le_bytes());
    }
    log.extend(0x000bu16.to_le_bytes());
    log.extend(kernel);
    log.extend(0u32.to_le_bytes());
    fs::write(p("log"), log).unwrap();
    fs::write(p("cmdline"), format!("{line}\n")).unwrap();
    let nine = pcr9(&files_of(t.path(), Slot::A).unwrap().0, &line);
    for (n, v) in [(4, replay(&[kernel])), (9, nine)] {
        let text = crate::secret::hex(&v).to_uppercase() + "\n";
        fs::write(p(&format!("tpm/{n}")), text).unwrap();
    }
    let tpm = Tpm {
        registers: p("tpm"),
        log: p("log"),
        cmdline: p("cmdline"),
    };
    (t, tpm, line)
}

#[test]
fn the_policy_of_the_next_slot() {
    let (t, tpm, line) = machine();
    let next = tpm.next_policy(t.path(), Slot::A, Slot::B).unwrap();
    let files = files_of(t.path(), Slot::B).unwrap().0;
    let nine = pcr9(
        &files,
        &line.replace("/sv/a/", "/sv/b/").replace("slot=a", "slot=b"),
    );
    let four = replay(&[authenticode(&program(b"b", b"sig")).unwrap()]);
    let hex = crate::secret::hex;
    assert_eq!(
        next,
        format!("4:sha256={}+7:sha256+9:sha256={}", hex(&four), hex(&nine))
    );
    // The installation calculates the same value for its slot.
    let first = first_policy(t.path(), &line).unwrap();
    let running = fs::read_to_string(t.path().join("tpm/9")).unwrap();
    assert_eq!(
        first,
        format!("7:sha256+9:sha256={}", running.trim().to_lowercase())
    );
}

#[test]
fn nothing_is_calculated_from_a_system_that_does_not_explain_its_own_start() {
    for change in [
        |p: &Path| fs::write(p.join("EFI/debian/grub.cfg"), "changed"),
        |p: &Path| fs::write(p.join("sv/a/initrd.img"), "changed"),
        |p: &Path| fs::write(p.join("sv/b/vmlinuz"), "no program"),
        |p: &Path| {
            fs::write(
                p.join("cmdline"),
                "BOOT_IMAGE=/sv/a/vmlinuz sv.slot=a init=/bin/sh",
            )
        },
        |p: &Path| fs::write(p.join("log"), "none"),
        |p: &Path| fs::write(p.join("tpm/4"), "0".repeat(64)),
        |p: &Path| fs::write(p.join("tpm/9"), "short"),
        |p: &Path| fs::remove_file(p.join("sv/b/initrd.img")),
    ] {
        let (t, tpm, _) = machine();
        change(t.path()).unwrap();
        assert!(tpm.next_policy(t.path(), Slot::A, Slot::B).is_err());
    }
}

#[test]
fn which_policies_are_complete() {
    let h = |tokens: &str| format!(r#"{{"keyslots":{{}},"tokens":{{{tokens}}}}}"#);
    let t =
        |pcrs: &str| format!(r#"{{"type":"systemd-tpm2","keyslots":["1"],"tpm2-pcrs":{pcrs}}}"#);
    assert!(complete(&h(&format!(
        r#""0":{},"3":{}"#,
        t("[4,7,9]"),
        t("[9,7,4]")
    ))));
    for bad in [
        h(""),
        h(&format!(r#""0":{}"#, t("[7]"))),
        h(&format!(r#""0":{}"#, t("[7,9]"))),
        // One weak entry is enough for an attacker.
        h(&format!(r#""0":{},"1":{}"#, t("[4,7,9]"), t("[7]"))),
        h(r#""0":{"type":"systemd-tpm2"}"#),
        h(r#""0":{"type":"other","tpm2-pcrs":[4,7,9]}"#),
        "{}".into(),
        String::new(),
    ] {
        assert!(!complete(&bad), "{bad}");
    }
}
