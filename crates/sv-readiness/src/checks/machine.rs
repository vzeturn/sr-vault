//! What the machine is. Reads /proc and /sys, and measures the disk with a few small writes.
use crate::checks::Bench;
use crate::facts::{Arch, Check, Fact, Hypervisor, Observation, Seen, Why};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const NONE: Seen = Seen::NotTested(Why::NotSupported);
const SECURE_BOOT: &str =
    "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

pub(crate) async fn machine(b: &Bench, root: PathBuf, data_dir: PathBuf) -> Vec<Observation> {
    let bench = b.clone();
    // The disk may be slow; that must not stop other work.
    let all = tokio::task::spawn_blocking(move || {
        facts(&root, &data_dir)
            .into_iter()
            .map(|(check, seen)| bench.saw(check, seen))
            .collect()
    });
    match all.await {
        Ok(seen) => seen,
        Err(_) => vec![b.fault(Check::Processor, crate::Fault::Internal)],
    }
}

fn facts(root: &Path, data_dir: &Path) -> Vec<(Check, Seen)> {
    let read = |p: &str| fs::read_to_string(root.join(p)).ok();
    let seen = |f: Option<Fact>| f.map_or(NONE, Seen::Fact);
    let cpu = read("proc/cpuinfo").unwrap_or_default();
    let sys = root.join("sys/class").is_dir();
    let uefi = root.join("sys/firmware/efi").is_dir();
    let secure_boot = if uefi {
        // Four bytes of attributes, then the value.
        let value = fs::read(root.join(SECURE_BOOT)).ok();
        value.map(|v| v.len() == 5 && v[4] == 1)
    } else {
        sys.then_some(false)
    };
    let tpm = read("sys/class/tpm/tpm0/tpm_version_major");
    let memory = read("proc/meminfo").and_then(|m| {
        let line = m.lines().find_map(|l| l.strip_prefix("MemTotal:"))?;
        line.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()
    });
    vec![
        (Check::Processor, seen(processor(&cpu))),
        (Check::Cores, seen(cores(&cpu))),
        (
            Check::Memory,
            seen(memory.map(|kib| Fact::Memory { mib: kib / 1024 })),
        ),
        (
            Check::DiskSize,
            seen(disk_size(data_dir).map(|gib| Fact::DiskSize { gib })),
        ),
        (
            Check::DiskDelay,
            seen(
                disk_delay(data_dir)
                    .ok()
                    .map(|p95_us| Fact::DiskDelay { p95_us }),
            ),
        ),
        (
            Check::Firmware,
            seen(sys.then_some(Fact::Firmware { uefi })),
        ),
        (
            Check::SecureBoot,
            seen(secure_boot.map(|on| Fact::SecureBoot { on })),
        ),
        (
            Check::Tpm,
            seen(sys.then(|| Fact::Tpm {
                present: tpm.is_some_and(|v| v.trim() == "2"),
            })),
        ),
        (
            Check::Hypervisor,
            seen(hypervisor(&read).map(|found| Fact::Hypervisor { found })),
        ),
    ]
}

/// AES must be there on every core.
fn processor(cpu: &str) -> Option<Fact> {
    let mut lines = cpu
        .lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| matches!(k.trim(), "flags" | "Features"))
        .map(|(_, v)| v.split_whitespace().any(|f| f == "aes"))
        .peekable();
    lines.peek()?;
    let arch = match std::env::consts::ARCH {
        "x86_64" => Arch::X86_64,
        "aarch64" => Arch::Aarch64,
        _ => Arch::Other,
    };
    Some(Fact::Processor {
        arch,
        aes: lines.all(|aes| aes),
    })
}

fn cores(cpu: &str) -> Option<Fact> {
    let is_core = |l: &&str| {
        l.split_once(':')
            .is_some_and(|(k, _)| k.trim() == "processor")
    };
    match u32::try_from(cpu.lines().filter(is_core).count()) {
        Ok(0) | Err(_) => None,
        Ok(count) => Some(Fact::Cores { count }),
    }
}

fn disk_size(dir: &Path) -> Option<u64> {
    let s = rustix::fs::statvfs(dir).ok()?;
    Some(s.f_blocks.saturating_mul(s.f_frsize) >> 30)
}

/// 95 of 100 writes of 4 KiB are safe on the disk within this many microseconds.
fn disk_delay(dir: &Path) -> io::Result<u64> {
    let path = dir.join(format!(".sv-readiness-{}", uuid::Uuid::new_v4()));
    let mut file = File::create_new(&path)?;
    // Without a name from now on, so that nothing stays behind if the vault is stopped.
    fs::remove_file(&path)?;
    let start = Instant::now();
    let mut times = Vec::new();
    while times.len() < 100 && start.elapsed() < Duration::from_secs(3) {
        let one = Instant::now();
        file.write_all(&[0x55; 4096])?;
        file.sync_data()?;
        times.push(one.elapsed());
    }
    times.sort_unstable();
    let at = (times.len() * 95).div_ceil(100).saturating_sub(1);
    let p95 = times.get(at).copied().unwrap_or(Duration::MAX);
    Ok(u64::try_from(p95.as_micros()).unwrap_or(u64::MAX))
}

fn hypervisor(read: &impl Fn(&str) -> Option<String>) -> Option<Hypervisor> {
    let xen = read("sys/hypervisor/type").is_some_and(|t| t.trim() == "xen");
    let vendor = read("sys/class/dmi/id/sys_vendor");
    if vendor.is_none() && !xen {
        return None;
    }
    let product = read("sys/class/dmi/id/product_name").unwrap_or_default();
    let name = format!("{} {product}", vendor.unwrap_or_default().trim());
    let has = |words: &[&str]| words.iter().any(|w| name.contains(w));
    Some(if has(&["Microsoft Corporation Virtual"]) {
        Hypervisor::HyperV
    } else if has(&["VMware"]) {
        Hypervisor::Vmware
    } else if has(&["innotek", "VirtualBox"]) {
        Hypervisor::VirtualBox
    } else if xen || has(&["Xen"]) {
        Hypervisor::Xen
    } else if has(&["QEMU", "KVM", "Proxmox", "Red Hat"]) {
        Hypervisor::Kvm
    } else {
        Hypervisor::None
    })
}
