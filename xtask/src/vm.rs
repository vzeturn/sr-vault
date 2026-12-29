//! Virtual machines for the test: QEMU in a container that is cut off from every network before the first machine starts.
use crate::docker::{Container, build_image, has_kvm, run_once};
use crate::{Res, say};
use std::cell::Cell;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::sleep;
use std::time::{Duration, Instant};
use sv_appliance::slots;

pub const DEBIAN: &str =
    "debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979";
const TOOLS: &[&str] = &[
    "qemu-system-x86",
    "ovmf",
    "swtpm",
    "curl",
    "ca-certificates",
    "mtools",
    "dosfstools",
    "socat",
    "xorriso",
    "procps",
    "cryptsetup-bin",
    "chromium",
];
const DISK: &str = "/vm/disk.img";
/// Place of the firmware of `crate::firmware`.
pub const PVSCSI_FIRMWARE: &str = "/vm/pvscsi.fd";

const TOOLS_IMAGE: &str = "srvault-vm-tools";
/// What a copy of a machine consists of, below /vm.
const STATE: [&str; 3] = ["disk.img", "vars.fd", "tpm"];

fn vm_host() -> Option<String> {
    std::env::var("SV_VM_HOST").ok().filter(|h| !h.is_empty())
}

/// Once per run, before the groups: the image with the tools. Gives the cores and the free memory (KiB) of the docker host.
pub fn prepare() -> Res<(usize, u64)> {
    let host = vm_host();
    let dockerfile = format!(
        "FROM {DEBIAN}\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {}\n",
        TOOLS.join(" ")
    );
    build_image(host.as_deref(), TOOLS_IMAGE, &dockerfile)?;
    say(if has_kvm(host.as_deref(), DEBIAN) {
        "virtual machines with KVM"
    } else {
        "no /dev/kvm on this docker host: virtual machines without it (TCG), much slower"
    });
    let figures = ["sh", "-c", "nproc; grep MemAvailable /proc/meminfo"];
    Ok(host_figures(&run_once(
        host.as_deref(),
        TOOLS_IMAGE,
        &figures,
    )?))
}

/// The output of `nproc` and the MemAvailable line. What cannot be read is zero, which means one group at a time.
fn host_figures(text: &str) -> (usize, u64) {
    let mut lines = text.lines();
    let cores = lines.next().and_then(|l| l.trim().parse().ok());
    let free = lines
        .find_map(|l| l.strip_prefix("MemAvailable:"))
        .and_then(|l| l.split_whitespace().next()?.parse().ok());
    (cores.unwrap_or(0), free.unwrap_or(0))
}

pub struct Host {
    pub c: Container,
    kvm: bool,
    /// The phone of the owner and the rest of the world: seconds ahead of the clock of the container.
    pub phone: Cell<i64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// UEFI with Secure Boot (Microsoft keys), TPM 2.0 (CRB interface), virtio.
    Uefi,
    /// Devices and DMI texts of a VMware machine: UEFI with Secure Boot, TPM 2.0 (TIS interface), pvscsi, vmxnet3, CD on SATA.
    Vmware,
    /// The same machine without the TPM.
    VmwareNoTpm,
    /// The devices of a VMware machine with BIOS and without TPM.
    Bios,
}

impl Kind {
    fn uefi(self) -> bool {
        self.firmware().is_some()
    }
    fn firmware(self) -> Option<&'static str> {
        match self {
            Self::Uefi => Some("/usr/share/OVMF/OVMF_CODE_4M.ms.fd"),
            Self::Vmware | Self::VmwareNoTpm => Some(PVSCSI_FIRMWARE),
            Self::Bios => None,
        }
    }
    /// Device of the TPM.
    pub(crate) fn tpm(self) -> Option<&'static str> {
        match self {
            Self::Uefi => Some("tpm-crb"),
            Self::Vmware => Some("tpm-tis"),
            Self::VmwareNoTpm | Self::Bios => None,
        }
    }
    /// How the setup file names the disk. VMware gives the guest no serial number of a disk unless disk.EnableUUID is set, and the
    /// kernel looks at the disks of one controller at the same time: which one becomes sda differs from start to start. So the
    /// name is the place of the disk: the controller in PCI slot 10 (hex), target 0.
    pub fn disk(self) -> &'static str {
        match self {
            Self::Uefi | Self::Bios => "SVTEST1",
            Self::Vmware | Self::VmwareNoTpm => "/dev/disk/by-path/pci-0000:00:10.0-scsi-0:0:0:0",
        }
    }
}

/// DMI texts as VMware gives them (hardware version 20). A comma is written twice for QEMU.
fn vmware_dmi(uefi: bool) -> [String; 4] {
    let (vendor, version, product) = if uefi {
        (
            "VMware,, Inc.",
            "VMW201.00V.21805430.B64.2305221830",
            "VMware20,,1",
        )
    } else {
        (
            "Phoenix Technologies LTD",
            "6.00",
            "VMware Virtual Platform",
        )
    };
    [
        format!("type=0,vendor={vendor},version={version}"),
        format!(
            "type=1,manufacturer=VMware,, Inc.,product={product},version=None,serial=VMware-56 4d 00 00 00 00 00 00-00 00 00 00 00 00 00 01"
        ),
        "type=2,manufacturer=Intel Corporation,product=440BX Desktop Reference Platform,version=None".into(),
        "type=3,manufacturer=No Enclosure,version=N/A".into(),
    ]
}

/// Another server in the network of the machine, and the program in the container that a connection to it starts.
pub const OTHER_HOST: &str = "10.0.2.100";
pub const OTHER: &str = "/usr/local/bin/other-server";

/// Media of one start. Without the ISO the disk starts.
#[derive(Default, Clone, Copy)]
pub struct Media<'a> {
    pub iso: Option<&'a str>,
    pub second: Option<&'a str>,
    /// A CD that the machine does not start from.
    pub cd: Option<&'a str>,
    /// Seconds that the clock of the machine is ahead of the clock of the container at this start.
    pub clock: i64,
    /// The machine stays on over a restart, so its hardware clock keeps what the machine wrote to it.
    pub stays: bool,
    /// The machine may ask the time server that the test runs in the container.
    pub time_server: bool,
}

/// The network of the machine. `restrict=on`: the guest reaches nothing outside of the emulated network, not even through
/// this container. Only a time server inside the container needs it off; the container has no network but its own.
///
/// With it off there is a second server beside the container: whoever reaches its port 636 starts OTHER.
fn netdev(forward: &str, time_server: bool) -> String {
    let rest = if time_server {
        format!(",guestfwd=tcp:{OTHER_HOST}:636-cmd:{OTHER}")
    } else {
        ",restrict=on".into()
    };
    format!("user,id=n0{rest}{forward}")
}

impl Host {
    /// The container of one group. Its disk, TPM, network and ports are its own.
    pub fn start(group: &str) -> Res<Self> {
        let host = vm_host();
        let kvm = has_kvm(host.as_deref(), DEBIAN);
        let cpus = format!("--cpus={}", crate::jobs());
        let kind = format!("vm-{group}");
        let work = crate::docker::host_dir().map_or("/vm".into(), |d| format!("{d}/{kind}:/vm"));
        let mut args = vec![cpus.as_str(), "--memory=6g", "-v", &work];
        if kvm {
            args.extend(["--device", "/dev/kvm"]);
        }
        let c = Container::start(&kind, TOOLS_IMAGE, host, &args, "/vm")?;
        c.cut_network()?;
        if c.succeeds(&["curl", "-s", "-m", "5", "http://deb.debian.org/"]) {
            return Err("the test container still reaches the internet".into());
        }
        let phone = Cell::new(0);
        Ok(Self { c, kvm, phone })
    }

    /// Disk, firmware variables and TPM of the switched-off machine, into one file.
    pub fn save_state(&self, to: &Path) -> Res<()> {
        self.c.pack("/vm", &STATE, to)
    }

    /// A copy of that machine in this container.
    pub fn load_state(&self, from: &Path) -> Res<()> {
        self.c.unpack(from, "/vm")
    }

    pub fn scale(&self, seconds: u64) -> Duration {
        Duration::from_secs(if self.kvm { seconds } else { seconds * 12 })
    }

    /// A small FAT medium with one file.
    pub fn medium(&self, image: &str, label: &str, from: &Path, name: &str) -> Res<()> {
        let megabytes = std::fs::metadata(from)?.len() / 1_000_000 + 16;
        self.c.copy_in(from, "/vm/one-file")?;
        self.c.run(&["rm", "-f", image])?;
        self.c.quiet(
            &[],
            &[
                "mkfs.vfat",
                "-C",
                "-n",
                label,
                image,
                &(megabytes * 1024).to_string(),
            ],
        )?;
        self.c
            .run(&["mcopy", "-i", image, "/vm/one-file", &format!("::/{name}")])
    }

    /// The same as a CD image.
    pub fn cd(&self, image: &str, label: &str, from: &Path, name: &str) -> Res<()> {
        self.c.run(&["rm", "-rf", "/vm/cd"])?;
        self.c.run(&["mkdir", "/vm/cd"])?;
        self.c.copy_in(from, &format!("/vm/cd/{name}"))?;
        self.c.quiet(
            &[],
            &[
                "xorriso", "-as", "mkisofs", "-quiet", "-J", "-V", label, "-o", image, "/vm/cd",
            ],
        )
    }

    /// Empty disk, firmware variables and TPM.
    pub fn new_machine(&self) -> Res<()> {
        self.c.run(&["rm", "-rf", "/vm/tpm", "/vm/disk.img"])?;
        self.c.run(&["truncate", "-s", "16G", "/vm/disk.img"])?;
        self.c
            .run(&["cp", "/usr/share/OVMF/OVMF_VARS_4M.ms.fd", "/vm/vars.fd"])?;
        self.new_tpm()
    }
    /// First byte of a partition, from the table on the disk (GPT, entries of 128 bytes from sector 2).
    fn partition(&self, n: u8) -> Res<u64> {
        let at = (2 * 512 + (u64::from(n) - 1) * 128 + 32).to_string();
        let t = self
            .c
            .output(&["od", "-A", "n", "-t", "u8", "-j", &at, "-N", "8", DISK])?;
        Ok(t.trim().parse::<u64>()? * 512)
    }
    /// The EFI partition for mtools: what somebody does who can write to the disk of the switched-off machine.
    fn esp(&self) -> Res<String> {
        Ok(format!("{DISK}@@{}", self.partition(slots::ESP)?))
    }
    pub fn esp_get(&self, name: &str, to: &str) -> Res<()> {
        let from = format!("::/{name}");
        self.c
            .quiet(&[], &["mcopy", "-n", "-o", "-i", &self.esp()?, &from, to])
    }
    pub fn esp_put(&self, from: &str, name: &str) -> Res<()> {
        let to = format!("::/{name}");
        self.c
            .quiet(&[], &["mcopy", "-D", "o", "-i", &self.esp()?, from, &to])
    }
    /// Turns all bits of 4096 bytes round, so that doing it twice gives the old content.
    pub fn flip(&self, partition: u8, offset: u64) -> Res<()> {
        let at = self.partition(partition)? + offset;
        self.c.quiet(
            &[],
            &[
                "perl",
                "-e",
                "open(F,'+<',$ARGV[0])&&seek(F,$ARGV[1],0)&&read(F,$b,4096)==4096&&seek(F,$ARGV[1],0)&&print(F ~$b)&&close(F)||die $!",
                DISK,
                &at.to_string(),
            ],
        )
    }
    /// Header of the encrypted partition. It is not secret.
    pub fn luks_header(&self) -> Res<String> {
        let from = format!("if={DISK}");
        let skip = format!("skip={}", self.partition(slots::DATA)?);
        let args = [
            "dd",
            &from,
            "of=/vm/header",
            "bs=1M",
            &skip,
            "count=16",
            "iflag=skip_bytes",
        ];
        self.c.quiet(&[], &args)?;
        self.c.output(&[
            "cryptsetup",
            "luksDump",
            "--dump-json-metadata",
            "/vm/header",
        ])
    }
    pub fn new_tpm(&self) -> Res<()> {
        self.c.run(&["rm", "-rf", "/vm/tpm"])?;
        self.c.run(&["mkdir", "/vm/tpm"])
    }

    /// The start value of the hardware clock: the clock of the host, or a time that many seconds ahead of it.
    fn rtc(&self, ahead: i64) -> Res<String> {
        if ahead == 0 {
            return Ok("utc".into());
        }
        let now: i64 = self.c.output(&["date", "+%s"])?.trim().parse()?;
        let at = format!("@{}", now + ahead);
        let at = self
            .c
            .output(&["date", "-u", "-d", &at, "+%Y-%m-%dT%H:%M:%S"])?;
        Ok(at.trim().to_string())
    }

    pub fn boot(&self, kind: Kind, media: Media<'_>, log: &Path) -> Res<Vm<'_>> {
        let rtc = self.rtc(media.clock)?;
        let mut a: Vec<String> = "qemu-system-x86_64 -nodefaults -display none -m 3072 -smp 2 \
             -serial stdio -monitor unix:/vm/monitor,server=on,wait=off -object rng-random,id=rng,filename=/dev/urandom -device virtio-rng-pci,rng=rng"
            .split_whitespace()
            .map(String::from)
            .collect();
        let mut add = |s: &str| a.extend(s.split_whitespace().map(String::from));
        add(if self.kvm {
            "-accel kvm -cpu host"
        } else {
            "-accel tcg,thread=multi -cpu max"
        });
        add(&format!("-rtc base={rtc}"));
        if !media.stays {
            add("-no-reboot");
        }
        let ports = [
            (8050, 50, 443),
            (8060, 60, 443),
            (8022, 50, 22),
            (8080, 50, 80),
            (8111, 50, 111),
            (8355, 50, 5355),
        ];
        let forward: String = ports
            .iter()
            .map(|(h, ip, p)| format!(",hostfwd=tcp:127.0.0.1:{h}-10.0.2.{ip}:{p}"))
            .collect();
        add(&format!(
            "-netdev {} -drive if=none,id=d0,format=raw,file=/vm/disk.img",
            netdev(&forward, media.time_server)
        ));
        add(&match kind.firmware() {
            Some(code) => format!(
                "-machine q35,smm=on -global driver=cfi.pflash01,property=secure,value=on \
                 -drive if=pflash,unit=0,format=raw,readonly=on,file={code} -drive if=pflash,unit=1,format=raw,file=/vm/vars.fd"
            ),
            None => "-machine pc".into(),
        });
        if let Some(device) = kind.tpm() {
            self.c.run(&[
                "swtpm",
                "socket",
                "--tpm2",
                "--tpmstate",
                "dir=/vm/tpm",
                "--ctrl",
                "type=unixio,path=/vm/tpm.sock",
                "--daemon",
                "--terminate",
            ])?;
            add(&format!(
                "-chardev socket,id=tpm,path=/vm/tpm.sock -tpmdev emulator,id=tpm0,chardev=tpm -device {device},tpmdev=tpm0"
            ));
        }
        add(match kind {
            Kind::Uefi => {
                "-vga std -device virtio-net-pci,netdev=n0 -device virtio-blk-pci,drive=d0,serial=SVTEST1,bootindex=2"
            }
            Kind::Vmware | Kind::VmwareNoTpm => {
                "-vga vmware -device vmxnet3,netdev=n0 -device pvscsi,id=scsi,addr=0x10 -device scsi-hd,bus=scsi.0,scsi-id=0,drive=d0,vendor=VMware,bootindex=2"
            }
            Kind::Bios => {
                "-vga std -device vmxnet3,netdev=n0 -device pvscsi,id=scsi -device scsi-hd,bus=scsi.0,scsi-id=0,drive=d0,serial=SVTEST1,bootindex=2"
            }
        });
        if let Some(iso) = media.iso {
            let bus = if kind.uefi() { "ide.0" } else { "ide.1" };
            add(&format!(
                "-drive if=none,id=cd,media=cdrom,readonly=on,format=raw,file={iso} -device ide-cd,bus={bus},drive=cd,bootindex=1"
            ));
        }
        if let Some(cd) = media.cd {
            add(&format!(
                "-drive if=none,id=cd1,media=cdrom,readonly=on,format=raw,file={cd} -device ide-cd,drive=cd1"
            ));
        }
        if let Some(m) = media.second {
            let device = if kind == Kind::Uefi {
                "virtio-blk-pci"
            } else {
                "scsi-hd,bus=scsi.0,scsi-id=1"
            };
            add(&format!(
                "-drive if=none,id=m0,format=raw,readonly=on,file={m} -device {device},drive=m0"
            ));
        }
        if kind != Kind::Uefi {
            for t in vmware_dmi(kind.uefi()) {
                a.extend(["-smbios".into(), t]);
            }
        }
        let args: Vec<&str> = a.iter().map(String::as_str).collect();
        let mut child = self.c.spawn(&args)?;
        let text = Arc::new(Mutex::new(Vec::new()));
        for mut from in [
            child
                .stdout
                .take()
                .map(|s| Box::new(s) as Box<dyn Read + Send>),
            child.stderr.take().map(|s| Box::new(s) as _),
        ]
        .into_iter()
        .flatten()
        {
            let text = Arc::clone(&text);
            let mut log = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(log)?;
            std::thread::spawn(move || {
                let mut b = [0u8; 4096];
                while let Ok(n) = from.read(&mut b) {
                    if n == 0 {
                        break;
                    }
                    let _ = log.write_all(&b[..n]);
                    text.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .extend_from_slice(&b[..n]);
                }
            });
        }
        let input = child.stdin.take().ok_or("no input")?;
        Ok(Vm {
            host: self,
            child,
            input,
            text,
            seen: 0,
        })
    }

    /// True when the address answers with HTTP 200 over TLS.
    pub fn https(&self, port: u16) -> bool {
        self.c.succeeds(&[
            "curl",
            "-ksf",
            "-m",
            "6",
            "-o",
            "/dev/null",
            &format!("https://127.0.0.1:{port}/api/v1/health"),
        ])
    }
    /// The first page loads the interface; the page of a server without one has no script.
    pub fn has_ui(&self, port: u16) -> bool {
        let url = format!("https://127.0.0.1:{port}/");
        self.c
            .output(&["curl", "-ksf", "-m", "10", &url])
            .is_ok_and(|page| page.contains("<script"))
    }
    /// The first page as a browser shows it, for a person to look at.
    pub fn web_picture(&self, port: u16, to: &Path) -> Res<()> {
        let url = format!("https://127.0.0.1:{port}/");
        self.c.run(&[
            "timeout",
            "120",
            "chromium",
            "--headless",
            "--no-sandbox",
            "--disable-gpu",
            "--ignore-certificate-errors",
            "--window-size=1280,900",
            "--virtual-time-budget=15000",
            "--screenshot=/vm/web.png",
            &url,
        ])?;
        self.c.copy_out("/vm/web.png", to)
    }
    pub fn open(&self, port: u16) -> bool {
        // telnet:// ends with 0 or 28 (time over) after a connection; the forwarder itself always accepts and then closes with 56 or 0
        // without data, so a real service is proved with a TLS or HTTP answer only.
        ["http", "https"].iter().any(|s| {
            self.c.succeeds(&[
                "curl",
                "-ks",
                "-m",
                "4",
                "-o",
                "/dev/null",
                &format!("{s}://127.0.0.1:{port}/"),
            ])
        })
    }
}

pub struct Vm<'a> {
    host: &'a Host,
    child: Child,
    input: ChildStdin,
    text: Arc<Mutex<Vec<u8>>>,
    seen: usize,
}

impl Vm<'_> {
    fn new_text(&self) -> String {
        let t = self.text.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&t[self.seen..]).into_owned()
    }

    /// Waits for the first of these texts; gives its number and everything before it.
    pub fn either(&mut self, wanted: &[&str], seconds: u64) -> Res<(usize, String)> {
        let end = Instant::now() + self.host.scale(seconds);
        loop {
            let ended = self.child.try_wait()?.is_some();
            let raw = {
                let t = self.text.lock().unwrap_or_else(PoisonError::into_inner);
                t[self.seen..].to_vec()
            };
            let first = wanted
                .iter()
                .enumerate()
                .filter_map(|(i, w)| find(&raw, w.as_bytes()).map(|at| (at, i)))
                .min();
            if let Some((at, i)) = first {
                self.seen += at + wanted[i].len();
                return Ok((i, String::from_utf8_lossy(&raw[..at]).into_owned()));
            }
            if ended || Instant::now() > end {
                let t = self.new_text();
                let tail: String = t
                    .chars()
                    .skip(t.chars().count().saturating_sub(1500))
                    .collect();
                let why = if ended {
                    "the machine stopped"
                } else {
                    "time over"
                };
                return Err(
                    format!("{why} while waiting for {wanted:?}; last output:\n{tail}").into(),
                );
            }
            sleep(Duration::from_millis(100));
        }
    }
    pub fn expect(&mut self, wanted: &str, seconds: u64) -> Res<String> {
        Ok(self.either(&[wanted], seconds)?.1)
    }
    pub fn send(&mut self, line: &str) -> Res<()> {
        self.input.write_all(line.as_bytes())?;
        self.input.write_all(b"\r")?;
        Ok(self.input.flush()?)
    }
    /// Answers the input field with this title. The answer is not shown in errors.
    pub fn answer(&mut self, title: &str, value: &str) -> Res<()> {
        self.expect(&format!("--- {title} ---"), 30)?;
        self.expect("> ", 10)?;
        self.send(value)
    }
    /// Picks the numbered line of the next menu.
    pub fn pick(&mut self, title: &str, number: usize) -> Res<()> {
        self.expect(&format!("=== {title} ==="), 60)?;
        self.expect("#> ", 60)?;
        self.send(&number.to_string())
    }
    /// The state lines of the console, made new.
    pub fn state(&mut self) -> Res<String> {
        self.send("")?;
        self.expect("=== Console ===", 60)?;
        self.expect("#> ", 60)
    }
    /// Asks for the state until the text is in it.
    pub fn wait_state(&mut self, wanted: &str, seconds: u64) -> Res<String> {
        let end = Instant::now() + self.host.scale(seconds);
        loop {
            let s = self.state()?;
            if s.contains(wanted) {
                return Ok(s);
            }
            if Instant::now() > end {
                return Err(format!("the console never showed {wanted:?}, but:\n{s}").into());
            }
            sleep(Duration::from_secs(2));
        }
    }
    pub fn wait_off(&mut self, seconds: u64) -> Res<()> {
        let end = Instant::now() + self.host.scale(seconds);
        while self.child.try_wait()?.is_none() {
            if Instant::now() > end {
                return Err("the machine did not switch off".into());
            }
            sleep(Duration::from_millis(200));
        }
        Ok(())
    }
    /// Commands of the QEMU monitor, for keys and pictures.
    pub fn monitor(&self, command: &str) -> Res<()> {
        self.host.c.quiet(
            &[],
            &[
                "sh",
                "-c",
                "printf '%s\\n' \"$1\" | socat -t 2 - UNIX-CONNECT:/vm/monitor",
                "sh",
                command,
            ],
        )
    }
    pub fn picture(&self, to: &Path) -> Res<()> {
        self.monitor("screendump /vm/screen.png -f png")?;
        self.host.c.copy_out("/vm/screen.png", to)
    }
    /// Like pulling the plug.
    pub fn power_cut(mut self) -> Res<()> {
        self.host.c.run(&["pkill", "-9", "qemu-system"])?;
        self.wait_off(20)
    }
}

impl Drop for Vm<'_> {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.host.c.output(&["pkill", "-9", "qemu-system"]);
            let _ = self.child.wait();
        }
    }
}

fn find(text: &[u8], wanted: &[u8]) -> Option<usize> {
    text.windows(wanted.len()).position(|w| w == wanted)
}

#[cfg(test)]
mod tests {
    use super::{find, netdev};

    #[test]
    fn the_machine_reaches_nothing_outside_unless_it_asks_a_time_server() {
        assert_eq!(
            netdev(",hostfwd=a", false),
            "user,id=n0,restrict=on,hostfwd=a"
        );
        assert_eq!(
            netdev(",hostfwd=a", true),
            "user,id=n0,guestfwd=tcp:10.0.2.100:636-cmd:/usr/local/bin/other-server,hostfwd=a"
        );
    }

    #[test]
    fn find_gives_the_first_place() {
        assert_eq!(find(b"a#> b#> ", b"#> "), Some(1));
        assert_eq!(find(b"a#>", b"#> "), None);
        assert_eq!(find(b"", b"x"), None);
    }

    #[test]
    fn cores_and_free_memory_of_the_docker_host() {
        let text = "12\nMemAvailable:   48318382 kB\n";
        assert_eq!(super::host_figures(text), (12, 48_318_382));
        assert_eq!(super::host_figures("x\n"), (0, 0));
        assert_eq!(super::host_figures(""), (0, 0));
    }
}
