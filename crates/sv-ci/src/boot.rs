//! Installs exactly the ISO of the release in a virtual machine (UEFI with Secure Boot, TPM 2.0, no internet), starts the machine from its
//! disk and waits until the vault answers. The longer test of updates and network changes is `cargo xtask vm-test`.
use crate::Res;
use crate::run::{Scratch, line, output};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::sleep;
use std::time::{Duration, Instant};

const IMAGE: &str =
    "debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979";
const PACKAGES: &[&str] = &[
    "qemu-system-x86",
    "ovmf",
    "swtpm",
    "curl",
    "mtools",
    "dosfstools",
    "procps",
];
const MACHINE: &str = "qemu-system-x86_64 -nodefaults -display none -vga std -m 3072 -smp 2 -rtc base=utc -no-reboot -accel kvm -cpu host \
    -serial stdio -object rng-random,id=rng,filename=/dev/urandom -device virtio-rng-pci,rng=rng \
    -netdev user,id=n0,restrict=on,hostfwd=tcp:127.0.0.1:8443-10.0.2.50:443 -device virtio-net-pci,netdev=n0 \
    -machine q35,smm=on -global driver=cfi.pflash01,property=secure,value=on \
    -drive if=pflash,unit=0,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.ms.fd \
    -drive if=pflash,unit=1,format=raw,file=/vm/vars.fd \
    -chardev socket,id=tpm,path=/vm/tpm.sock -tpmdev emulator,id=tpm0,chardev=tpm -device tpm-crb,tpmdev=tpm0 \
    -drive if=none,id=d0,format=raw,file=/vm/disk.img -device virtio-blk-pci,drive=d0,serial=SVBOOT1,bootindex=2";
const MEDIA: &str = " -drive if=none,id=cd,media=cdrom,readonly=on,format=raw,file=/vm/release.iso -device ide-cd,bus=ide.0,drive=cd,bootindex=1 \
    -drive if=none,id=m0,format=raw,readonly=on,file=/vm/setup.img -device virtio-blk-pci,drive=m0";

pub fn check(iso: &Path, version: &str, logs: &Path) -> Res<()> {
    fs::create_dir_all(logs)?;
    let c = Container::start()?;
    c.copy_in(iso, "/vm/release.iso")?;
    c.setup_medium()?;
    c.run(&["truncate", "-s", "16G", "/vm/disk.img"])?;
    c.run(&["cp", "/usr/share/OVMF/OVMF_VARS_4M.ms.fd", "/vm/vars.fd"])?;
    c.run(&["mkdir", "/vm/tpm"])?;

    let start = Instant::now();
    let mut vm = c.machine(MEDIA, logs.join("1-install.log"))?;
    vm.expect("sv-installer: finished", 900)?;
    vm.wait_off(120)?;
    println!(
        "ok  installed from the ISO ({} s)",
        start.elapsed().as_secs()
    );

    let start = Instant::now();
    let mut vm = c.machine("", logs.join("2-start.log"))?;
    vm.expect("=== Console ===", 300)?;
    vm.expect(&format!("SR Vault {version} "), 60)?;
    println!(
        "ok  started from the disk, the console names {version} ({} s)",
        start.elapsed().as_secs()
    );
    let health = [
        "curl",
        "-ksf",
        "-m",
        "5",
        "-o",
        "/dev/null",
        "https://127.0.0.1:8443/api/v1/health",
    ];
    let mut last = None;
    while start.elapsed() < Duration::from_secs(360) {
        vm.alive()?;
        match c.run(&health) {
            Ok(()) => {
                println!(
                    "ok  the vault answers over HTTPS ({} s)",
                    start.elapsed().as_secs()
                );
                return Ok(());
            }
            Err(e) => last = Some(e),
        }
        sleep(Duration::from_secs(3));
    }
    let last = last.map(|e| e.to_string()).unwrap_or_default();
    Err(format!("the vault never answered on /api/v1/health: {last}").into())
}

struct Container(String);

impl Container {
    fn start() -> Res<Self> {
        let me = Self(format!("srvault-ci-boot-{}", std::process::id()));
        docker(&[
            "run",
            "-d",
            "--rm",
            "--init",
            "--memory=6g",
            "--device=/dev/kvm",
            "--name",
            &me.0,
            IMAGE,
            "sleep",
            "infinity",
        ])?;
        me.run(&["test", "-w", "/dev/kvm"])?;
        me.run(&["mkdir", "/vm"])?;
        me.run(&["apt-get", "update", "-q"])?;
        let install = [
            "env",
            "DEBIAN_FRONTEND=noninteractive",
            "apt-get",
            "install",
            "-q",
            "-y",
            "--no-install-recommends",
        ];
        me.run(&[&install[..], PACKAGES].concat())?;
        docker(&["network", "disconnect", "bridge", &me.0])?;
        if me
            .run(&[
                "curl",
                "-s",
                "-m",
                "5",
                "-o",
                "/dev/null",
                "http://deb.debian.org/",
            ])
            .is_ok()
        {
            return Err("the machine for the test still reaches the internet".into());
        }
        Ok(me)
    }

    fn run(&self, args: &[&str]) -> Res<()> {
        docker(&[&["exec", &self.0], args].concat()).map(drop)
    }

    fn copy_in(&self, from: &Path, to: &str) -> Res<()> {
        let from = from
            .canonicalize()
            .map_err(|e| format!("{}: {e}", from.display()))?;
        docker(&[
            "cp",
            "-q",
            from.to_str().ok_or("file name")?,
            &format!("{}:{to}", self.0),
        ])
        .map(drop)
    }

    /// The answers of the installer, with a password and a recovery key that live as long as this run.
    fn setup_medium(&self) -> Res<()> {
        let one = || uuid::Uuid::new_v4().simple().to_string();
        let text = format!(
            "version = 1\nlanguage = \"en\"\ndisk = \"SVBOOT1\"\nconsole_password = \"{}\"\nrecovery_key = \"{}\"\nserial_console = true\n\
             timezone = \"Etc/UTC\"\nfinish = \"power_off\"\n[network]\nhostname = \"vault\"\naddress = \"10.0.2.50/24\"\n\
             gateway = \"10.0.2.2\"\ndns = [\"10.0.2.3\"]\n[firewall]\nclients = [\"10.0.2.0/24\"]\n",
            one(),
            one()
        );
        let d = Scratch::new()?;
        let file = d.0.join("sv-setup.toml");
        fs::write(&file, text)?;
        self.copy_in(&file, "/vm/sv-setup.toml")?;
        self.run(&["mkfs.vfat", "-C", "-n", "SVSETUP", "/vm/setup.img", "16384"])?;
        self.run(&[
            "mcopy",
            "-i",
            "/vm/setup.img",
            "/vm/sv-setup.toml",
            "::/sv-setup.toml",
        ])
    }

    fn machine(&self, media: &str, log: PathBuf) -> Res<Vm> {
        self.run(&["rm", "-f", "/vm/tpm.sock"])?;
        self.run(&[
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
        let mut child = Command::new("docker")
            .args(["exec", "-i", &self.0])
            .args(MACHINE.split_whitespace())
            .args(media.split_whitespace())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(fs::File::create(log.with_extension("err"))?)
            .spawn()?;
        let mut from = child.stdout.take().ok_or("no output")?;
        let mut file = fs::File::create(&log)?;
        let text = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&text);
        std::thread::spawn(move || {
            let mut b = [0; 4096];
            while let Ok(n @ 1..) = from.read(&mut b) {
                let _ = std::io::Write::write_all(&mut file, &b[..n]);
                sink.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend_from_slice(&b[..n]);
            }
        });
        Ok(Vm { child, text, log })
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", &self.0]);
    }
}

fn docker(args: &[&str]) -> Res<String> {
    let mut c = Command::new("docker");
    c.args(args);
    line(output(c)?)
}

/// The machine ends with its container.
struct Vm {
    child: Child,
    text: Arc<Mutex<Vec<u8>>>,
    log: PathBuf,
}

impl Vm {
    fn text(&self) -> String {
        let t = self.text.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&t).into_owned()
    }

    fn alive(&mut self) -> Res<()> {
        match self.child.try_wait()? {
            None => Ok(()),
            Some(s) => Err(format!(
                "the machine ended too early ({s}), see {}",
                self.log.display()
            )
            .into()),
        }
    }

    fn expect(&mut self, wanted: &str, seconds: u64) -> Res<()> {
        let end = Instant::now() + Duration::from_secs(seconds);
        loop {
            // Asked before the text is read, so that the last words of a machine count.
            let alive = self.alive();
            let text = self.text();
            if text.contains(wanted) {
                return Ok(());
            }
            if let Some((_, why)) = text.split_once("sv-installer: REFUSED: ") {
                return Err(format!(
                    "the installer refused: {}",
                    why.lines().next().unwrap_or("")
                )
                .into());
            }
            alive?;
            if Instant::now() > end {
                return Err(format!(
                    "{wanted:?} never came in {seconds} s, see {}",
                    self.log.display()
                )
                .into());
            }
            sleep(Duration::from_millis(500));
        }
    }

    fn wait_off(&mut self, seconds: u64) -> Res<()> {
        let end = Instant::now() + Duration::from_secs(seconds);
        while self.child.try_wait()?.is_none() {
            if Instant::now() > end {
                return Err("the machine did not switch off".into());
            }
            sleep(Duration::from_millis(500));
        }
        Ok(())
    }
}
