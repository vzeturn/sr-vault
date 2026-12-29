//! Start-up code of the three programs.
use crate::cmd::{Runner, System};
use crate::disks::{self, Disk};
use crate::install::{self, InstallError, Installer};
use crate::setup::{self, Finish, Plan};
use crate::ui::{Lang, Plain, Tui, Ui};
use crate::{console, store, wizard};
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

#[allow(clippy::print_stderr)]
fn end(name: &str, r: io::Result<()>) -> ExitCode {
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{name}: {e}");
            ExitCode::FAILURE
        }
    }
}

pub fn sysd() -> ExitCode {
    end("sv-sysd", crate::sysd::run())
}

fn plain_wanted() -> bool {
    std::env::args().nth(1).as_deref() == Some("--plain")
}

pub fn console() -> ExitCode {
    let run = || -> io::Result<()> {
        let mut b = console::Real::default();
        if plain_wanted() {
            loop {
                console::round(&mut Plain::default(), &mut b)?;
            }
        }
        let mut ui = Tui::new(Lang::Vi)?;
        loop {
            console::round(&mut ui, &mut b)?;
        }
    };
    end("sv-console", run())
}

fn cards() -> io::Result<Vec<String>> {
    let mut v: Vec<String> = fs::read_dir("/sys/class/net")?
        .flatten()
        // Only real cards have a device behind them; type 1 is Ethernet.
        .filter(|e| {
            e.path().join("device").exists()
                && fs::read_to_string(e.path().join("type")).is_ok_and(|t| t.trim() == "1")
        })
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    v.sort();
    Ok(v)
}

/// Only with UEFI: under BIOS neither GRUB nor the kernel measures what it starts, so the TPM would give the key to every changed system.
fn no_tpm() -> Option<&'static str> {
    if !Path::new("/sys/firmware/efi").exists() {
        return Some("this machine did not start with UEFI");
    }
    let two =
        fs::read_to_string("/sys/class/tpm/tpm0/tpm_version_major").is_ok_and(|v| v.trim() == "2");
    (!two).then_some("this machine has no TPM 2.0")
}

/// Kernel name of the disk that the installer runs from.
fn medium_disk(list: &[Disk]) -> Option<String> {
    let mounts = fs::read_to_string("/proc/mounts").ok()?;
    let source = mounts
        .lines()
        .find(|l| l.split(' ').nth(1) == Some("/run/live/medium"))?
        .split(' ')
        .next()?
        .strip_prefix("/dev/")?
        .to_owned();
    list.iter()
        .find(|d| d.name == source || d.partitions.contains(&source))
        .map(|d| d.name.clone())
}

fn refuse(e: impl ToString) -> InstallError {
    InstallError::Refused(e.to_string())
}

/// The setup file, when a medium with the right label is there.
fn setup_text() -> Result<Option<String>, InstallError> {
    let device = format!("/dev/disk/by-label/{}", setup::LABEL);
    // A CD drive can need a moment after the start.
    let _ = System.run("udevadm", &["settle", "--timeout=20"], None);
    if !Path::new(&device).exists() {
        return Ok(None);
    }
    let dir = "/run/sv-setup";
    fs::create_dir_all(dir)?;
    System.run(
        "mount",
        &["-o", "ro,nosuid,nodev,noexec", &device, dir],
        None,
    )?;
    let text = store::read_limited(&Path::new(dir).join(setup::FILE));
    let _ = System.run("umount", &[dir], None);
    Ok(Some(
        String::from_utf8(text?).map_err(|_| refuse("sv-setup.toml is not UTF-8 text"))?,
    ))
}

fn unattended(text: &str) -> Result<Plan, InstallError> {
    let f = setup::parse(text).map_err(refuse)?;
    let list = disks::list(Path::new("/sys/block"))?;
    let real = |p: &str| fs::canonicalize(p).ok()?.to_str().map(ToOwned::to_owned);
    let shown: Vec<String> = list.iter().map(Disk::describe).collect();
    let disk = disks::find(&list, &f.disk, &real)
        .map_err(|e| refuse(format!("{e}; disks: {}", shown.join(" | "))))?;
    disks::usable(disk, medium_disk(&list).as_deref()).map_err(refuse)?;
    let source = {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.as_bytes());
        crate::secret::hex(d.as_ref())
    };
    let empty = install::is_empty(&System, disk);
    if !empty && install::installed_by(&System, disk, &source) {
        return Err(refuse(
            "this machine was already installed with this setup file; remove the installation medium and restart (to install again, change the file)",
        ));
    }
    disks::may_erase(empty, &f.disk, f.erase.as_deref()).map_err(refuse)?;
    let config = f.system_config(&cards()?).map_err(refuse)?;
    if !Path::new("/usr/share/zoneinfo")
        .join(config.timezone.as_str())
        .is_file()
    {
        return Err(refuse("there is no such time zone"));
    }
    Ok(Plan {
        language: f.language,
        disk: disk.clone(),
        password_hash: f.password_hash().map_err(refuse)?,
        serial_console: f.serial_console,
        config,
        recovery_key: f.recovery(no_tpm()).map_err(refuse)?,
        finish: f.finish,
        source: Some(source),
    })
}

fn run_install(ui: &mut dyn Ui, p: &Plan) -> Result<(), InstallError> {
    let title = p.language.t("Đang cài đặt", "Installing");
    let mut show = |t: &str| {
        let _ = ui.progress(title, &wizard::progress_words(t, p.language));
        report(t);
    };
    let mut i = Installer {
        runner: &System,
        payload: install::PAYLOAD.into(),
        update_key: crate::UPDATE_KEY.into(),
        progress: &mut show,
    };
    i.install(p)
}

/// One line for the journal and for the first serial port, when there is one: unattended installations are watched there.
#[allow(clippy::print_stderr)]
fn report(line: &str) {
    eprintln!("sv-installer: {line}");
    if !plain_wanted()
        && let Ok(mut port) = fs::OpenOptions::new().write(true).open("/dev/ttyS0")
    {
        let _ = write!(port, "sv-installer: {line}\r\n");
    }
}

fn leave(f: Finish) -> io::Result<()> {
    let verb = if f == Finish::Reboot {
        "reboot"
    } else {
        "poweroff"
    };
    System
        .run("systemctl", &[verb], None)
        .map(drop)
        .map_err(io::Error::other)
}

fn installer_run(ui: &mut dyn Ui, set_lang: &mut dyn FnMut(Lang)) -> io::Result<()> {
    let text = setup_text();
    let unattended_plan = match text {
        Ok(None) => None,
        Ok(Some(t)) => Some(unattended(&t)),
        Err(e) => Some(Err(e)),
    };
    if let Some(p) = unattended_plan {
        let result = p.and_then(|p| run_install(ui, &p).map(|()| p));
        match result {
            Ok(p) => {
                report("finished");
                return leave(p.finish);
            }
            // Stop here: an unattended installation that was refused never turns into something else.
            Err(e) => {
                report(&format!("REFUSED: {e}"));
                ui.message("SR Vault", &[format!("! {e}")])?;
                return leave(Finish::PowerOff);
            }
        }
    }
    loop {
        let l = if ui.menu(
            "Ngôn ngữ / Language",
            &mut Vec::new,
            &["Tiếng Việt".into(), "English".into()],
        )? == 1
        {
            Lang::En
        } else {
            Lang::Vi
        };
        set_lang(l);
        let list = disks::list(Path::new("/sys/block"))?;
        let m = wizard::Machine {
            medium: medium_disk(&list),
            disks: list,
            cards: cards()?,
            has_tpm: no_tpm().is_none(),
            empty: &|d| install::is_empty(&System, d),
            zone_exists: &|z| Path::new("/usr/share/zoneinfo").join(z.as_str()).is_file(),
        };
        let Some(p) = wizard::plan(ui, l, &m)? else {
            continue;
        };
        match run_install(ui, &p) {
            Ok(()) => {
                ui.message(l.t("Xong", "Done"), &[l.t("Đã cài xong. Hãy tháo đĩa cài đặt rồi nhấn Enter để khởi động lại.", "The installation is complete. Remove the medium, then press Enter to restart.").into()])?;
                return leave(p.finish);
            }
            Err(e) => ui.message(
                l.t("Không cài được", "The installation failed"),
                &[format!("! {e}")],
            )?,
        }
    }
}

pub fn installer() -> ExitCode {
    let r = if plain_wanted() {
        installer_run(&mut Plain::default(), &mut |_| {})
    } else {
        Tui::new(Lang::Vi).and_then(|mut ui| {
            // The screen is one object, so its language is set through a cell.
            let lang = std::cell::Cell::new(Lang::Vi);
            let mut shared = Shared {
                ui: &mut ui,
                lang: &lang,
            };
            installer_run(&mut shared, &mut |l| lang.set(l))
        })
    };
    end("sv-installer", r)
}

struct Shared<'a> {
    ui: &'a mut Tui,
    lang: &'a std::cell::Cell<Lang>,
}
impl Ui for Shared<'_> {
    fn menu_while(
        &mut self,
        t: &str,
        v: &mut dyn FnMut(bool) -> Option<Vec<String>>,
        i: &[String],
    ) -> io::Result<Option<usize>> {
        self.ui.lang = self.lang.get();
        self.ui.menu_while(t, v, i)
    }
    fn input(&mut self, t: &str, h: &[String], s: &str, x: bool) -> io::Result<Option<String>> {
        self.ui.lang = self.lang.get();
        self.ui.input(t, h, s, x)
    }
    fn message(&mut self, t: &str, l: &[String]) -> io::Result<()> {
        self.ui.message(t, l)
    }
    fn progress(&mut self, t: &str, l: &str) -> io::Result<()> {
        self.ui.progress(t, l)
    }
    fn end_when_idle(&mut self, on: bool) {
        self.ui.end_when_idle(on);
    }
}
