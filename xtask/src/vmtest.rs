//! Installs from the ISO in virtual machines without internet and checks what the console says.
mod attack;
mod clock;
mod groups;
mod moved;
mod network;
mod next;
mod ntp;
mod reset;
mod restore;
mod servers;
mod upgrade;
mod ways;

use crate::image::{Builder, Server};
use crate::vault::Vault;
use crate::vm::{Host, Kind, Media, Vm};
use crate::{Res, iso, root, say, version};
use groups::{Group, Outcome};
use std::cell::RefCell;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;
use sv_appliance::measure;
use sv_appliance::secret::{SecretText, code};

// Lines of the console menu. Their numbers are read from the screen.
const CLIENTS: &str = "Change allowed networks";
const UNSEAL: &str = "Unseal with key shares";
const UPDATE: &str = "Update from medium (label SVUPDATE)";
const PREVIOUS: &str = "Go back to the previous version";
const RESTART: &str = "Restart";
const POWER_OFF: &str = "Power off";

/// The setup code in what the console shows.
fn setup_code(screen: &str) -> &str {
    screen
        .split_once("Setup code: ")
        .map_or("", |(_, t)| t.get(..23).unwrap_or_default())
}

/// The number that the menu on the screen gives to this line.
fn number_of(line: &str, screen: &str) -> Option<usize> {
    screen.lines().find_map(|l| {
        let (number, name) = l.trim().split_once(") ")?;
        (name.trim() == line).then(|| number.parse().ok())?
    })
}

/// What the settings file says about the key of the data partition.
#[derive(Clone, Copy)]
enum DiskKey {
    /// A recovery key: the TPM gives the key.
    Recovery,
    /// `tpm = "off"`: the key lies on the disk.
    TpmOff,
    /// Neither of the two: a machine with a TPM must refuse this.
    Unsaid,
}

/// What the groups of one run share.
struct Run {
    out: PathBuf,
    password: SecretText,
    recovery: SecretText,
    versions: [String; 3],
    /// The ISO of the release before and the update from it to the version under test, for the group `upgrade`.
    old_iso: Option<PathBuf>,
    new_update: PathBuf,
    /// Disk, firmware variables and TPM of the machine after the good update.
    state: PathBuf,
    started: Instant,
}

/// One group: its own container with its own disk, TPM, network and ports.
struct Test<'a> {
    run: &'a Run,
    host: Host,
    said: RefCell<Outcome>,
    live: PathBuf,
}

pub fn run(args: &[String]) -> Res<()> {
    let out = root().join("build/vm");
    fs::create_dir_all(&out)?;
    let v = version()?;
    let [good, bad] = updates(&v);
    let versions = [&v, &good, &bad].map(ToString::to_string);
    let only = args
        .iter()
        .position(|a| a == "--only")
        .map(|i| args.get(i + 1).map_or("", String::as_str));
    let old_iso = path_argument(args, "--old-iso")?;
    let given = path_argument(args, "--new-update")?;
    let wanted = groups::wanted(only, old_iso.is_some())?;
    let jobs = groups::jobs_argument(args)?;
    if !args.iter().any(|a| a == "--reuse") {
        let b = Builder::new()?;
        let image = b.image(&v, Server::Real)?;
        // Signed with the key of this run. An ISO that trusts another key needs its update from --new-update.
        image.write_bundle(&out.join("new.svu"))?;
        fs::rename(iso::make(&b, &image)?, out.join("test.iso"))?;
        b.image(&good, Server::Real)?
            .write_bundle(&out.join("good.svu"))?;
        b.image(&bad, Server::Broken)?
            .write_bundle(&out.join("bad.svu"))?;
    }
    // Building and booting can be two machines: the files in build/vm are what --reuse takes.
    if args.iter().any(|a| a == "--build-only") {
        say("built: test.iso, good.svu, bad.svu and new.svu");
        return Ok(());
    }
    let new_update = given.unwrap_or_else(|| out.join("new.svu"));
    if wanted
        .iter()
        .any(|g| matches!(g.name, "upgrade" | "next" | "moved"))
        && !new_update.is_file()
    {
        return Err(
            "no update for the upgrade: build without --reuse or give --new-update PATH".into(),
        );
    }
    if only.is_none() && old_iso.is_none() {
        say("not run: upgrade (needs --old-iso PATH)");
    }
    let run = Run {
        old_iso,
        new_update,
        state: out.join("state.tar"),
        out,
        password: code(4)?,
        recovery: code(8)?,
        versions,
        started: Instant::now(),
    };
    fresh_logs(&run.out)?;
    say("the tools of the virtual machines");
    let (cores, free_kib) = crate::vm::prepare()?;
    let jobs = jobs.unwrap_or_else(|| groups::default_jobs(cores, free_kib));
    say(&format!("{} groups, at most {jobs} at once", wanted.len()));
    let results = groups::run(&wanted, jobs, |group, state| run.group(group, state));
    // A copy of a test machine, several gigabytes.
    if run.state.exists() {
        fs::remove_file(&run.state)?;
    }
    let (ok, red) = groups::verdict(&wanted, &results);
    say(&if red.is_empty() {
        format!("vm-test passed, {} checks:", ok.len())
    } else {
        format!("vm-test FAILED, {} checks ok, {} red:", ok.len(), red.len())
    });
    for d in &ok {
        println!("   ok  {d}");
    }
    for r in &red {
        println!("   RED {r}");
    }
    say(&format!("{} s", run.started.elapsed().as_secs()));
    if red.is_empty() {
        Ok(())
    } else {
        Err(format!("FAILED: {}", red.join("; ")).into())
    }
}

/// Serial logs, check lines and the machine state of an earlier run.
fn fresh_logs(out: &Path) -> Res<()> {
    for e in fs::read_dir(out)? {
        let p = e?.path();
        if p.extension().is_some_and(|x| x == "log" || x == "tar") {
            fs::remove_file(p)?;
        }
    }
    Ok(())
}

impl Run {
    fn group(&self, group: &'static Group, state: &dyn Fn()) -> Outcome {
        let test = Host::start(group.name).map(|host| Test {
            run: self,
            host,
            said: RefCell::default(),
            live: self.out.join(format!("checks-{}.log", group.name)),
        });
        match test {
            Ok(t) => {
                if let Err(e) = t.flow(group.name, state) {
                    let e = e.to_string();
                    t.note(format!("   RED {}: {e}", group.name));
                    let first = e.lines().next().unwrap_or_default().to_string();
                    t.said.borrow_mut().red.push(first);
                }
                t.said.take()
            }
            Err(e) => Outcome {
                log: vec![format!("   RED {}: {e}", group.name)],
                red: vec![format!("its container did not start: {e}")],
                ..Outcome::default()
            },
        }
    }
}

/// The file behind an argument. A name without a file is an error: a group that needs it must not pass by being left out.
fn path_argument(args: &[String], name: &str) -> Res<Option<PathBuf>> {
    let Some(at) = args.iter().position(|a| a == name) else {
        return Ok(None);
    };
    let path = args.get(at + 1).map(PathBuf::from);
    path.filter(|p| p.is_file())
        .map(Some)
        .ok_or_else(|| format!("{name} needs the path of a file").into())
}

/// Versions of the good and the bad update. After a release candidate comes the release itself.
fn updates(v: &semver::Version) -> [semver::Version; 2] {
    let first = u64::from(v.pre.is_empty());
    [first, first + 1].map(|n| semver::Version::new(v.major, v.minor, v.patch + n))
}

impl Test<'_> {
    fn flow(&self, group: &str, state: &dyn Fn()) -> Res<()> {
        if !matches!(group, "network" | "attack" | "upgrade" | "next") {
            self.host
                .c
                .copy_in(&self.run.out.join("test.iso"), "/vm/test.iso")?;
        }
        match group {
            "uefi" => self.uefi(state),
            "network" => self.network(),
            "attack" => self.attack(),
            "bios" => self.bios(),
            "vmware" => {
                let firmware = crate::firmware::with_pvscsi()?;
                self.host.c.copy_in(&firmware, crate::vm::PVSCSI_FIRMWARE)?;
                self.vmware()
            }
            "short" => self.short(),
            "reset" => self.reset(),
            "restore" => self.restore(),
            "clock" => self.clock(),
            "upgrade" => {
                let old = self.run.old_iso.as_ref().ok_or("no --old-iso")?;
                self.host.c.copy_in(old, "/vm/old.iso")?;
                self.upgrade()
            }
            "next" => {
                let old = self.run.old_iso.as_ref().ok_or("no --old-iso")?;
                self.host.c.copy_in(old, "/vm/old.iso")?;
                self.next()
            }
            "moved" => {
                let old = self.run.old_iso.as_ref().ok_or("no --old-iso")?;
                self.host.c.copy_in(old, "/vm/old.iso")?;
                self.moved()
            }
            _ => Err("no such group".into()),
        }
    }

    /// A line of this group: kept for its block and written at once, so that a stopped run shows where it was.
    fn note(&self, line: String) {
        let live = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.live)
            .and_then(|mut f| writeln!(f, "{line}"));
        if let Err(e) = live {
            println!("   the line of a group could not be written: {e}");
        }
        self.said.borrow_mut().log.push(line);
    }
    fn say(&self, text: &str) {
        self.note(format!("== {text}"));
    }
    fn ok(&self, what: &str) {
        let seconds = self.run.started.elapsed().as_secs();
        self.note(format!("   ok  {what} ({seconds} s)"));
        self.said.borrow_mut().ok.push((what.to_string(), seconds));
    }
    fn check(&self, good: bool, what: &str) -> Res<()> {
        if !good {
            return Err(format!("FAILED: {what}").into());
        }
        self.ok(what);
        Ok(())
    }
    /// A check that the rest of the run does not depend on: red at the end, after the other checks have run.
    fn check_later(&self, good: bool, what: &str) {
        if good {
            self.ok(what);
        } else {
            self.note(format!("   RED {what}"));
            self.said.borrow_mut().red.push(what.to_string());
        }
    }
    fn log(&self, name: &str) -> PathBuf {
        self.run.out.join(format!("{name}.log"))
    }

    fn setup_medium(&self, kind: Kind, disk_key: DiskKey) -> Res<()> {
        let key = match disk_key {
            DiskKey::Recovery => format!("recovery_key = \"{}\"\n", self.run.recovery.expose()),
            DiskKey::TpmOff => "tpm = \"off\"\n".into(),
            DiskKey::Unsaid => String::new(),
        };
        let text = format!(
            "version = 1\nlanguage = \"en\"\ndisk = \"{}\"\nconsole_password = \"{}\"\nserial_console = true\n{key}timezone = \"Asia/Ho_Chi_Minh\"\nfinish = \"power_off\"\n\
             [network]\nhostname = \"vault\"\naddress = \"10.0.2.50/24\"\ngateway = \"10.0.2.2\"\ndns = [\"10.0.2.3\"]\n[firewall]\nclients = [\"10.0.2.0/24\"]\n",
            kind.disk(),
            self.run.password.expose()
        );
        // Its own file: two groups write one at the same time.
        let f = self
            .run
            .out
            .join(format!("sv-setup-{}.toml", self.host.c.name));
        fs::write(&f, text)?;
        let r = self
            .host
            .medium("/vm/setup.img", "SVSETUP", &f, "sv-setup.toml");
        fs::remove_file(f)?;
        r
    }

    /// Chooses an action of the console and gives the password when it is asked. `next` is the text that follows.
    fn action(&self, vm: &mut Vm<'_>, line: &str, sure: Option<&str>, next: &str) -> Res<()> {
        let screen = vm.state()?;
        let number =
            number_of(line, &screen).ok_or_else(|| format!("no {line:?} in:\n{screen}"))?;
        vm.send(&number.to_string())?;
        if let Some(title) = sure {
            vm.pick(title, 2)?;
        }
        if vm.either(&["--- Console password ---", next], 60)?.0 == 0 {
            vm.expect("> ", 10)?;
            vm.send(self.run.password.expose())?;
            vm.expect(next, 60)?;
        }
        Ok(())
    }

    /// Gives one key share at the console.
    fn give_share(&self, vm: &mut Vm<'_>, share: &str) -> Res<()> {
        self.action(vm, UNSEAL, None, "--- Unseal with key shares ---")?;
        vm.expect("> ", 10)?;
        vm.send(share)?;
        vm.expect("The share was accepted.", 60)?;
        vm.expect("Enter> ", 10)?;
        vm.send("")
    }

    fn opens_at_console(&self, vm: &mut Vm<'_>, vault: &Vault) -> Res<()> {
        vault.open_at_console(&self.host, &mut |share| self.give_share(vm, share))?;
        self.ok("the vault, closed again by the owner, opens with its shares given one by one at the console");
        Ok(())
    }

    /// The chain of one machine: installation, updates and the way back.
    fn uefi(&self, state: &dyn Fn()) -> Res<()> {
        self.say("UEFI with Secure Boot and TPM, unattended");
        let kind = Kind::Uefi;
        self.host.new_machine()?;
        let install = Media {
            iso: Some("/vm/test.iso"),
            second: Some("/vm/setup.img"),
            ..Media::default()
        };

        self.setup_medium(kind, DiskKey::Unsaid)?;
        let log = self.log("uefi-1-refused");
        let mut vm = self.host.boot(kind, install, &log)?;
        let line = vm
            .expect("sv-installer: REFUSED: ", 240)
            .and_then(|_| vm.expect("\n", 10))?;
        vm.power_cut()?;
        self.check(
            line.contains("recovery_key"),
            "installation with a TPM and without a recovery key is refused",
        )?;
        let empty = self
            .host
            .c
            .succeeds(&["cmp", "-n", "1073741824", "/vm/disk.img", "/dev/zero"]);
        self.check(empty, "the refused installation wrote nothing to the disk")?;

        self.setup_medium(kind, DiskKey::Recovery)?;
        let mut vm = self.host.boot(kind, install, &self.log("uefi-2-install"))?;
        vm.expect("sv-installer: finished", 600)?;
        vm.wait_off(120)?;
        drop(vm);
        self.ok("unattended installation from the ISO");

        let mut vm = self.host.boot(kind, install, &self.log("uefi-3-again"))?;
        let line = vm
            .expect("sv-installer: REFUSED: ", 240)
            .and_then(|_| vm.expect("\n", 10))?;
        vm.power_cut()?;
        self.check(
            line.contains("already installed"),
            "the same setup file does not install a second time",
        )?;

        self.host.medium(
            "/vm/good.img",
            "SVUPDATE",
            &self.run.out.join("good.svu"),
            "update.svu",
        )?;
        let mut vm = self.host.boot(
            kind,
            Media {
                iso: None,
                second: Some("/vm/good.img"),
                ..Media::default()
            },
            &self.log("uefi-4-update"),
        )?;
        vm.expect("=== Console ===", 300)?;
        let s = vm.wait_state("https://10.0.2.50/", 60)?;
        vm.picture(&self.run.out.join("console.png"))?;
        self.check(
            s.contains(&format!("SR Vault {}", self.run.versions[0]))
                && s.contains("slot: a")
                && s.contains("host: vault"),
            "first start from the disk, TPM opened the data partition",
        )?;
        self.check(
            !s.contains("LOCKED")
                && !s.contains("Failed services")
                && !s.contains("could not be applied"),
            "no failed service, settings applied",
        )?;
        self.check(
            measure::complete(&self.host.luks_header()?),
            "after the first start the TPM asks for the programs, Secure Boot and the files of the start",
        )?;
        let with_update = Media {
            second: Some("/vm/good.img"),
            ..Media::default()
        };
        let (mut vm, vault) = self.set_up(vm, kind, "uefi", with_update)?;

        self.action(
            &mut vm,
            UPDATE,
            Some("Update from medium (label SVUPDATE)"),
            "OK",
        )?;
        vm.send("")?;
        vm.wait_state("ready, restart needed", 300)?;
        self.action(&mut vm, RESTART, Some("Restart"), "OK")?;
        vm.wait_off(120)?;
        drop(vm);
        let mut vm = self
            .host
            .boot(kind, Media::default(), &self.log("uefi-5-new-version"))?;
        vm.expect("=== Console ===", 300)?;
        let s = vm.wait_state(&format!("{}: active", self.run.versions[1]), 120)?;
        self.check(
            s.contains("slot: b"),
            "a good update starts in the other slot and stays",
        )?;
        self.check(
            self.host.https(8050),
            "HTTPS answers on the address of the machine",
        )?;
        vault.unseal(&self.host)?;
        self.ok("after the update the same vault is there, closed; its shares open it; secret, owner account and settings are as before");
        let closed = [8022, 8080, 8111, 8355].iter().all(|p| !self.host.open(*p));
        self.check(closed, "nothing answers on ports 22, 80, 111 and 5355")?;

        // The other two UEFI groups go on from here, with copies of this disk, TPM and firmware variables.
        self.action(&mut vm, POWER_OFF, Some("Power off"), "OK")?;
        vm.wait_off(120)?;
        drop(vm);
        self.host.save_state(&self.run.state)?;
        state();

        self.host.medium(
            "/vm/bad.img",
            "SVUPDATE",
            &self.run.out.join("bad.svu"),
            "update.svu",
        )?;
        let mut vm = self.host.boot(
            kind,
            Media {
                iso: None,
                second: Some("/vm/bad.img"),
                ..Media::default()
            },
            &self.log("uefi-6-bad-medium"),
        )?;
        vm.expect("=== Console ===", 300)?;
        vm.wait_state("Vault: ", 60)?;

        self.action(
            &mut vm,
            UPDATE,
            Some("Update from medium (label SVUPDATE)"),
            "OK",
        )?;
        vm.send("")?;
        vm.wait_state("ready, restart needed", 300)?;
        self.action(&mut vm, RESTART, Some("Restart"), "OK")?;
        vm.wait_off(120)?;
        drop(vm);
        let mut vm = self
            .host
            .boot(kind, Media::default(), &self.log("uefi-7-bad-version"))?;
        vm.expect("=== Console ===", 300)?;
        vm.wait_state(&format!("{}: on trial", self.run.versions[2]), 60)?;
        self.ok("the bad update starts on trial");
        vm.wait_off(420)?;
        drop(vm);
        let mut vm = self
            .host
            .boot(kind, Media::default(), &self.log("uefi-8-returned"))?;
        vm.expect("=== Console ===", 300)?;
        let s = vm.wait_state("the old version is back", 60)?;
        self.check(
            s.contains(&format!("SR Vault {}", self.run.versions[1])) && s.contains("slot: b"),
            "a bad update goes back to the old version by itself",
        )?;
        vault.unseal(&self.host)?;
        self.ok("after the way back the same vault is there, closed; its shares open it; secret, owner account and settings are as before");
        self.opens_at_console(&mut vm, &vault)?;
        self.action(&mut vm, POWER_OFF, Some("Power off"), "OK")?;
        vm.wait_off(120)
    }

    /// First setup of the real server with the code from the console, which shows it until the finish of the setup. The
    /// server restarts the machine on the way, so the caller gets the machine that runs after it.
    /// `after`: what the machine has after that restart, for example the update medium that stays plugged in.
    fn set_up<'a>(
        &'a self,
        mut vm: Vm<'a>,
        kind: Kind,
        name: &str,
        after: Media<'_>,
    ) -> Res<(Vm<'a>, Vault)> {
        self.check(
            self.host.https(8050),
            "HTTPS answers on the address of the machine",
        )?;
        self.check_later(
            self.host.has_ui(8050),
            "the server gives the browser interface, not the placeholder",
        );
        self.host
            .web_picture(8050, &self.run.out.join("web-first-setup.png"))?;
        let s = vm.wait_state("Setup code: ", 60)?;
        let mut vault = Vault::begin(&self.host, setup_code(&s))?;
        let s = vm.state()?;
        let shown = s.contains("Setup code: ");
        vm.wait_off(120)?;
        drop(vm);
        let log = self.log(&format!("{name}-setup-restart"));
        let mut vm = self.host.boot(kind, after, &log)?;
        vm.expect("=== Console ===", 300)?;
        let s = vm.wait_state("Setup code: ", 60)?;
        vault.finish(&self.host, setup_code(&s))?;
        self.ok(
            "the vault is set up in six steps with the setup code from the console: a wrong code is refused, no secret is shown before the finish, the server restarts the machine and the shares open it; the owner signs in with a second factor and changes settings, a program reads its secret",
        );
        let s = vm.state()?;
        self.check(
            shown && !s.contains("Setup code"),
            "the console shows the setup code until the finish, and none after it, and the old code is refused",
        )?;
        Ok((vm, vault))
    }

    fn opens_by_itself(&self, kind: Kind, log: &str, what: &str) -> Res<()> {
        let mut vm = self.host.boot(kind, Media::default(), &self.log(log))?;
        vm.expect("=== Console ===", 300)?;
        let s = vm.wait_state("https://10.0.2.50/", 60)?;
        self.check(!s.contains("LOCKED") && !s.contains("KHÓA"), what)?;
        vm.power_cut()
    }

    fn install_and_start(&self, kind: Kind, name: &str) -> Res<Vm<'_>> {
        self.install_from(kind, name, "/vm/test.iso", Media::default())
    }

    /// A new machine from an ISO. `start`: what it has when it starts from its disk.
    fn install_from(&self, kind: Kind, name: &str, iso: &str, start: Media<'_>) -> Res<Vm<'_>> {
        self.host.new_machine()?;
        let disk_key = if kind.tpm().is_some() {
            DiskKey::Recovery
        } else {
            DiskKey::TpmOff
        };
        self.setup_medium(kind, disk_key)?;
        let install = Media {
            iso: Some(iso),
            second: Some("/vm/setup.img"),
            clock: start.clock,
            ..Media::default()
        };
        let log = self.log(&format!("{name}-1-install"));
        let mut vm = self.host.boot(kind, install, &log)?;
        vm.expect("sv-installer: finished", 600)?;
        vm.wait_off(120)?;
        drop(vm);
        self.ok(&format!("{name}: unattended installation from the ISO"));

        let log = self.log(&format!("{name}-2-start"));
        let mut vm = self.host.boot(kind, start, &log)?;
        vm.expect("=== Console ===", 300)?;
        let s = vm.wait_state("https://10.0.2.50/", 60)?;
        vm.picture(&self.run.out.join(format!("{name}.png")))?;
        self.check(
            s.contains("slot: a")
                && s.contains("host: vault")
                && !s.contains("LOCKED")
                && !s.contains("Failed services")
                && !s.contains("could not be applied"),
            &format!("{name}: start from the disk, data open, no failed service, settings applied"),
        )?;
        Ok(vm)
    }

    /// The first quarter of an hour of a new machine, for a machine without /dev/kvm.
    fn short(&self) -> Res<()> {
        self.say("UEFI with TPM: installation, first start, set up, first secret");
        let vm = self.install_and_start(Kind::Uefi, "short")?;
        let (mut vm, vault) = self.set_up(vm, Kind::Uefi, "short", Media::default())?;
        self.opens_at_console(&mut vm, &vault)?;
        vm.power_cut()
    }

    fn vmware(&self) -> Res<()> {
        self.say("the devices of VMware with UEFI and TPM, then without the TPM");
        let mut vm = self.install_and_start(Kind::Vmware, "vmware-tpm")?;
        self.check(
            measure::complete(&self.host.luks_header()?),
            "vmware-tpm: after the first start the TPM asks for the programs, Secure Boot and the files of the start",
        )?;
        self.action(&mut vm, POWER_OFF, Some("Power off"), "OK")?;
        vm.wait_off(120)?;
        drop(vm);
        self.opens_by_itself(
            Kind::Vmware,
            "vmware-tpm-3-again",
            "vmware-tpm: the next start opens the data without anybody",
        )?;

        let log = self.log("vmware-tpm-4-without");
        let mut vm = self.host.boot(Kind::VmwareNoTpm, Media::default(), &log)?;
        self.locked_until_recovery(&mut vm, "vmware-tpm: moved without its TPM")?;
        vm.power_cut()?;

        let mut vm = self.install_and_start(Kind::VmwareNoTpm, "vmware-no-tpm")?;
        self.action(&mut vm, RESTART, Some("Restart"), "OK")?;
        vm.wait_off(120)?;
        drop(vm);
        self.opens_by_itself(
            Kind::VmwareNoTpm,
            "vmware-no-tpm-3-again",
            "vmware-no-tpm: after a restart the key from the disk opens the data",
        )
    }

    /// The language is one of the settings on the closed partition: the console speaks Vietnamese until it is open.
    fn locked_until_recovery(&self, vm: &mut Vm<'_>, case: &str) -> Res<()> {
        vm.expect("KHÓA", 400)?;
        vm.expect("#> ", 30)?;
        self.ok(&format!("{case} the data partition stays locked"));
        vm.send("2")?;
        vm.answer(
            "Mở phân vùng dữ liệu bằng khóa khôi phục",
            self.run.recovery.expose(),
        )?;
        vm.expect("Enter> ", 120)?;
        vm.send("")?;
        let s = vm.wait_state("https://10.0.2.50/", 120)?;
        self.check(
            !s.contains("LOCKED") && !s.contains("KHÓA"),
            &format!("{case} the recovery key opens it"),
        )
    }

    fn bios(&self) -> Res<()> {
        self.say("BIOS without TPM, screens of the installer over the serial port");
        self.host.new_machine()?;
        let mut vm = self.host.boot(
            Kind::Bios,
            Media {
                iso: Some("/vm/test.iso"),
                second: None,
                ..Media::default()
            },
            &self.log("bios-1-install"),
        )?;
        // The second line of the boot menu, typed blind: the keys wait in the buffer until GRUB runs.
        let mut tries = 0;
        while vm.either(&["=== Ng"], 1).is_err() {
            tries += 1;
            if tries > 200 {
                return Err("the installer did not start".into());
            }
            if tries < 25 {
                vm.monitor("sendkey down")?;
                vm.monitor("sendkey ret")?;
            }
        }
        vm.expect("#> ", 10)?;
        vm.send("2")?;
        vm.pick("Install on which disk?", 1)?;
        let text = vm
            .expect("Type the name of the disk to agree: ", 30)
            .and_then(|_| vm.expect("\r", 10))?;
        vm.expect("> ", 10)?;
        vm.send(text.trim())?;
        vm.answer("Host name", "vault.example.internal")?;
        vm.pick("IP address", 1)?;
        vm.answer("IP address", "10.0.2.50/24")?;
        vm.answer("Gateway", "10.0.3.1")?;
        // The screen comes again with the reason above the line.
        vm.expect("! gateway: is not in the subnet of the address", 10)?;
        vm.expect("> ", 10)?;
        vm.send("10.0.2.2")?;
        vm.answer("VLAN", "0")?;
        vm.answer("DNS servers", "10.0.2.3")?;
        vm.answer("Time servers (NTP)", "-")?;
        vm.answer("Time zone", "")?;
        vm.answer("Allowed networks", "10.0.2.0/24")?;
        vm.answer("Console password", self.run.password.expose())?;
        vm.answer("Console password", self.run.password.expose())?;
        vm.pick("Console on serial port COM1 too?", 2)?;
        vm.expect("There is no TPM 2.0", 30)?;
        vm.expect("Enter> ", 10)?;
        vm.send("")?;
        vm.pick("Summary", 2)?;
        vm.expect("The installation is complete", 600)?;
        vm.expect("Enter> ", 10)?;
        vm.send("")?;
        vm.wait_off(120)?;
        drop(vm);
        self.ok("installation with the screens over the serial port; a gateway outside of the subnet is refused");

        let mut vm = self
            .host
            .boot(Kind::Bios, Media::default(), &self.log("bios-2-start"))?;
        vm.expect("=== Console ===", 300)?;
        let s = vm.wait_state("https://10.0.2.50/", 60)?;
        self.check(
            s.contains("host: vault.example.internal")
                && !s.contains("Failed services")
                && !s.contains("LOCKED"),
            "start from the disk with BIOS, key from the disk",
        )?;
        self.action(&mut vm, POWER_OFF, Some("Power off"), "OK")?;
        vm.wait_off(120)
    }
}

#[cfg(test)]
mod tests {
    use super::path_argument;
    use super::{RESTART, UPDATE, number_of, updates};

    #[test]
    fn the_number_of_a_menu_line_comes_from_the_screen() {
        let screen = "07:35  1) Show\n  5) Update from medium (label SVUPDATE)\n  9) Restart\n#> ";
        assert_eq!(number_of(UPDATE, screen), Some(5));
        assert_eq!(number_of(RESTART, screen), Some(9));
        assert_eq!(number_of("Power off", screen), None);
    }

    #[test]
    fn a_file_argument_without_a_file_is_an_error() {
        let args = |a: &[&str]| a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let here = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        let given = path_argument(&args(&["--old-iso", here]), "--old-iso");
        assert!(given.is_ok_and(|p| p.is_some_and(|p| p.ends_with("Cargo.toml"))));
        assert!(path_argument(&args(&["--reuse"]), "--old-iso").is_ok_and(|p| p.is_none()));
        for bad in [&["--old-iso"][..], &["--old-iso", "/no/such.iso"]] {
            assert!(path_argument(&args(bad), "--old-iso").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn after_a_candidate_comes_its_release() {
        for (from, good, bad) in [
            ("0.1.0-rc.1", "0.1.0", "0.1.1"),
            ("0.1.0", "0.1.1", "0.1.2"),
        ] {
            let v: semver::Version = from.parse().unwrap_or(semver::Version::new(9, 9, 9));
            let u = updates(&v);
            assert_eq!(u.each_ref().map(ToString::to_string), [good, bad]);
            assert!(v < u[0] && u[0] < u[1]);
        }
    }
}
