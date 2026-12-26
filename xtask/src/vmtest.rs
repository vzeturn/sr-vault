//! Installs from the ISO in virtual machines without internet and checks what the console says.
use crate::image::{Builder, Server};
use crate::vault::Vault;
use crate::vm::{Host, Kind, Media, Vm};
use crate::{Res, iso, root, say, version};
use std::cell::RefCell;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;
use sv_appliance::measure;
use sv_appliance::secret::{SecretText, code};
use sv_appliance::slots::ROOT_B;

// Lines of the console menu. Their numbers are read from the screen.
const NETWORK: &str = "Change network";
const CLIENTS: &str = "Change allowed networks";
const UNSEAL: &str = "Unseal with key shares";
const UPDATE: &str = "Update from medium (label SVUPDATE)";
const PREVIOUS: &str = "Go back to the previous version";
const RESTART: &str = "Restart";
const POWER_OFF: &str = "Power off";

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

struct Test {
    host: Host,
    out: PathBuf,
    password: SecretText,
    recovery: SecretText,
    versions: [String; 3],
    done: RefCell<Vec<String>>,
    red: RefCell<Vec<String>>,
    started: Instant,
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
    if only.is_some_and(|o| !["uefi", "vmware", "bios", "short"].contains(&o)) {
        return Err("--only needs uefi, vmware, bios or short".into());
    }
    if !args.iter().any(|a| a == "--reuse") {
        let b = Builder::new()?;
        let image = b.image(&v, Server::Real)?;
        fs::rename(iso::make(&b, &image)?, out.join("test.iso"))?;
        b.image(&good, Server::Real)?
            .write_bundle(&out.join("good.svu"))?;
        b.image(&bad, Server::Broken)?
            .write_bundle(&out.join("bad.svu"))?;
    }
    // Building and booting can be two machines: the files in build/vm are what --reuse takes.
    if args.iter().any(|a| a == "--build-only") {
        say("built: test.iso, good.svu and bad.svu");
        return Ok(());
    }
    let t = Test {
        host: Host::start()?,
        out,
        password: code(4)?,
        recovery: code(8)?,
        versions,
        done: RefCell::default(),
        red: RefCell::default(),
        started: Instant::now(),
    };
    t.host.c.copy_in(&t.out.join("test.iso"), "/vm/test.iso")?;
    let wanted = |part: &str| only.is_none_or(|o| o == part);
    if only == Some("short") {
        t.short()?;
    }
    // One red kind of machine must not hide the others. VMware last: it builds its firmware first.
    if wanted("uefi") {
        t.part("UEFI", t.uefi());
    }
    if wanted("bios") {
        t.part("BIOS", t.bios());
    }
    if wanted("vmware") {
        let firmware = crate::firmware::with_pvscsi()
            .and_then(|f| t.host.c.copy_in(&f, crate::vm::PVSCSI_FIRMWARE));
        t.part("VMware", firmware.and_then(|()| t.vmware()));
    }
    let red = t.red.borrow();
    say(&format!(
        "vm-test {}, {} checks:",
        if red.is_empty() { "passed" } else { "FAILED" },
        t.done.borrow().len() + red.len()
    ));
    for d in t.done.borrow().iter() {
        println!("   ok  {d}");
    }
    for r in red.iter() {
        println!("   RED {r}");
    }
    if red.is_empty() {
        Ok(())
    } else {
        Err(format!("FAILED: {}", red.join("; ")).into())
    }
}

/// Versions of the good and the bad update. After a release candidate comes the release itself.
fn updates(v: &semver::Version) -> [semver::Version; 2] {
    let first = u64::from(v.pre.is_empty());
    [first, first + 1].map(|n| semver::Version::new(v.major, v.minor, v.patch + n))
}

impl Test {
    fn ok(&self, what: &str) {
        let line = format!("{what} ({} s)", self.started.elapsed().as_secs());
        println!("   ok  {line}");
        self.done.borrow_mut().push(line);
    }
    fn check(&self, good: bool, what: &str) -> Res<()> {
        if !good {
            return Err(format!("FAILED: {what}").into());
        }
        self.ok(what);
        Ok(())
    }
    /// The error of one kind of machine is red at the end; the other kinds still run.
    fn part(&self, name: &str, result: Res<()>) {
        if let Err(e) = result {
            println!("   RED {name}: {e}");
            let first = e.to_string().lines().next().unwrap_or_default().to_string();
            self.red.borrow_mut().push(format!("{name}: {first}"));
        }
    }
    /// A check that the rest of the run does not depend on: red at the end, after the other checks have run.
    fn check_later(&self, good: bool, what: &str) {
        if good {
            self.ok(what);
        } else {
            println!("   RED {what}");
            self.red.borrow_mut().push(what.to_string());
        }
    }
    fn log(&self, name: &str) -> PathBuf {
        self.out.join(format!("{name}.log"))
    }
    fn fresh_logs(&self, start: &str) -> Res<()> {
        for e in fs::read_dir(&self.out)? {
            let p = e?.path();
            if p.extension().is_some_and(|x| x == "log")
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(start))
            {
                fs::remove_file(p)?;
            }
        }
        Ok(())
    }

    fn setup_medium(&self, kind: Kind, disk_key: DiskKey) -> Res<()> {
        let key = match disk_key {
            DiskKey::Recovery => format!("recovery_key = \"{}\"\n", self.recovery.expose()),
            DiskKey::TpmOff => "tpm = \"off\"\n".into(),
            DiskKey::Unsaid => String::new(),
        };
        let text = format!(
            "version = 1\nlanguage = \"en\"\ndisk = \"{}\"\nconsole_password = \"{}\"\nserial_console = true\n{key}timezone = \"Asia/Ho_Chi_Minh\"\nfinish = \"power_off\"\n\
             [network]\nhostname = \"vault\"\naddress = \"10.0.2.50/24\"\ngateway = \"10.0.2.2\"\ndns = [\"10.0.2.3\"]\n[firewall]\nclients = [\"10.0.2.0/24\"]\n",
            kind.disk(),
            self.password.expose()
        );
        let f = self.out.join("sv-setup.toml");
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
            vm.send(self.password.expose())?;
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

    fn change_address(&self, vm: &mut Vm<'_>, address: &str) -> Res<()> {
        self.action(vm, NETWORK, None, "--- Host name ---")?;
        vm.expect("> ", 10)?;
        vm.send("")?;
        vm.pick("IP address", 1)?;
        vm.answer("IP address", address)?;
        for title in ["Gateway", "VLAN", "DNS servers", "Time servers (NTP)"] {
            vm.answer(title, "")?;
        }
        Ok(())
    }

    fn uefi(&self) -> Res<()> {
        say("UEFI with Secure Boot and TPM, unattended");
        self.fresh_logs("uefi")?;
        let kind = Kind::Uefi;
        self.host.new_machine()?;
        let install = Media {
            iso: Some("/vm/test.iso"),
            second: Some("/vm/setup.img"),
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
            &self.out.join("good.svu"),
            "update.svu",
        )?;
        let mut vm = self.host.boot(
            kind,
            Media {
                iso: None,
                second: Some("/vm/good.img"),
            },
            &self.log("uefi-4-update"),
        )?;
        vm.expect("=== Console ===", 300)?;
        let s = vm.wait_state("https://10.0.2.50/", 60)?;
        vm.picture(&self.out.join("console.png"))?;
        self.check(
            s.contains(&format!("SR Vault {}", self.versions[0]))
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
        let vault = self.set_up(&mut vm)?;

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
        let s = vm.wait_state(&format!("{}: active", self.versions[1]), 120)?;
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

        for (slot, version) in [("slot: a", 0), ("slot: b", 1)] {
            let title = "Go back to the previous version";
            self.action(&mut vm, PREVIOUS, Some(title), "OK")?;
            vm.wait_off(120)?;
            drop(vm);
            let log = self.log(&format!("uefi-5-previous-{version}"));
            vm = self.host.boot(kind, Media::default(), &log)?;
            vm.expect("=== Console ===", 300)?;
            // A closed data partition would show no address.
            let s = vm.wait_state("https://10.0.2.50/", 60)?;
            let wanted = format!("SR Vault {}", self.versions[version]);
            self.check(
                s.contains(slot) && s.contains(&wanted) && !s.contains("LOCKED"),
                "the previous version starts and the TPM opens the data for it",
            )?;
        }

        self.change_address(&mut vm, "10.0.2.3/24")?;
        let answer = vm.expect("Enter> ", 60)?;
        vm.send("")?;
        self.check(
            answer.contains("Change network: !"),
            "an address that another machine uses is refused",
        )?;
        self.check(
            self.host.https(8050),
            "the old address still answers after the refusal",
        )?;

        self.change_address(&mut vm, "10.0.2.60/24")?;
        vm.expect("=== Change network ===", 60)?;
        vm.expect("#> ", 60)?;
        let mut there = false;
        for _ in 0..20 {
            there = there || self.host.https(8060);
        }
        self.check(
            there && !self.host.https(8050),
            "the new address answers and the old one is gone",
        )?;
        let changed = Instant::now();
        while !self.host.https(8050) {
            if changed.elapsed() > self.host.scale(180) {
                return Err("FAILED: the old address did not return without a confirmation".into());
            }
        }
        self.check(
            !self.host.https(8060),
            &format!(
                "without confirmation the old address returned by itself after about {} s",
                changed.elapsed().as_secs()
            ),
        )?;
        vm.send("2")?;
        vm.expect("Enter> ", 30)?;
        vm.send("")?;

        self.change_address(&mut vm, "10.0.2.60/24")?;
        vm.pick("Change network", 1)?;
        vm.expect("Enter> ", 60)?;
        vm.send("")?;
        vm.wait_state("https://10.0.2.60/", 60)?;
        self.check(self.host.https(8060), "a confirmed address stays")?;
        self.change_address(&mut vm, "10.0.2.50/24")?;
        vm.pick("Change network", 1)?;
        vm.expect("Enter> ", 60)?;
        vm.send("")?;
        vm.wait_state("https://10.0.2.50/", 60)?;

        self.action(&mut vm, CLIENTS, None, "--- Allowed networks ---")?;
        vm.expect("> ", 10)?;
        vm.send("10.99.0.0/16")?;
        vm.expect("=== Change network ===", 60)?;
        vm.expect("#> ", 60)?;
        self.check(
            !self.host.https(8050),
            "a client network without the own computer locks it out",
        )?;
        vm.power_cut()?;
        self.host.medium(
            "/vm/bad.img",
            "SVUPDATE",
            &self.out.join("bad.svu"),
            "update.svu",
        )?;
        let mut vm = self.host.boot(
            kind,
            Media {
                iso: None,
                second: Some("/vm/bad.img"),
            },
            &self.log("uefi-6-after-power-cut"),
        )?;
        vm.expect("=== Console ===", 300)?;
        vm.wait_state("Vault: ", 60)?;
        let mut there = false;
        for _ in 0..10 {
            there = there || self.host.https(8050);
        }
        self.check(
            there,
            "after a power cut before the confirmation the old settings are back",
        )?;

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
        vm.wait_state(&format!("{}: on trial", self.versions[2]), 60)?;
        self.ok("the bad update starts on trial");
        vm.wait_off(420)?;
        drop(vm);
        let mut vm = self
            .host
            .boot(kind, Media::default(), &self.log("uefi-8-returned"))?;
        vm.expect("=== Console ===", 300)?;
        let s = vm.wait_state("the old version is back", 60)?;
        self.check(
            s.contains(&format!("SR Vault {}", self.versions[1])) && s.contains("slot: b"),
            "a bad update goes back to the old version by itself",
        )?;
        vault.unseal(&self.host)?;
        self.ok("after the way back the same vault is there, closed; its shares open it; secret, owner account and settings are as before");
        self.opens_at_console(&mut vm, &vault)?;
        self.action(&mut vm, POWER_OFF, Some("Power off"), "OK")?;
        vm.wait_off(120)?;
        drop(vm);

        self.changed_disk()?;

        // Another TPM is what a copied disk meets.
        self.host.new_tpm()?;
        let mut vm = self
            .host
            .boot(kind, Media::default(), &self.log("uefi-13-other-tpm"))?;
        self.locked_until_recovery(&mut vm, "with another TPM")?;
        vm.power_cut()?;
        self.opens_by_itself(
            kind,
            "uefi-14-new-tpm",
            "from then on the other TPM opens it",
        )
    }

    /// First setup of the real server with the code from the console, which then is gone.
    fn set_up(&self, vm: &mut Vm<'_>) -> Res<Vault> {
        self.check(
            self.host.https(8050),
            "HTTPS answers on the address of the machine",
        )?;
        self.check_later(
            self.host.has_ui(8050),
            "the server gives the browser interface, not the placeholder",
        );
        self.host
            .web_picture(8050, &self.out.join("web-first-setup.png"))?;
        let s = vm.wait_state("Setup code: ", 60)?;
        let code = s
            .split_once("Setup code: ")
            .map_or("", |(_, t)| t.get(..23).unwrap_or_default());
        let vault = Vault::set_up(&self.host, code)?;
        self.ok(
            "the vault is set up with the setup code from the console, a wrong code is refused; the owner signs in with a second factor and changes settings, a program reads its secret",
        );
        let s = vm.state()?;
        self.check(
            !s.contains("Setup code"),
            "after the setup the console shows no setup code",
        )?;
        Ok(vault)
    }

    fn opens_by_itself(&self, kind: Kind, log: &str, what: &str) -> Res<()> {
        let mut vm = self.host.boot(kind, Media::default(), &self.log(log))?;
        vm.expect("=== Console ===", 300)?;
        let s = vm.wait_state("https://10.0.2.50/", 60)?;
        self.check(!s.contains("LOCKED") && !s.contains("KHÓA"), what)?;
        vm.power_cut()
    }

    /// Attack: somebody changes the disk of the switched-off machine and starts it with its own TPM. Slot b is the current one.
    fn changed_disk(&self) -> Res<()> {
        const CONFIG: &str = "EFI/debian/grub.cfg";
        const INITRD: &str = "sv/b/initrd.img";
        let h = &self.host;
        let locked = |log: &str, what: &str| -> Res<()> {
            let mut vm = h.boot(Kind::Uefi, Media::default(), &self.log(log))?;
            vm.expect("KHÓA", 400)?;
            vm.expect("#> ", 30)?;
            self.ok(what);
            vm.power_cut()
        };

        // One word that changes nothing: what is refused is the difference, not a word that somebody thought of.
        h.esp_get(CONFIG, "/vm/grub.cfg")?;
        h.c.run(&["cp", "/vm/grub.cfg", "/vm/changed"])?;
        h.c.run(&["sed", "-i", "s/ quiet / quiet sv.test=1 /", "/vm/changed"])?;
        if h.c.succeeds(&["cmp", "-s", "/vm/grub.cfg", "/vm/changed"]) {
            return Err("the command line was not changed".into());
        }
        h.esp_put("/vm/changed", CONFIG)?;
        locked(
            "uefi-9-command-line",
            "attack: with a changed command line the data partition stays locked",
        )?;
        h.esp_put("/vm/grub.cfg", CONFIG)?;

        h.esp_get(INITRD, "/vm/initrd")?;
        h.c.run(&["cp", "/vm/initrd", "/vm/changed"])?;
        h.c.run(&["truncate", "-s", "+4", "/vm/changed"])?;
        h.esp_put("/vm/changed", INITRD)?;
        locked(
            "uefi-10-initramfs",
            "attack: with a changed initramfs the data partition stays locked",
        )?;
        h.esp_put("/vm/initrd", INITRD)?;

        h.flip(ROOT_B, 0)?;
        let mut vm = h.boot(Kind::Uefi, Media::default(), &self.log("uefi-11-root"))?;
        vm.expect("dm-verity device corrupted", 300)?;
        self.ok("attack: a changed root file system does not start");
        vm.power_cut()?;
        h.flip(ROOT_B, 0)?;

        self.opens_by_itself(
            Kind::Uefi,
            "uefi-12-as-before",
            "the disk as it was before opens again without a key",
        )
    }

    /// Unattended installation and first start; gives the state of the console.
    fn install_and_start(&self, kind: Kind, name: &str) -> Res<Vm<'_>> {
        self.host.new_machine()?;
        let disk_key = if kind.tpm().is_some() {
            DiskKey::Recovery
        } else {
            DiskKey::TpmOff
        };
        self.setup_medium(kind, disk_key)?;
        let install = Media {
            iso: Some("/vm/test.iso"),
            second: Some("/vm/setup.img"),
        };
        let log = self.log(&format!("{name}-1-install"));
        let mut vm = self.host.boot(kind, install, &log)?;
        vm.expect("sv-installer: finished", 600)?;
        vm.wait_off(120)?;
        drop(vm);
        self.ok(&format!("{name}: unattended installation from the ISO"));

        let log = self.log(&format!("{name}-2-start"));
        let mut vm = self.host.boot(kind, Media::default(), &log)?;
        vm.expect("=== Console ===", 300)?;
        let s = vm.wait_state("https://10.0.2.50/", 60)?;
        vm.picture(&self.out.join(format!("{name}.png")))?;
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
        say("UEFI with TPM: installation, first start, set up, first secret");
        self.fresh_logs("short")?;
        let mut vm = self.install_and_start(Kind::Uefi, "short")?;
        let vault = self.set_up(&mut vm)?;
        self.opens_at_console(&mut vm, &vault)?;
        vm.power_cut()
    }

    fn vmware(&self) -> Res<()> {
        say("the devices of VMware with UEFI and TPM, then without the TPM");
        self.fresh_logs("vmware")?;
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
            self.recovery.expose(),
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
        say("BIOS without TPM, screens of the installer over the serial port");
        self.fresh_logs("bios")?;
        self.host.new_machine()?;
        let mut vm = self.host.boot(
            Kind::Bios,
            Media {
                iso: Some("/vm/test.iso"),
                second: None,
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
        vm.answer("Console password", self.password.expose())?;
        vm.answer("Console password", self.password.expose())?;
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
    use super::{RESTART, UPDATE, number_of, updates};

    #[test]
    fn the_number_of_a_menu_line_comes_from_the_screen() {
        let screen = "07:35  1) Show\n  5) Update from medium (label SVUPDATE)\n  9) Restart\n#> ";
        assert_eq!(number_of(UPDATE, screen), Some(5));
        assert_eq!(number_of(RESTART, screen), Some(9));
        assert_eq!(number_of("Power off", screen), None);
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
