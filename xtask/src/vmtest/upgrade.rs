//! The upgrade of installations of 0.1.0-rc.2: one whose owner was made and never signed in, one hour and more than a
//! day old, and one that is in use.
use super::{POWER_OFF, PREVIOUS, RESTART, Test, UPDATE, setup_code};
use crate::Res;
use crate::vault::Vault;
use crate::vm::{Kind, Media, Vm};

const OLD: &str = "0.1.0-rc.2";
const OLD_ISO: &str = "/vm/old.iso";
const NEW: &str = "/vm/new.img";

impl Test<'_> {
    pub(super) fn upgrade(&self) -> Res<()> {
        self.host
            .medium(NEW, "SVUPDATE", &self.run.new_update, "update.svu")?;
        self.upgrade_stuck(Kind::Uefi)?;
        self.upgrade_in_use(Kind::Uefi)
    }

    fn upgrade_stuck(&self, kind: Kind) -> Res<()> {
        self.say("0.1.0-rc.2, the owner made and never signed in");
        let mut vm = self.install_from(kind, "rc2", OLD_ISO, Media::default())?;
        let s = vm.wait_state("Setup code: ", 60)?;
        self.check(
            s.contains(&format!("SR Vault {OLD}")),
            "the stuck installation runs 0.1.0-rc.2",
        )?;
        let stuck = Vault::stuck(&self.host, setup_code(&s))?;
        self.switch_off(vm)?;
        let state = self.run.out.join("stuck.tar");
        self.host.save_state(&state)?;

        // The age of the installation at the upgrade: the clock of the machine and of the phone go on by so much.
        for (when, later, log) in [
            ("one hour later", 3600, "rc2-hour"),
            ("a day later", 25 * 3600, "rc2-day"),
        ] {
            self.say(&format!("upgraded {when}"));
            self.host.load_state(&state)?;
            self.host.phone.set(later);
            let mut vault = stuck.copy();
            let at = Media {
                clock: later,
                ..Media::default()
            };
            let mut vm = self.update_to_new(kind, at, log)?;
            vault.opens_for_setup(&self.host)?;
            let s = vm.wait_state("Setup code: ", 60)?;
            self.ok(&format!(
                "upgraded {when}: the setup is open again and the console shows the setup code"
            ));
            vault.second_factor(&self.host, setup_code(&s))?;
            vm.wait_off(120)?;
            drop(vm);
            let mut vm = self.started(kind, at, &format!("{log}-setup-restart"))?;
            let s = vm.wait_state("Setup code: ", 60)?;
            vault.finish(&self.host, setup_code(&s))?;
            let s = vm.state()?;
            self.check(
                !s.contains("Setup code"),
                &format!("upgraded {when}: the six steps go to the end with the shares and the password of before, and the console shows no setup code after it"),
            )?;
            vm.power_cut()?;
        }
        self.host.phone.set(0);
        std::fs::remove_file(&state)?;
        Ok(())
    }

    fn upgrade_in_use(&self, kind: Kind) -> Res<()> {
        self.say("0.1.0-rc.2 in use");
        let mut vm = self.install_from(kind, "rc2-used", OLD_ISO, Media::default())?;
        let s = vm.wait_state("Setup code: ", 60)?;
        let code = setup_code(&s).to_string();
        let vault = Vault::in_use(&self.host, &code)?;
        self.switch_off(vm)?;
        let mut vm = self.update_to_new(kind, Media::default(), "rc2-used-update")?;
        vault.unseal(&self.host)?;
        vault.stays_strict(&self.host, &code)?;
        let s = vm.state()?;
        self.check(
            s.contains("Vault: unsealed") && !s.contains("Setup code"),
            "a vault of 0.1.0-rc.2 in use stays strict after the upgrade: same secret, owner and settings, no setup code",
        )?;
        self.action(
            &mut vm,
            PREVIOUS,
            Some("Go back to the previous version"),
            "OK",
        )?;
        vm.wait_off(120)?;
        drop(vm);
        let mut vm = self.started(kind, Media::default(), "rc2-used-back")?;
        vm.wait_state(&format!("SR Vault {OLD}"), 60)?;
        vault.unseal(&self.host)?;
        self.ok("the way back to 0.1.0-rc.2 opens the same vault");
        vm.power_cut()
    }

    /// Starts from the disk and waits for the console.
    pub(super) fn started(&self, kind: Kind, media: Media<'_>, log: &str) -> Res<Vm<'_>> {
        let mut vm = self.host.boot(kind, media, &self.log(log))?;
        vm.expect("=== Console ===", 300)?;
        Ok(vm)
    }

    pub(super) fn switch_off(&self, mut vm: Vm<'_>) -> Res<()> {
        self.action(&mut vm, POWER_OFF, Some("Power off"), "OK")?;
        vm.wait_off(120)
    }

    /// The version under test from the update medium, then the start of it.
    pub(super) fn update_to_new(&self, kind: Kind, at: Media<'_>, log: &str) -> Res<Vm<'_>> {
        let medium = Media {
            second: Some(NEW),
            ..at
        };
        self.update_with(kind, medium, at, log)
    }

    /// `medium`: the start with the update in the machine, `at`: the starts after it.
    pub(super) fn update_with(
        &self,
        kind: Kind,
        medium: Media<'_>,
        at: Media<'_>,
        log: &str,
    ) -> Res<Vm<'_>> {
        let mut vm = self.started(kind, medium, &format!("{log}-medium"))?;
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
        let mut vm = self.started(kind, at, &format!("{log}-new"))?;
        vm.wait_state(&format!("{}: active", self.run.versions[0]), 120)?;
        Ok(vm)
    }
}
