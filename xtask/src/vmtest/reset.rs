//! The owner lost the phone and the password after the finish: the reset at the console, with key shares.
use super::{RESTART, Test, number_of};
use crate::Res;
use crate::vault::Vault;
use crate::vm::{Kind, Media, Vm};

/// The line of the menu of the console.
const RESET: &str = "Owner lost the phone or the password";

impl Test<'_> {
    pub(super) fn reset(&self) -> Res<()> {
        self.say("UEFI with TPM: the owner lost the phone and the password after the finish");
        let kind = Kind::Uefi;
        let vm = self.install_and_start(kind, "reset")?;
        let (mut vm, mut vault) = self.set_up(vm, kind, "reset", Media::default())?;

        self.action(&mut vm, RESTART, Some("Restart"), "OK")?;
        vm.wait_off(120)?;
        drop(vm);
        let mut vm = self.started(kind, Media::default(), "reset-sealed")?;
        let s = vm.wait_state("Vault: SEALED", 60)?;
        self.check(
            number_of(RESET, &s).is_none(),
            "the console offers no owner reset while the vault is sealed",
        )?;
        vault.unseal(&self.host)?;
        vault.keep_session(&self.host)?;

        let password = Vault::new_password()?;
        let [one, two, three, ..] = vault.shares() else {
            return Err("too few key shares".into());
        };
        self.open_reset(&mut vm)?;
        for value in [one, one] {
            vm.answer("Owner", value)?;
        }
        vm.expect("This share was typed already", 30)?;
        vm.expect("> ", 10)?;
        vm.send(two)?;
        vm.answer("Owner", three)?;
        self.ok("owner reset: a share given twice is refused at once and does not count");

        Self::type_person(&mut vm, "ownr", password.expose())?;
        vm.expect("Check the name first", 60)?;
        vault.owner_unchanged(&self.host)?;
        self.ok("owner reset with a mistyped name is refused and changes nothing");

        // Everybody has left. The shares do not wait for the next person at the console.
        vm.expect("Nobody pressed a key for 5 minutes", 330)?;
        vm.expect("Enter> ", 10)?;
        vm.send("")?;
        vault.owner_unchanged(&self.host)?;
        self.ok("owner reset left alone: after five minutes the typed shares are gone and nothing is changed");

        self.open_reset(&mut vm)?;
        for value in [one, two, three] {
            vm.answer("Owner", value)?;
        }
        Self::type_person(&mut vm, "ownr", password.expose())?;
        vm.expect("Keep the shares, type the name and the password again", 60)?;
        vm.expect("#> ", 10)?;
        vm.send("1")?;
        Self::type_person(&mut vm, "owner", password.expose())?;
        vm.expect("Enrolment code, shown only once: ", 60)?;
        let enrolment = vm.expect("\n", 10)?;
        vm.expect("Enter> ", 10)?;
        vm.send("")?;
        vault.owner_has_ended(&self.host)?;
        self.ok("owner reset with the shares kept and the right name ends the old password, the old phone and the old session");

        vault.take_over(&self.host, password, enrolment.trim())?;
        vault.all_kept(&self.host)?;
        let s = vm.state()?;
        self.check(
            !s.contains("Setup code"),
            "after the owner reset: the new password and the code shown once set up a new second factor; secret, program and settings are the same and no setup code appears",
        )?;
        vm.power_cut()
    }

    /// The menu line, up to the first share.
    pub(super) fn open_reset(&self, vm: &mut Vm<'_>) -> Res<()> {
        let screen = vm.state()?;
        let number = number_of(RESET, &screen).ok_or("no owner reset in the menu")?;
        vm.send(&number.to_string())?;
        vm.pick("Owner", 2)
    }

    /// The name and the password twice.
    pub(super) fn type_person(vm: &mut Vm<'_>, name: &str, password: &str) -> Res<()> {
        for value in [name, password, password] {
            vm.answer("Owner", value)?;
        }
        Ok(())
    }
}
