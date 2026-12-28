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
        self.type_reset(&mut vm, [one, one, two], password.expose())?;
        vm.expect("The shares or the name of the owner are not right", 60)?;
        vm.expect("Enter> ", 10)?;
        vm.send("")?;
        vault.owner_unchanged(&self.host)?;
        self.ok("owner reset with one share given twice is refused and changes nothing");

        self.type_reset(&mut vm, [one, two, three], password.expose())?;
        vm.expect("Enrolment code, shown only once: ", 60)?;
        let enrolment = vm.expect("\n", 10)?;
        vm.expect("Enter> ", 10)?;
        vm.send("")?;
        vault.owner_has_ended(&self.host)?;
        self.ok("owner reset with three shares ends the old password, the old phone and the old session");

        vault.take_over(&self.host, password, enrolment.trim())?;
        vault.all_kept(&self.host)?;
        let s = vm.state()?;
        self.check(
            !s.contains("Setup code"),
            "after the owner reset: the new password and the code shown once set up a new second factor; secret, program and settings are the same and no setup code appears",
        )?;
        vm.power_cut()
    }

    /// The menu line and everything it asks for.
    fn type_reset(&self, vm: &mut Vm<'_>, shares: [&String; 3], password: &str) -> Res<()> {
        let screen = vm.state()?;
        let number = number_of(RESET, &screen).ok_or("no owner reset in the menu")?;
        vm.send(&number.to_string())?;
        vm.pick("Owner", 2)?;
        let shares = shares.map(String::as_str);
        for value in shares.into_iter().chain(["owner", password, password]) {
            vm.answer("Owner", value)?;
        }
        Ok(())
    }
}
