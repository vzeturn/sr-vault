//! Every command of the console once on one machine, the plug pulled while people write, and a restore into a new machine.
use super::{CLIENTS, PREVIOUS, RESTART, Test, UNSEAL, UPDATE, number_of, setup_code};
use crate::Res;
use crate::vault::Vault;
use crate::vm::{Kind, Media, Vm};
use std::thread::sleep;
use std::time::{Duration, SystemTime};
use sv_appliance::secret::{SecretText, code};

const REFRESH: &str = "Show the state again";
const PASSWORD: &str = "Change console password";
const DOWNGRADE: &str = "Install an older version from medium";
const RECOVER: &str = "Recovery: make a new local account";
const OLDER: &str = "/vm/older.img";
const KIND: Kind = Kind::Uefi;
const CUTS: u32 = 5;

impl Test<'_> {
    pub(super) fn console(&self) -> Res<()> {
        let older = self.run.old_update.as_ref().ok_or("no --old-update")?;
        self.host.medium(OLDER, "SVUPDATE", older, "update.svu")?;
        self.say("every command of the console");
        let medium = Media {
            second: Some(OLDER),
            ..Media::default()
        };
        let vm = self.install_and_start(KIND, "console")?;
        let (mut vm, vault) = self.set_up(vm, KIND, "console", medium)?;
        self.settings_commands(&mut vm, &vault)?;
        self.network_in_the_browser(&mut vm, &vault)?;
        self.environment(&vault)?;
        let vm = self.version_commands(vm, &vault, medium)?;
        self.switch_off(vm)?;
        self.ok("console PowerOff: the machine switches off");

        self.say("the plug is pulled while people write");
        self.cuts(&vault)?;

        self.say("locked, then the two ways back of the owner");
        let mut vm = self.started(KIND, Media::default(), "console-backup")?;
        vm.wait_state("Vault: SEALED", 60)?;
        vault.unseal(&self.host)?;
        vault.backup(&self.host)?;
        self.ok("the owner makes a backup and downloads it");
        vm.power_cut()?;
        self.host.new_tpm()?;
        let mut vm = self
            .host
            .boot(KIND, Media::default(), &self.log("console-locked"))?;
        self.locked_until_recovery(&mut vm, "console Unlock: with another TPM")?;
        vm.wait_state("Vault: SEALED", 60)?;
        vault.unseal(&self.host)?;
        self.ways_back(&mut vm, &vault)?;
        vm.power_cut()?;

        self.say("the backup on a new machine");
        let mut vm = self.install_and_start(KIND, "restored")?;
        let s = vm.wait_state("Setup code: ", 60)?;
        vault.restore(&self.host, setup_code(&s))?;
        vault.unseal(&self.host)?;
        self.ok("a new machine with an empty disk and another TPM takes the backup with its shares: same secret, program, owner and settings; a wrong setup code and a cut file are refused");
        let kept = vault.acknowledged_are_there(&self.host)?;
        self.ok(&format!(
            "the restored vault has every acknowledged secret with its value, and the audit chain is whole: {kept} secrets"
        ));
        let s = vm.state()?;
        self.check(
            s.contains("Vault: unsealed") && !s.contains("Setup code"),
            "the console of the restored machine shows the open vault and no setup code",
        )?;
        vm.power_cut()
    }

    /// Picks a line, says yes where the console asks, gives the password where it is wanted. Gives the answer.
    fn press(&self, vm: &mut Vm<'_>, line: &str, sure: bool) -> Res<String> {
        self.choose(vm, line)?;
        if sure {
            vm.pick(line, 2)?;
        }
        loop {
            let (n, text) = vm.either(&["--- Console password ---", "Enter> "], 60)?;
            if n == 1 {
                vm.send("")?;
                return Ok(text);
            }
            vm.expect("> ", 10)?;
            vm.send(self.run.password.expose())?;
        }
    }

    fn choose(&self, vm: &mut Vm<'_>, line: &str) -> Res<()> {
        let screen = vm.state()?;
        let number =
            number_of(line, &screen).ok_or_else(|| format!("no {line:?} in:\n{screen}"))?;
        vm.send(&number.to_string())
    }

    fn settings_commands(&self, vm: &mut Vm<'_>, vault: &Vault) -> Res<()> {
        self.choose(vm, REFRESH)?;
        vm.expect("=== Console ===", 60)?;
        let s = vm.expect("#> ", 60)?;
        self.check(
            s.contains("Vault: unsealed"),
            "console Refresh: the state comes again and is right",
        )?;

        let mut first = true;
        vault.open_at_console(&self.host, &mut |share| {
            if std::mem::take(&mut first) {
                self.choose(vm, UNSEAL)?;
                vm.answer(UNSEAL, &wrong(share))?;
                vm.expect("! ", 30)?;
                vm.expect("Enter> ", 10)?;
                vm.send("")?;
            }
            self.give_share(vm, share)
        })?;
        self.ok("console Unseal: a wrong share is refused, the right ones open the vault");

        self.change_address(vm, "10.0.2.60/24", "")?;
        self.answer_change(vm, 2)?;
        vm.wait_state("https://10.0.2.50/", 60)?;
        self.check(
            self.host.https(8050) && !self.host.https(8060),
            "console Network, taken back: the old address answers at once",
        )?;
        self.change_address(vm, "10.0.2.60/24", "")?;
        self.answer_change(vm, 1)?;
        vm.wait_state("https://10.0.2.60/", 60)?;
        let moved = self.host.https(8060);
        self.change_address(vm, "10.0.2.50/24", "")?;
        self.answer_change(vm, 1)?;
        vm.wait_state("https://10.0.2.50/", 60)?;
        self.check(
            moved && self.host.https(8050),
            "console Network, kept: the new address answers",
        )?;

        self.action(vm, CLIENTS, None, "--- Allowed networks ---")?;
        vm.expect("> ", 10)?;
        vm.send("10.99.0.0/16")?;
        vm.expect("=== Change network ===", 60)?;
        vm.expect("#> ", 60)?;
        let closed = !self.host.https(8050);
        vm.send("2")?;
        vm.expect("Enter> ", 60)?;
        vm.send("")?;
        self.action(vm, CLIENTS, None, "--- Allowed networks ---")?;
        vm.expect("> ", 10)?;
        vm.send("10.0.2.0/24, 10.99.0.0/16")?;
        self.answer_change(vm, 1)?;
        self.check(
            closed && self.host.https(8050),
            "console Clients: a network that is not allowed is shut out, an allowed one comes in",
        )
    }

    /// From the address 50, with allowed networks that only the console has set.
    fn network_in_the_browser(&self, vm: &mut Vm<'_>, vault: &Vault) -> Res<()> {
        vault.move_to(&self.host, "10.0.2.60/24")?;
        let moved = self.answers(8060, 30);
        // Nobody confirms: the helper counts 120 seconds.
        self.check(
            moved && self.answers(8050, 180) && !self.host.https(8060),
            "web Network, not confirmed: the old address returns by itself",
        )?;
        let token = vault.move_to(&self.host, "10.0.2.60/24")?;
        let moved = self.answers(8060, 30);
        let kept = vault.keep_network(&self.host, 8060, &token)?;
        sleep(Duration::from_secs(130));
        self.check(
            moved && kept && self.host.https(8060) && !self.host.https(8050),
            "web Network, confirmed on the new address: it stays after the time is over",
        )?;
        self.action(vm, CLIENTS, None, "--- Allowed networks ---")?;
        let form = vm.expect("> ", 10)?;
        vm.send("10.0.2.0/24")?;
        self.answer_change(vm, 1)?;
        self.check(
            form.contains("10.99.0.0/16"),
            "web Network, kept: the allowed networks are as they were",
        )?;
        self.change_address(vm, "10.0.2.50/24", "")?;
        self.answer_change(vm, 1)?;
        vm.wait_state("https://10.0.2.50/", 60).map(drop)
    }

    /// The machine has a TPM of version 2.0 and no way to the internet, and nobody allowed an address.
    fn environment(&self, vault: &Vault) -> Res<()> {
        let seen = vault.environment(&self.host, false)?;
        let is = |code: &str, state: &str| seen.get(code).is_some_and(|s| s == state);
        self.check(
            ["tpm", "firmware", "secure_boot"]
                .iter()
                .all(|c| is(c, "ok")),
            "web Environment: the TPM, UEFI and Secure Boot are seen and good",
        )?;
        let untried = ["ms_keys", "ldaps", "groups", "log_connection", "mtu"];
        self.check(
            untried
                .iter()
                .all(|c| seen.contains_key(*c) && !is(c, "ok")),
            "web Environment: what was not checked is never shown as good",
        )
    }

    fn answers(&self, port: u16, seconds: u64) -> bool {
        let end = std::time::Instant::now() + self.host.scale(seconds);
        loop {
            if self.host.https(port) {
                return true;
            }
            if std::time::Instant::now() > end {
                return false;
            }
            sleep(Duration::from_secs(1));
        }
    }

    fn answer_change(&self, vm: &mut Vm<'_>, number: usize) -> Res<()> {
        vm.pick("Change network", number)?;
        let said = vm.expect("Enter> ", 60)?;
        vm.send("")?;
        if said.contains("! ") {
            return Err(format!("the change of the network was refused:\n{said}").into());
        }
        Ok(())
    }

    /// A new console password, the restart, an older version and the way back.
    fn version_commands<'a>(
        &'a self,
        mut vm: Vm<'a>,
        vault: &Vault,
        medium: Media<'_>,
    ) -> Res<Vm<'a>> {
        let other = code(4)?;
        self.new_password(&mut vm, &other, &self.run.password, None)?;
        // The sign-in at the console lasts for a while, so the restart comes before the old password is tried.
        self.choose(&mut vm, RESTART)?;
        vm.pick(RESTART, 2)?;
        if vm.either(&["--- Console password ---", "OK"], 60)?.0 == 0 {
            vm.expect("> ", 10)?;
            vm.send(other.expose())?;
        }
        vm.wait_off(120)?;
        drop(vm);
        let mut vm = self.started(KIND, medium, "console-restarted")?;
        vm.wait_state("Vault: SEALED", 60)?;
        vault.unseal(&self.host)?;
        self.ok(
            "console Restart: the machine starts again, its vault is closed and the shares open it",
        );
        self.new_password(
            &mut vm,
            &self.run.password,
            &other,
            Some(&self.run.password),
        )?;
        self.ok("console Password: after the change the old password is refused and the new one is taken");

        let said = self.press(&mut vm, UPDATE, true)?;
        let s = vm.wait_state("is not newer than the installed", 60)?;
        self.check_later(
            !said.contains("Choose \"Restart\"") && !s.contains("restart needed"),
            "console Update: a medium with an older version is refused, and nothing asks for a restart",
        );

        let now = format!("SR Vault {}", self.run.versions[0]);
        self.press(&mut vm, DOWNGRADE, true)?;
        vm.wait_state(": writing", 60)?;
        vm.power_cut()?;
        let mut vm = self.started(KIND, medium, "console-cut-while-writing")?;
        let s = vm.wait_state("Vault: SEALED", 60)?;
        vault.unseal(&self.host)?;
        self.check(
            s.contains(&now) && !s.contains("restart needed"),
            "power cut while the other version is written: the machine starts with the version of before and its vault",
        )?;

        self.press(&mut vm, DOWNGRADE, true)?;
        vm.wait_state("ready, restart needed", 300)?;
        self.action(&mut vm, RESTART, Some("Restart"), "OK")?;
        vm.wait_off(120)?;
        drop(vm);
        let mut vm = self.started(KIND, medium, "console-older")?;
        let s = vm.wait_state(": active", 180)?;
        vault.unseal(&self.host)?;
        self.check(
            s.contains("SR Vault ") && !s.contains(&now),
            "console Downgrade: the older version runs with the same vault",
        )?;

        self.action(&mut vm, PREVIOUS, Some(PREVIOUS), "OK")?;
        vm.wait_off(120)?;
        drop(vm);
        let mut vm = self.started(KIND, Media::default(), "console-previous")?;
        vm.wait_state(&now, 60)?;
        vault.unseal(&self.host)?;
        self.ok("console Previous: the version of before is back with the same vault");
        Ok(vm)
    }

    /// Types the new password twice. `wrong` is tried first where the console asks for the one that counts.
    fn new_password(
        &self,
        vm: &mut Vm<'_>,
        new: &SecretText,
        now: &SecretText,
        wrong: Option<&SecretText>,
    ) -> Res<()> {
        self.choose(vm, PASSWORD)?;
        vm.answer("Console password", new.expose())?;
        vm.answer("Console password", new.expose())?;
        if let Some(wrong) = wrong {
            vm.answer("Console password", wrong.expose())?;
            vm.expect("--- Console password ---", 60)?;
            vm.expect("! ", 10)?;
            vm.expect("> ", 10)?;
            // After a wrong password the next one has to wait a second.
            sleep(Duration::from_secs(3));
            vm.send(now.expose())?;
            vm.expect("OK", 60)?;
        } else if vm.either(&["--- Console password ---", "OK"], 60)?.0 == 0 {
            vm.expect("> ", 10)?;
            vm.send(now.expose())?;
            vm.expect("OK", 60)?;
        }
        vm.expect("Enter> ", 10)?;
        vm.send("")
    }

    /// The whole machine stops without a word, each time at another moment, while three writers keep new secrets.
    fn cuts(&self, vault: &Vault) -> Res<()> {
        let mut kept = 0;
        for n in 1..=CUTS {
            let mut vm = self.started(KIND, Media::default(), &format!("console-cut-{n}"))?;
            vm.wait_state("Vault: SEALED", 60)?;
            vault.unseal(&self.host)?;
            kept = self.nothing_lost(vault, kept)?;
            let writers = vault.write_until_the_end(&self.host, n)?;
            // An uneven moment: each round cuts at another place of the work.
            let odd = SystemTime::UNIX_EPOCH.elapsed()?.subsec_millis();
            sleep(Duration::from_millis(3000 + u64::from(odd) * 4));
            vm.power_cut()?;
            let said = writers.wait_with_output()?.stdout;
            if !said.is_empty() {
                let said = String::from_utf8_lossy(&said);
                return Err(format!("FAILED: a writer got another answer:\n{said}").into());
            }
        }
        let mut vm = self.started(KIND, Media::default(), "console-after-cuts")?;
        vm.wait_state("Vault: SEALED", 60)?;
        vault.unseal(&self.host)?;
        kept = self.nothing_lost(vault, kept)?;
        self.ok(&format!(
            "the plug is pulled {CUTS} times while three writers keep secrets: every acknowledged one is there with its value, and the audit chain is whole: {kept} secrets"
        ));
        vm.power_cut()
    }

    /// Gives how many secrets are kept now: more than before, or the writers wrote nothing.
    fn nothing_lost(&self, vault: &Vault, before: usize) -> Res<usize> {
        if !self.host.c.succeeds(&["test", "-f", "/vm/kept"]) {
            return Ok(0);
        }
        let kept = vault.acknowledged_are_there(&self.host)?;
        self.say(&format!("{kept} acknowledged secrets are there"));
        if kept <= before {
            return Err("nothing was written before the plug was pulled".into());
        }
        Ok(kept)
    }

    /// The owner lost everything: first a new password, whose code is lost too, then a new account.
    fn ways_back(&self, vm: &mut Vm<'_>, vault: &Vault) -> Res<()> {
        let [one, two, three, ..] = vault.shares() else {
            return Err("too few key shares".into());
        };
        vault.keep_session(&self.host)?;
        self.open_reset(vm)?;
        for share in [one, two, three] {
            vm.answer("Owner", share)?;
        }
        Self::type_person(vm, "owner", Vault::new_password()?.expose())?;
        vm.expect("Enrolment code, shown only once: ", 60)?;
        vm.expect("Enter> ", 10)?;
        vm.send("")?;
        vault.owner_has_ended(&self.host)?;
        self.ok(
            "console ResetOwner: the shares end the old password and the old session of the owner",
        );

        self.choose(vm, RECOVER)?;
        vm.pick("Recovery", 2)?;
        for share in [one, two, three] {
            vm.answer("Recovery", share)?;
        }
        let password = Vault::new_password()?;
        for value in ["rescue", password.expose(), password.expose()] {
            vm.answer("Recovery", value)?;
        }
        vm.expect("Enrolment code, shown only once: ", 60)?;
        let enrolment = vm.expect("\n", 10)?;
        vm.expect("Enter> ", 10)?;
        vm.send("")?;
        vault.new_owner(&self.host, "rescue", &password, enrolment.trim())?;
        self.ok("console Recover: the shares make a new account, which signs in with the code shown once and is the owner");
        Ok(())
    }
}

/// The share with another last letter.
fn wrong(share: &str) -> String {
    let mut s = share.to_owned();
    let last = s.pop();
    s.push(if last == Some('A') { 'B' } else { 'A' });
    s
}

#[cfg(test)]
mod tests {
    use super::super::groups::CONSOLE;

    #[test]
    fn every_command_in_the_source_of_the_console_has_a_check() {
        let source = include_str!("../../../crates/sv-appliance/src/console.rs");
        let list = source
            .split_once("enum Action {\n")
            .and_then(|(_, rest)| rest.split_once("\n}"))
            .map_or("", |(list, _)| list);
        let commands: Vec<&str> = list
            .lines()
            .map(|l| l.trim().trim_end_matches(','))
            .filter(|l| !l.starts_with("//"))
            .collect();
        assert!(commands.len() >= 13, "{commands:?}");
        for c in commands {
            let checked = CONSOLE.checks.iter().any(|t| {
                t.strip_prefix("console ")
                    .and_then(|t| t.strip_prefix(c))
                    .is_some_and(|t| t.starts_with([':', ',']))
            });
            assert!(checked, "no check presses {c}");
        }
    }
}
