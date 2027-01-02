//! The update of a vault that is set up and in use, from the release before to the version under test, and the way back.
use super::servers::Servers;
use super::{PREVIOUS, Test};
use crate::Res;
use crate::vault::{Person, Vault};
use crate::vm::{Kind, Media};

const OLD_ISO: &str = "/vm/old.iso";
const NEW: &str = "/vm/new.img";
const DIRECTORY: &str = "settings/ldap";
const LOG: &str = "settings/syslog";
/// The first step of a sign-in in the audit.
const PASSWORD: &str = "auth.password";
/// The ways out of the machine as the audit tells them.
const BOTH: &str = "2 servers 10.0.2.2 port 636 10.0.2.2 port 6514";
const BEFORE_MOVE: &str = "2 servers 10.0.2.2 port 636 10.0.2.100 port 6514";
const AFTER_MOVE: &str = "2 servers 10.0.2.100 port 636 10.0.2.100 port 6514";
const ONE: &str = "1 servers 10.0.2.2 port 636";

/// The version in "SR Vault X.Y.Z" on the console.
fn version_shown(screen: &str) -> Option<&str> {
    let after = screen.split("SR Vault ").nth(1)?;
    let version = after.split_whitespace().next()?;
    semver::Version::parse(version).is_ok().then_some(version)
}

impl Test<'_> {
    pub(super) fn next(&self) -> Res<()> {
        self.say("the release before in use, then the version under test");
        self.host
            .medium(NEW, "SVUPDATE", &self.run.new_update, "update.svu")?;
        let kind = Kind::Uefi;
        // The machine may reach the container, where the servers of the settings are.
        let open = Media {
            time_server: true,
            ..Media::default()
        };
        let servers = Servers::start(&self.host)?;
        let (directory, log) = (servers.directory(), servers.log(true));
        let mut vm = self.install_from(kind, "next", OLD_ISO, Media::default())?;
        let s = vm.state()?;
        let old = version_shown(&s).ok_or("the console names no version")?;
        self.check(
            old != self.run.versions[0],
            "the first installation runs another version than the update",
        )?;
        let (vm, vault) = self.set_up(vm, kind, "next", open)?;
        let both = [(DIRECTORY, directory.clone()), (LOG, log.clone())];
        vault.save(&self.host, &both)?;
        for (path, value) in &both {
            let (ok, says) = vault.test(&self.host, path, value)?;
            self.say(&format!("{old}, {path}/test: ok {ok}, {says}"));
        }
        self.switch_off(vm)?;

        let mut vm = self.update_to_new(kind, open, "next-update")?;
        vault.unseal(&self.host)?;
        vault.all_kept(&self.host)?;
        self.check(
            !vm.state()?.contains("Setup code"),
            "after the update from the release before: same secret, program, owner and settings, no setup code",
        )?;
        // Nobody has touched the settings since the old version.
        vault.ways_are(&self.host, BOTH)?;
        self.ok("the servers saved with the old version can be contacted after the update, and the audit names them");
        let alice = vault.new_person(&self.host, "alice", "vault.test", servers.person.expose())?;
        alice.signs_in(&self.host)?;
        self.ok("a person of the directory signs in over LDAPS with a second factor");
        self.the_directory_refuses(&vault, &servers, &alice)?;
        self.check(
            Servers::arrived(&self.host, 0, "alice")?,
            "the audit records arrive at the log server",
        )?;
        for (path, value) in &both {
            let (ok, says) = vault.test(&self.host, path, value)?;
            self.check(
                ok,
                &format!("the test of {path} says that the server works"),
            )
            .map_err(|e| format!("{e}: {says}"))?;
        }
        self.the_environment_reaches(&vault)?;
        self.ways_out(&vault)?;
        self.a_name_moves(&vault, &servers)?;
        vault.save(&self.host, &both)?;
        vault.ways_are(&self.host, BOTH)?;
        self.switch_off(vm)?;

        let before = Servers::received(&self.host)?.len();
        let vm = self.started(kind, open, "next-restart")?;
        vault.unseal(&self.host)?;
        alice.signs_in(&self.host)?;
        self.check(
            Servers::arrived(&self.host, before, "alice")?,
            "after a restart the directory and the log server work again without anybody doing something",
        )?;
        let off = [(LOG, servers.log(false))];
        vault.save(&self.host, &off)?;
        vault.ways_are(&self.host, ONE)?;
        self.ok("a log server that is switched off is closed, and the audit says so");
        self.switch_off(vm)?;
        let mut vm = self.started(kind, Media::default(), "next-alone")?;
        vault.unseal(&self.host)?;
        let (ok, says) = vault.test(&self.host, DIRECTORY, &directory)?;
        self.check(
            !ok && says.contains("dc1.vault.test") && says.contains("port 636"),
            "without the directory the owner signs in, and the settings page names the server, the port and what to check",
        )?;

        self.action(
            &mut vm,
            PREVIOUS,
            Some("Go back to the previous version"),
            "OK",
        )?;
        vm.wait_off(120)?;
        drop(vm);
        let mut vm = self.started(kind, Media::default(), "next-back")?;
        vm.wait_state(&format!("SR Vault {old}"), 60)?;
        vault.unseal(&self.host)?;
        vault.all_kept(&self.host)?;
        self.ok("the way back to the release before opens the same vault");
        vm.power_cut()
    }

    /// The wrong password, the wrong code, an account that the directory has locked and one that it has switched off.
    /// Who is refused learns nothing about the account; the audit has the reason.
    fn the_directory_refuses(&self, vault: &Vault, servers: &Servers, alice: &Person) -> Res<()> {
        let h = &self.host;
        let wrong = Some("not the password of alice");
        let told = alice.first_step(h, wrong)?;
        let why = vault.refused_for(h, PASSWORD)?;
        self.check(
            told.starts_with("401 ") && why == "bad_credentials",
            "a wrong password of the directory is refused, and the audit says why",
        )
        .map_err(|e| format!("{e}: {told}, {why}"))?;

        let code = alice.wrong_code(h)?;
        let why = vault.refused_for(h, "auth.sign_in")?;
        self.check(
            code.starts_with("401 ") && why == "bad_totp",
            "a wrong second factor after the right password of the directory is refused, and the audit says why",
        )
        .map_err(|e| format!("{e}: {code}, {why}"))?;
        alice.signs_in(h)?;

        servers.locks_after_one(true)?;
        alice.first_step(h, wrong)?;
        let locked = alice.first_step(h, None)?;
        let why = vault.refused_for(h, PASSWORD)?;
        self.check(
            locked == told && why == "account_locked",
            "an account that the directory has locked is refused with the right password, with the answer of a wrong one",
        )
        .map_err(|e| format!("{e}: {locked}, {why}"))?;
        servers.locks_after_one(false)?;
        servers.account("unlock", "alice")?;

        servers.account("disable", "alice")?;
        let off = alice.first_step(h, None)?;
        let why = vault.refused_for(h, PASSWORD)?;
        self.check(
            off == told && why == "account_disabled",
            "an account that is switched off in the directory is refused with the answer of a wrong password",
        )
        .map_err(|e| format!("{e}: {off}, {why}"))?;
        servers.account("enable", "alice")?;
        alice.signs_in(h)?;
        self.ok("the same person signs in again when the directory has unlocked the account");
        Ok(())
    }

    /// The checks of the environment page come through the limits of the service and of the machine.
    fn the_environment_reaches(&self, vault: &Vault) -> Res<()> {
        let seen = vault.environment(&self.host, true)?;
        let of = |code: &str| seen.get(code).map_or("missing", String::as_str);
        let states = ["ldaps", "log_connection"].map(|code| format!("{code} {}", of(code)));
        self.check(
            of("ldaps") == "ok" && of("log_connection") == "ok",
            "web Environment: the directory and the log server of the settings are reached and good",
        )
        .map_err(|e| format!("{e}: {}", states.join(", ")).into())
    }

    /// The name of the directory gets the address of the log server. This address is open for the port of the log server
    /// only, so the next sign-in does not come through; a minute later the vault has looked the name up again.
    fn a_name_moves(&self, vault: &Vault, servers: &Servers) -> Res<()> {
        let (directory, log) = servers.moving(&self.host)?;
        vault.save(&self.host, &[(DIRECTORY, directory), (LOG, log)])?;
        vault.ways_are(&self.host, BEFORE_MOVE)?;
        servers.moves()?;
        vault.nobody_gets_in(&self.host, "alice", servers.person.expose())?;
        self.check(
            !Servers::other_reached(&self.host),
            "a server that is open for another port only stays blocked for the port of the directory",
        )?;
        vault.ways_are(&self.host, AFTER_MOVE)?;
        vault.nobody_gets_in(&self.host, "alice", servers.person.expose())?;
        self.check(
            Servers::other_reached(&self.host),
            "a name that means another address is looked up again, and the machine opens the new address",
        )
    }
}
