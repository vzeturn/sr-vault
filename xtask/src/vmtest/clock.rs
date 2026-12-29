//! A clock seven hours wrong: named and set during the setup, and after the finish put right by a time server.
use super::{Test, ntp, setup_code};
use crate::Res;
use crate::vault::Vault;
use crate::vm::{Kind, Media};
use std::time::Instant;

const AHEAD: u32 = 7 * 3600;
/// The gateway of the test network, which is the loopback of the container.
const TIME_SERVER: &str = "10.0.2.2";
const ASKED: &str = "/vm/ntp.asked";

impl Test<'_> {
    pub(super) fn clock(&self) -> Res<()> {
        self.say("UEFI with TPM: the clock is seven hours ahead");
        let kind = Kind::Uefi;
        let wrong = Media {
            clock: AHEAD.into(),
            stays: true,
            ..Media::default()
        };
        let mut vm = self.install_from(kind, "clock", "/vm/test.iso", wrong)?;
        let s = vm.wait_state("Setup code: ", 60)?;
        let code = setup_code(&s);
        let mut vault = Vault::made(&self.host, code)?;
        vault.clock_is_named(&self.host, code, AHEAD.into())?;
        self.ok("a clock seven hours ahead is named at the first sign-in");

        Vault::set_the_clock(&self.host, code)?;
        vault.second_factor(&self.host, code)?;
        Vault::restarted(&self.host)?;
        // The console shows itself once after the start. Left unread, every later look would get the screen before it.
        vm.expect("=== Console ===", 300)?;
        vm.expect("#> ", 60)?;
        let s = vm.wait_state("Vault: SEALED", 120)?;
        let code = setup_code(&s);
        vault.finish(&self.host, code)?;
        let s = vm.state()?;
        self.check(
            !s.contains("Setup code"),
            "the setup code sets the clock, the clock stays over the restart and the setup finishes",
        )?;
        vault.clock_cannot_be_set_after_finish(&self.host, code)?;
        self.ok("after the finish the setup code sets no clock");

        self.switch_off(vm)?;
        let again = Media {
            clock: AHEAD.into(),
            time_server: true,
            ..Media::default()
        };
        let mut vm = self.started(kind, again, "clock-wrong-again")?;
        vm.wait_state("Vault: SEALED", 60)?;
        vault.open_only(&self.host)?;
        vault.phone_refused(&self.host)?;
        self.ok("a clock wrong again lets nobody in");

        let started = self.host.c.run(&["perl", "-e", ntp::SCRIPT, "123", ASKED]);
        started.map_err(|e| format!("the time server did not start: {e}"))?;
        self.change_address(&mut vm, "10.0.2.50/24", TIME_SERVER)?;
        if vm
            .either(&["=== Change network ===", "* Change network: "], 90)?
            .0
            == 0
        {
            vm.expect("#> ", 60)?;
            vm.send("1")?;
        }
        vm.expect("Enter> ", 60)?;
        vm.send("")?;
        let end = Instant::now() + self.host.scale(120);
        while !self.host.c.succeeds(&["test", "-f", ASKED]) {
            if Instant::now() > end {
                return Err("FAILED: the machine never asked the time server".into());
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        vault.signs_in_once_the_clock_is_right(&self.host)?;
        vault.all_kept(&self.host)?;
        self.ok("the time server given with Change network puts the clock right, and the owner signs in with the same second factor");
        self.ways_out(&vault)?;
        vm.power_cut()
    }
}
