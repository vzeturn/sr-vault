//! The previous version and changes of the network, from the state after the good update.
use super::{CLIENTS, PREVIOUS, Test};
use crate::Res;
use crate::vm::{Kind, Media, Vm};
use std::time::Instant;

const NETWORK: &str = "Change network";

impl Test<'_> {
    /// From the state after the good update: the previous version and changes of the network.
    pub(super) fn network(&self) -> Res<()> {
        self.host.load_state(&self.run.state)?;
        let kind = Kind::Uefi;
        let mut vm = self
            .host
            .boot(kind, Media::default(), &self.log("uefi-5-network"))?;
        vm.expect("=== Console ===", 300)?;
        vm.wait_state(&format!("{}: active", self.run.versions[1]), 120)?;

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
            let wanted = format!("SR Vault {}", self.run.versions[version]);
            self.check(
                s.contains(slot) && s.contains(&wanted) && !s.contains("LOCKED"),
                "the previous version starts and the TPM opens the data for it",
            )?;
        }

        self.change_address(&mut vm, "10.0.2.3/24", "")?;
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

        self.change_address(&mut vm, "10.0.2.60/24", "")?;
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

        self.change_address(&mut vm, "10.0.2.60/24", "")?;
        vm.pick("Change network", 1)?;
        vm.expect("Enter> ", 60)?;
        vm.send("")?;
        vm.wait_state("https://10.0.2.60/", 60)?;
        self.check(self.host.https(8060), "a confirmed address stays")?;
        self.change_address(&mut vm, "10.0.2.50/24", "")?;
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
        let mut vm = self
            .host
            .boot(kind, Media::default(), &self.log("uefi-6-after-power-cut"))?;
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
        vm.power_cut()
    }

    /// The network form with this address and this time server. An empty answer keeps what is there.
    pub(super) fn change_address(&self, vm: &mut Vm<'_>, address: &str, ntp: &str) -> Res<()> {
        self.action(vm, NETWORK, None, "--- Host name ---")?;
        vm.expect("> ", 10)?;
        vm.send("")?;
        vm.pick("IP address", 1)?;
        vm.answer("IP address", address)?;
        for title in ["Gateway", "VLAN", "DNS servers", "Time servers (NTP)"] {
            let value = if title == "Time servers (NTP)" {
                ntp
            } else {
                ""
            };
            vm.answer(title, value)?;
        }
        Ok(())
    }
}
