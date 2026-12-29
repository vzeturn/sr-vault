//! Other shapes of the machine: the short run, the devices of VMware, BIOS without a TPM.
use super::{POWER_OFF, RESTART, Test};
use crate::Res;
use crate::vm::{Kind, Media, Vm};
use sv_appliance::measure;

impl Test<'_> {
    /// The first quarter of an hour of a new machine, for a machine without /dev/kvm.
    pub(super) fn short(&self) -> Res<()> {
        self.say("UEFI with TPM: installation, first start, set up, first secret");
        let vm = self.install_and_start(Kind::Uefi, "short")?;
        let (mut vm, vault) = self.set_up(vm, Kind::Uefi, "short", Media::default())?;
        self.opens_at_console(&mut vm, &vault)?;
        vm.power_cut()
    }

    pub(super) fn vmware(&self) -> Res<()> {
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
    pub(super) fn locked_until_recovery(&self, vm: &mut Vm<'_>, case: &str) -> Res<()> {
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

    pub(super) fn bios(&self) -> Res<()> {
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
