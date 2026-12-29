//! What somebody does who has the switched-off machine or a copy of its disk.
use super::Test;
use crate::Res;
use crate::vm::{Kind, Media};
use sv_appliance::slots::ROOT_B;

impl Test<'_> {
    /// From the state after the good update.
    pub(super) fn attack(&self) -> Res<()> {
        self.host.load_state(&self.run.state)?;
        self.changed_disk()?;

        // Another TPM is what a copied disk meets.
        self.host.new_tpm()?;
        let kind = Kind::Uefi;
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
}
