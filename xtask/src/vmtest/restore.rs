//! A backup of a vault in use goes to a second machine that was just installed: the first one is lost, with its disk and TPM.
use super::{Test, setup_code};
use crate::Res;
use crate::vm::{Kind, Media};

impl Test<'_> {
    pub(super) fn restore(&self) -> Res<()> {
        self.say("a backup of a vault in use, restored on a new machine");
        let kind = Kind::Uefi;
        let vm = self.install_and_start(kind, "backup")?;
        let (vm, vault) = self.set_up(vm, kind, "backup", Media::default())?;
        let auditor = vault.new_auditor(&self.host)?;
        vault.take_backup(&self.host)?;
        self.ok("the owner makes a backup and downloads it, with the size and the SHA-256 that the page shows");
        self.switch_off(vm)?;

        // Another disk and another TPM. The file and the shares are all that is left.
        let mut vm = self.install_and_start(kind, "restored")?;
        let s = vm.wait_state("Setup code: ", 60)?;
        let code = setup_code(&s).to_string();
        vault.restore_needs_the_code(&self.host)?;
        self.ok("the new machine has no vault and takes no backup without the setup code from its console");
        vault.cut_backup_changes_nothing(&self.host, &code)?;
        self.ok("a backup that is cut off is refused, and the machine stays as it was");
        vault.restore(&self.host, &code)?;
        self.ok("a mistyped share changes nothing; with enough shares the server starts again with the restored vault, sealed");
        vault.unseal(&self.host)?;
        self.ok("the same shares open the restored vault: same secret, program, owner with the second factor, and settings");
        vault.auditor_as_before(&self.host, &auditor)?;
        self.ok("a second person signs in to the restored vault with the same password, second factor and role, and no more rights; the audit from before the backup is there and unbroken");
        let s = vm.wait_state("Vault: unsealed", 60)?;
        vault.code_is_over(&self.host, &code)?;
        self.check(
            !s.contains("Setup code"),
            "after the restore the console shows no setup code, and the one of before is refused",
        )?;
        vault.restore_is_reviewed(&self.host)?;
        self.ok("the dashboard tells of the restore until the owner has looked it through");
        vault.take_backup(&self.host)?;
        self.ok("the restored vault makes a backup of its own");
        self.switch_off(vm)?;

        let vm = self.started(kind, Media::default(), "restored-3-again")?;
        vault.unseal(&self.host)?;
        self.ok("after another start the restored vault is there and the same shares open it");
        vm.power_cut()
    }
}
