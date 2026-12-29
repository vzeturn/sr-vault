//! What the owner of the release before does: a backup, the update from a CD, and the same backup on a new machine beside it.
use super::{Test, setup_code};
use crate::Res;
use crate::vm::{Kind, Media};

const OLD_ISO: &str = "/vm/old.iso";
const CD: &str = "/vm/update.iso";

impl Test<'_> {
    pub(super) fn moved(&self) -> Res<()> {
        self.say("the release before in use: a backup, the update from a CD, and the backup on a new machine");
        self.host
            .cd(CD, "SVUPDATE", &self.run.new_update, "update.svu")?;
        let kind = Kind::Uefi;
        let vm = self.install_from(kind, "moved", OLD_ISO, Media::default())?;
        let (vm, vault) = self.set_up(vm, kind, "moved", Media::default())?;
        let auditor = vault.new_auditor(&self.host)?;
        vault.take_backup(&self.host)?;
        self.ok("the owner makes a backup and downloads it, with the size and the SHA-256 that the page shows");
        self.switch_off(vm)?;

        let from = Media {
            cd: Some(CD),
            ..Media::default()
        };
        let vm = self.update_with(kind, from, Media::default(), "moved-update")?;
        vault.unseal(&self.host)?;
        vault.all_kept(&self.host)?;
        auditor.signs_in(&self.host)?;
        self.ok(
            "after the update from a CD: same secret, program, owner, settings and second person",
        );
        self.switch_off(vm)?;

        let mut vm = self.install_and_start(kind, "beside")?;
        let s = vm.wait_state("Setup code: ", 60)?;
        vault.restore(&self.host, setup_code(&s))?;
        vault.unseal(&self.host)?;
        self.ok("the backup of the release before opens on a new machine of the version under test: same secret, program, owner and settings");
        vault.auditor_as_before(&self.host, &auditor)?;
        self.ok("the second person and the audit of the release before are on the new machine");
        vm.power_cut()
    }
}
