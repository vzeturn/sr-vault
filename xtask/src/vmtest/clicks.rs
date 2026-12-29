//! Backup and restore by the buttons in a browser, on machines installed from the ISO.
use super::{Test, setup_code};
use crate::Res;
use crate::browser::Browser;
use crate::vault::DOWNLOADS;
use crate::vm::{Kind, Media};

const KEPT: &str = "/vm/taken-home.svbak";

impl Test<'_> {
    pub(super) fn clicks(&self) -> Res<()> {
        self.say("backup and restore by the buttons in a browser");
        let kind = Kind::Uefi;
        let open = || Browser::open(&self.host, 8050, DOWNLOADS, &self.run.out);
        let vm = self.install_and_start(kind, "clicked")?;
        let (vm, vault) = self.set_up(vm, kind, "clicked", Media::default())?;
        {
            let mut b = open()?;
            vault.page_sign_in(&self.host, &mut b)?;
            let file = vault.page_backup(&self.host, &mut b)?;
            self.host.c.run(&["cp", &file, KEPT])?;
            b.was_clean()?;
        }
        self.ok("the button makes a backup, the button downloads it, and the SHA-256 on the page is the one of the file");
        self.switch_off(vm)?;

        let mut vm = self.install_and_start(kind, "clicked-new")?;
        let s = vm.wait_state("Setup code: ", 60)?;
        let mut b = open()?;
        vault.page_restore_new(&mut b, setup_code(&s), KEPT)?;
        vault.page_shares(&self.host, &mut b, "new")?;
        vault.all_kept(&self.host)?;
        self.ok("on a new machine: file, setup code and shares in the pages, the page waits for the restart, the same shares and the owner with the second factor open the vault, and the notice goes with its button");

        vault.new_auditor(&self.host)?;
        self.check(
            vault.knows(&self.host, "auditor")?,
            "a person is added after the backup",
        )?;
        vault.page_restore_over(&self.host, &mut b, KEPT)?;
        vault.page_cancel(&self.host, &mut b)?;
        self.check(
            vault.knows(&self.host, "auditor")?,
            "a restore over the vault in use is cancelled by its button and changes nothing",
        )?;
        vault.page_restore_over(&self.host, &mut b, KEPT)?;
        vault.page_shares(&self.host, &mut b, "over")?;
        vault.all_kept(&self.host)?;
        self.check(
            !vault.knows(&self.host, "auditor")?,
            "a restore over the vault in use by the buttons: the vault is as it was at the backup, without the person of later",
        )?;
        b.was_clean()?;
        self.ok("the pages asked no other host and broke no rule of the content policy");
        vm.power_cut()
    }
}
