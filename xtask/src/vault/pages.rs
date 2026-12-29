//! Backup and restore as the manual describes them: by the buttons of the pages, in Vietnamese, the language of a new browser.
use super::{OWNER, THRESHOLD, Vault, call, next_code, wanted};
use crate::Res;
use crate::browser::Browser;
use crate::vm::Host;
use serde_json::json;
use std::time::{Duration, Instant};

pub const DOWNLOADS: &str = "/vm/downloads";
/// What the first page says after a restore.
const TOLD: &str = "Một bản sao lưu vừa được khôi phục trong 24 giờ qua.";
const SHARE: &str = "document.getElementById('share')";
const SIGN_IN: &str = "!!document.getElementById('user')";

impl Vault {
    /// Name, password and the six digits, up to the first page.
    pub fn page_sign_in(&self, h: &Host, b: &mut Browser<'_>) -> Res<()> {
        b.fill("user", OWNER)?;
        b.fill("pass", self.password.expose())?;
        b.send("pass")?;
        b.wait(
            "the question for the six digits",
            "!!document.getElementById('totp')",
        )?;
        b.fill("totp", &next_code(h, self.factor.expose(), &self.step)?)?;
        b.send("totp")?;
        b.wait(
            "the first page after the sign-in",
            "!!document.getElementById('page-title')",
        )?;
        Ok(())
    }

    /// Waits for `code`. A page that asks for a fresh six-digit code first gets one.
    fn page_confirmed(&self, h: &Host, b: &mut Browser<'_>, what: &str, code: &str) -> Res<()> {
        let asked = "document.getElementById('step-up-code')";
        let either = format!("{asked} ? 'code' : ({code}) ? 'done' : null");
        if b.wait(what, &either)? == "code" {
            b.fill(
                "step-up-code",
                &next_code(h, self.factor.expose(), &self.step)?,
            )?;
            b.send("step-up-code")?;
            b.wait(what, &format!("!{asked} && ({code})"))?;
        }
        Ok(())
    }

    /// "Hệ thống", "Sao lưu ngay", "Tải về". Gives the path of the file in the container.
    pub fn page_backup(&self, h: &Host, b: &mut Browser<'_>) -> Res<String> {
        b.press("Hệ thống")?;
        b.press("Sao lưu ngay")?;
        let sum = "document.querySelector('td.mono.breaks')?.textContent.trim()";
        self.page_confirmed(h, b, "a backup in the list", &format!("!!{sum}"))?;
        b.sees("Đã tạo bản sao lưu.")?;
        b.picture("backup-made")?;
        let shown = b.wait("the SHA-256 of the backup", sum)?;
        b.press("Tải về")?;
        let end = Instant::now() + h.scale(120);
        let file = loop {
            let found =
                h.c.output(&["find", DOWNLOADS, "-name", "*.svbak", "-size", "+0"])?;
            if let Some(file) = found.lines().next() {
                break file.to_owned();
            }
            if Instant::now() > end {
                return Err("the button gave no file .svbak".into());
            }
            // The question for a fresh code comes a moment after the click, or not at all.
            let asked = "document.getElementById('step-up-code') ? 'code' : 'no'";
            if b.wait("the list of the backups", asked)? == "code" {
                self.page_confirmed(
                    h,
                    b,
                    "the list after the code",
                    "!document.getElementById('step-up-code')",
                )?;
            }
            std::thread::sleep(Duration::from_secs(1));
        };
        let sum = h.c.output(&["sha256sum", &file])?;
        if sum.split_whitespace().next() != shown.as_str() {
            return Err("the SHA-256 on the page is not the one of the file".into());
        }
        Ok(file)
    }

    /// From the setup page of a machine that was just installed to its question for the shares.
    pub fn page_restore_new(&self, b: &mut Browser<'_>, setup_code: &str, file: &str) -> Res<()> {
        b.wait("the setup page", "!!document.getElementById('owner-pass')")?;
        b.press("Bạn đã có bản sao lưu của một kho cũ?")?;
        b.pick("restore-file", file)?;
        b.fill("setup-code", setup_code)?;
        b.picture("restore-new")?;
        b.press("Gửi tệp sao lưu")?;
        b.sees("Nhập mảnh khóa của bản sao lưu")
    }

    /// "Khôi phục từ bản sao lưu" over the vault in use, up to the question for the shares.
    pub fn page_restore_over(&self, h: &Host, b: &mut Browser<'_>, file: &str) -> Res<()> {
        b.press("Hệ thống")?;
        b.press("Khôi phục từ bản sao lưu")?;
        b.fill("restore-word", "KHÔI PHỤC")?;
        b.pick("restore-file", file)?;
        b.picture("restore-over")?;
        b.press("Khôi phục")?;
        self.page_confirmed(h, b, "the question for the shares", &format!("!!{SHARE}"))
    }

    /// The way back before the shares: nothing was changed, the owner is still signed in.
    pub fn page_cancel(&self, h: &Host, b: &mut Browser<'_>) -> Res<()> {
        b.wait(
            "the page of the system",
            "(location.hash = '#/system', true)",
        )?;
        b.press("Hủy khôi phục")?;
        self.page_confirmed(
            h,
            b,
            "the word that the restore is cancelled",
            "document.body.textContent.includes('Đã hủy khôi phục.')",
        )?;
        self.all_kept(h)?;
        wanted(&call(h, "restore", None)?, "waiting", false)
    }

    /// Enough shares, the restart of the server, the same shares again, the sign-in and the notice on the first page.
    pub fn page_shares(&self, h: &Host, b: &mut Browser<'_>, name: &str) -> Res<()> {
        self.give_shares(b)?;
        b.sees("Máy chủ đang khởi động lại")?;
        b.picture(&format!("{name}-restarts"))?;
        // The page sees by itself that the server is back.
        b.wait(
            "the page of a sealed vault",
            &format!("location.hash === '#/' && !!{SHARE}"),
        )?;
        self.give_shares(b)?;
        b.wait("the sign-in", SIGN_IN)?;
        self.page_sign_in(h, b)?;
        b.press("Tổng quan")?;
        b.sees(TOLD)?;
        b.picture(&format!("{name}-told"))?;
        b.press("Tôi đã xem lại")?;
        let gone = format!("!document.body.textContent.includes({})", json!(TOLD));
        self.page_confirmed(h, b, "the first page without the notice", &gone)?;
        b.press("Bí mật")?;
        b.wait(
            "the list of the secrets",
            "document.getElementById('page-title')?.textContent.trim() === 'Bí mật' && [...document.querySelectorAll('td')].some(e => e.textContent.trim() === 'test/db')",
        )?;
        b.picture(&format!("{name}-secrets"))
    }

    fn give_shares(&self, b: &mut Browser<'_>) -> Res<()> {
        let shares = &self.shares[..usize::from(THRESHOLD)];
        for (n, share) in shares.iter().enumerate() {
            b.fill("share", share)?;
            b.send("share")?;
            if n + 1 < shares.len() {
                b.wait(
                    "an empty field for the next share",
                    &format!("{SHARE}?.value === ''"),
                )?;
            }
        }
        Ok(())
    }

    /// Is the second person there? The owner reads the list of the accounts.
    pub fn knows(&self, h: &Host, name: &str) -> Res<bool> {
        self.owner(h)?;
        let list = call(h, "local-accounts", None)?;
        Ok(list.to_string().contains(&format!("\"{name}\"")))
    }
}
