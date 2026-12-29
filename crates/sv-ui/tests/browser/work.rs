//! Flows of the daily work: values, reasons, approvals, a second person, audit, machines.
use crate::Case;
use crate::cdp::Out;
use crate::keys::step_up;
use crate::page::Page;
use crate::vault::through_a_restart;
use std::path::Path;
use std::time::Duration;

const OTHER_FILE: &str = "Gửi tệp sao lưu khác";

/// A new machine that waits for the shares of the wrong file takes another one; a vault in use does not offer it.
fn restore_again(p: &mut Page) -> Out {
    p.open("/?mock=setup#/restore")?;
    send_backup(p, concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))?;
    p.fill("share", "made-up-share")?;
    p.press("Gửi mảnh khóa")?;
    let counted = p.sees("đã nhận 1 mảnh");
    p.ok("a share of the first file is counted", counted);
    p.press(OTHER_FILE)?;
    send_backup(p, concat!(env!("CARGO_MANIFEST_DIR"), "/README.md"))?;
    let anew = p.sees("đã nhận 0 mảnh");
    p.ok("the second file waits with no share", anew);
    p.audit("restore-again")?;
    p.open("/?mock=restoring#/restore")?;
    let kept = p.sees("Chủ sở hữu có thể hủy ở trang Hệ thống.");
    let offered = p.has(OTHER_FILE)?;
    p.ok(
        "a vault in use is only cancelled, on its System page",
        kept && !offered,
    );
    // The last share ends this server: the page waits for the next one and goes on to open the restored vault.
    p.open("/?mock=restoringnew#/restore")?;
    p.fill("share", "the-last-share")?;
    p.press("Gửi mảnh khóa")?;
    let (waited, reached) = through_a_restart(p, |p| {
        Ok(p.has("kho được khôi phục")? && p.count("#share")? == 1)
    });
    p.ok("the page says that the server is starting again", waited);
    p.ok("it goes on to the restored vault by itself", reached);
    // One that stays away: after a minute the reload a new certificate needs is offered.
    p.open("/?mock=restoringnew#/restore")?;
    p.fill("share", "the-lost-share")?;
    p.press("Gửi mảnh khóa")?;
    let early = p.sees("Máy chủ đang khởi động lại") && p.count(".reload")? == 0;
    p.ok("the page waits without the reload at first", early);
    let late = p.within(Duration::from_secs(90), &mut |p| {
        Ok(p.count(".reload")? == 1)
    });
    p.ok("then it offers the reload", late);
    p.audit("restore-waits")
}

fn send_backup(p: &mut Page, file: &str) -> Out {
    p.appears("#restore-file")?;
    p.fill("setup-code", "1234-5678")?;
    p.choose_file(0, Path::new(file))?;
    p.press("Gửi tệp sao lưu")?;
    p.appears("#share")
}

pub const CASES: &[Case] = &[
    ("restore-again", |run| {
        run.page("restore-again", restore_again)
    }),
    ("reveal", |run| run.page("reveal", reveal)),
    ("reason", |run| run.page("reason", reason)),
    ("grant", |run| run.page("grant", grant)),
    ("provider", |run| run.page("provider", provider)),
    ("approval", |run| run.page("approval", approval)),
    ("change", |run| run.page("change", change)),
    ("approved-change", |run| {
        run.page("approved-change", approved_change)
    }),
    ("chain", |run| {
        for (scene, says) in [
            ("", "chưa được đối chiếu với bản sao"),
            ("damaged", "bị đứt từ bản ghi số 9120"),
            ("compared", "Đối chiếu lần cuối"),
        ] {
            run.page(&format!("chain{scene}"), |p| {
                p.open(&format!("/?mock={scene}#/audit"))?;
                let said = p.sees(says);
                p.ok("the state of the chain", said);
                let hint = p.has("Thiết lập chuyển nhật ký")?;
                p.ok("hint only without comparison", hint == scene.is_empty());
                Ok(())
            })?;
        }
        Ok(())
    }),
    ("machine", |run| {
        run.page("machine", |p| {
            p.open("/#/machines")?;
            p.press("Thêm máy")?;
            p.fill("m-name", "erp-web-09")?;
            p.press("Lưu")?;
            let once = p.sees("chỉ hiện một lần");
            p.ok("credentials are shown once", once);
            p.audit("machine-keys")
        })
    }),
    ("xss", |run| {
        run.page("xss", |p| {
            p.open("/#/secrets/s-16")?;
            p.press("Hiện")?;
            let text = p.sees("<img src=x onerror=alert(1)>");
            let made = p.count("img[src=x]")?;
            p.ok("hostile names stay text", text && made == 0);
            Ok(())
        })
    }),
];

const LONG_REASON: &str = "kiem tra su co";

fn reveal(p: &mut Page) -> Out {
    p.open("/#/secrets")?;
    p.eval("[...document.querySelectorAll('td a')].find(a => a.innerText.includes('pg-bao-cao')).click()")?;
    p.rest()?;
    let masked = p.count(".shown")? == 0;
    p.ok("value is masked at first", masked);
    // Every text the countdown has, from its first one.
    p.eval("window.__left = []; new MutationObserver(() => document.querySelectorAll('.left').forEach(e => window.__left.push(e.textContent))).observe(document.body, { subtree: true, childList: true, characterData: true })")?;
    p.press("Hiện")?;
    p.appears(".shown")?;
    p.rest()?;
    let said = p.eval_text("window.__left.join('|')")?;
    let full = !said.is_empty() && !said.contains(" 0 giây");
    p.ok("the countdown starts with the full time", full);
    let value = p.texts(".shown")?.concat();
    p.ok("value is shown", value.len() > 3);
    let runs = p.has("Tự ẩn sau")?;
    p.ok("countdown is shown", runs);
    for look in ["light", "dark"] {
        p.look(look)?;
        p.audit(&format!("revealed-1280-{look}"))?;
    }
    p.size(390)?;
    for look in ["dark", "light"] {
        p.look(look)?;
        p.audit(&format!("revealed-390-{look}"))?;
    }
    p.size(1280)?;
    p.later(31)?;
    let gone = p.vanishes(".shown")
        && !p
            .eval_text("document.documentElement.outerHTML")?
            .contains(&value);
    p.ok("value is gone after 30 s", gone);
    p.press("Chép")?;
    const READ: &str = "navigator.clipboard.readText()";
    let filled = p.until(|p| Ok(!p.eval_text(READ)?.trim().is_empty()));
    p.ok("clipboard is filled", filled);
    p.later(31)?;
    let cleared = p.until(|p| Ok(p.eval_text(READ)?.trim().is_empty()));
    p.ok("clipboard is cleared after 30 s", cleared);
    p.press("Hiện")?;
    p.appears(".shown")?;
    p.key("Escape", 0)?;
    let gone = p.vanishes(".panel") && p.count(".shown")? == 0;
    p.ok("closing the panel removes the value", gone);
    Ok(())
}

fn reason(p: &mut Page) -> Out {
    p.open("/#/secrets/s-1")?;
    p.press("Hiện")?;
    p.appears("#reason")?;
    p.audit("reason")?;
    p.press("Hiện")?;
    let short = p.sees("ít nhất 5 ký tự");
    p.ok("short reason is refused", short);
    p.fill("reason", LONG_REASON)?;
    p.press("Hiện")?;
    p.appears(".shown")?;
    p.ok("shown after a reason", true);

    // A critical one also wants a fresh code. Here the account had many wrong ones: two codes in a row.
    p.open("/#/secrets/s-8")?;
    p.press("Hiện")?;
    p.fill("reason", LONG_REASON)?;
    p.press("Hiện")?;
    p.appears("#step-up-code")?;
    p.audit("step-up")?;
    p.code("step-up-code", "111111")?;
    p.appears("#step-up-next")?;
    let said = p.has("Nhập thêm mã kế tiếp")?;
    p.ok("asks for the next code as well", said);
    p.audit("step-up-two")?;
    p.code("step-up-next", "000000")?;
    let empty = p.until(|p| Ok(p.value("step-up-next")?.is_empty()));
    p.ok("a wrong code empties the fields", empty);
    p.fill("step-up-code", "123456")?;
    p.code("step-up-next", "654321")?;
    p.appears(".shown")?;
    p.ok("call is repeated after step-up", true);
    Ok(())
}

/// The vault wants "/" for all folders and refuses an empty text, and so does the mock.
fn grant(p: &mut Page) -> Out {
    const GROUP: &str = "Vault.Everything";
    p.open("/#/access")?;
    p.press("Cấp quyền")?;
    p.fill("g-subject", GROUP)?;
    p.press("Lưu")?;
    let row = |p: &mut Page| -> Out<Option<String>> {
        let rows = p.texts("tbody tr")?;
        Ok(rows.into_iter().find(|r| r.contains(GROUP)))
    };
    let there = p.until(|p| Ok(row(p)?.is_some_and(|r| r.contains("Tất cả thư mục"))));
    p.ok("a right on all folders", there);
    let sent = p.probe("sent", "/grants", "")?;
    p.ok("said with a slash", sent.contains(r#""folder":"/""#));
    // Opened again it has to stay the same right.
    p.press(GROUP)?;
    let shown = p.value("g-folder")?;
    p.press("Lưu")?;
    let same = p.until(|p| Ok(p.probe("sent", "/grants/", "")?.contains(r#""folder":"/""#)));
    p.ok("and stays it", shown.is_empty() && same);
    Ok(())
}

fn provider(p: &mut Page) -> Out {
    p.reply("https://idp.example.test/", 200, "<p>idp</p>");
    p.open("/#/secrets/s-8")?;
    p.press("Hiện")?;
    p.fill("reason", LONG_REASON)?;
    p.press("Hiện")?;
    p.appears("#step-up-code")?;
    let links = p.count("a[href*='/auth/saml']")?;
    p.ok("no link starts a step-up", links == 0);
    let _ = p.press("Đăng nhập lại một lần");
    let there = p.until(|p| Ok(p.address()? == "https://idp.example.test/again"));
    p.ok("step-up goes to the identity provider", there);
    Ok(())
}

fn approval(p: &mut Page) -> Out {
    p.open("/#/secrets/s-2")?;
    p.press("Hiện")?;
    if p.count("#reason")? > 0 {
        p.fill("reason", LONG_REASON)?;
        p.press("Hiện")?;
    }
    p.appears("#approval-reason")?;
    p.audit("ask-approval")?;
    p.fill("approval-reason", LONG_REASON)?;
    // Two quick clicks (case 26).
    p.eval("for (let i = 0; i < 2; i++) probe('press', 'Gửi yêu cầu', '')")?;
    let sent = p.sees("Đã gửi yêu cầu");
    p.ok("request is sent", sent);
    let bodies = p.probe("sent", "/approvals", "")?;
    let writes = bodies.lines().filter(|l| l.contains(LONG_REASON)).count();
    p.ok("two quick clicks send one request", writes == 1);
    Ok(())
}

fn change(p: &mut Page) -> Out {
    const MINE: &str = "Yêu cầu của bạn";
    p.open("/#/secrets/s-2")?;
    let waits = p.has("đã xin thay đổi mức bảo vệ")?;
    p.ok("panel shows the waiting change", waits);
    p.audit("change-panel")?;
    p.press("Sửa")?;
    let plain = p.can_press("Lưu")?;
    p.ok("plain save first", plain);
    p.tick("s-approval")?;
    let said = p.has("nên cần người thứ hai duyệt")? && p.has("Tắt yêu cầu phê duyệt")?;
    p.ok("second person is announced", said);
    p.audit("change-edit")?;
    p.press("Gửi yêu cầu")?;
    let stays = p.count("#s-why")? == 1 && p.count("dialog[open]")? == 1;
    p.ok("needs a reason", stays);
    p.fill("s-why", "ung dung chay dem")?;
    p.press("Gửi yêu cầu")?;
    let sent = p.sees("Sau khi người thứ hai duyệt");
    p.ok("request is sent", sent);
    p.press("Sửa")?;
    p.fill("s-name", "ops/sql-sa")?;
    p.press("Lưu")?;
    p.appears("#s-why")?;
    p.ok("server says second person for a folder", true);
    p.fill("s-why", "doi nhom quan ly")?;
    p.press("Gửi yêu cầu")?;

    p.go("#/approvals")?;
    p.until(|p| p.has(MINE));
    let rows = p.texts(".changes li")?;
    let mine = rows.iter().filter(|r| r.contains(MINE)).count();
    p.ok("own request cannot be decided", mine == 2);
    p.press_in("Duyệt", "Đưa ra khỏi thư mục|Lê Thu Hà")?;
    p.press("Duyệt")?;
    let why = p.sees("không chứng minh được hai người khác nhau");
    p.ok("not proved different is explained", why);
    p.audit("not-proved")?;
    p.press("Hủy")?;

    p.go("#/access")?;
    p.press("Người dùng")?;
    p.press("Nối tài khoản")?;
    p.press("Nối tài khoản")?;
    let both = p.sees("Hãy chọn cả hai tài khoản");
    p.ok("both accounts are needed", both);
    p.fill("link-saml", "i-5")?;
    p.fill("link-ldap", "i-6")?;
    p.press("Nối tài khoản")?;
    step_up(p)?;
    let linked = p.sees("Đã nối hai tài khoản");
    p.ok("linked", linked);
    p.go("#/approvals")?;
    p.press_in("Duyệt", "Đưa ra khỏi thư mục|Lê Thu Hà")?;
    p.press("Duyệt")?;
    let done = p.sees("Đã duyệt yêu cầu");
    p.ok("approved after the link", done);
    Ok(())
}

/// Case 61: after the approval the one who asked makes the edit, once.
fn approved_change(p: &mut Page) -> Out {
    p.open("/#/secrets/s-15")?;
    let told = p.sees("đã duyệt thay đổi của bạn");
    p.ok("the panel says that it is approved", told);
    p.audit("change-ready")?;
    p.press("Sửa")?;
    let filled = p.sees("Thay đổi đã được duyệt và được điền sẵn");
    p.ok("the editor says that it is filled in", filled);
    let to = p.value("s-sens")?;
    // The options of a choice are numbered in the order of the levels: the first is the normal one.
    p.ok("the approved level is chosen", to == "0");
    p.audit("change-filled")?;
    p.press("Lưu")?;
    let saved = p.sees("Đã lưu");
    p.ok("saved without another request", saved);
    let asked = p.probe("sent", "/changes", "")?;
    p.ok("no new request", asked.lines().all(str::is_empty));
    Ok(())
}
