//! Flows of the daily work: values, reasons, approvals, a second person, audit, machines.
use crate::Case;
use crate::cdp::Out;
use crate::keys::step_up;
use crate::page::Page;

pub const CASES: &[Case] = &[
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
    p.press("Hiện")?;
    p.appears(".shown")?;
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
    p.ok("the approved level is chosen", to == "normal");
    p.audit("change-filled")?;
    p.press("Lưu")?;
    let saved = p.sees("Đã lưu");
    p.ok("saved without another request", saved);
    let asked = p.probe("sent", "/changes", "")?;
    p.ok("no new request", asked.lines().all(str::is_empty));
    Ok(())
}
