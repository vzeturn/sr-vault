//! Flows of the vault as a whole: setup, opening, key shares, session, settings with a risk, keyboard, language.
use crate::Case;
use crate::cdp::{Out, text};
use crate::keys::step_up;
use crate::page::Page;

pub const CASES: &[Case] = &[
    ("unseal", |run| run.page("unseal", unseal)),
    ("setup", |run| {
        run.page("setup", setup)?;
        run.page("confirm", |p| {
            p.open("/?mock=confirm")?;
            let closed = p.count("#back-share")? == 1;
            p.ok("a reload keeps the vault closed", closed);
            p.press("Thiết lập lại")?;
            let again = p.count("#setup-code")? == 1;
            p.ok("setup can start again", again);
            Ok(())
        })
    }),
    ("rekey", |run| run.page("rekey", rekey)),
    ("keeptext", |run| run.page("keeptext", keep_text)),
    ("idle", |run| run.page("idle", idle)),
    ("network", |run| {
        run.page("network", network)?;
        run.page("netconfirm", |p| {
            p.open("/?mock=signin#/network-confirm/abc")?;
            p.press("Giữ cài đặt mới")?;
            let kept = p.sees("Đã giữ cài đặt mới");
            p.ok("confirm works without a session", kept);
            p.audit("netconfirm")
        })
    }),
    ("branding", |run| run.page("branding", branding)),
    ("keyboard", |run| run.page("keyboard", keyboard)),
    ("english", |run| run.page("english", english)),
];

fn unseal(p: &mut Page) -> Out {
    p.open("/?mock=sealed")?;
    p.fill("share", "abcdefghij12")?;
    p.press("Gửi mảnh khóa")?;
    let counted = p.sees("Đã nhận 2");
    p.ok("one share more is counted", counted);
    let empty = p.value("share")?.is_empty();
    p.ok("share field is emptied", empty);
    p.audit("unseal-two")?;
    p.fill("share", "abcdefghij34")?;
    p.press("Gửi mảnh khóa")?;
    let open = p.sees("Đăng nhập bằng Microsoft");
    p.ok("open vault leads to sign-in", open);
    Ok(())
}

fn setup(p: &mut Page) -> Out {
    p.open("/?mock=setup")?;
    for (id, text) in [
        ("setup-code", "1234-5678"),
        ("owner", "khan-cap"),
        ("owner-pass", "mot cau dai de nho"),
        ("owner-again", "khac"),
    ] {
        p.fill(id, text)?;
    }
    p.press("Tạo khóa và mở kho")?;
    let refused = p.sees("Hai mật khẩu không giống nhau");
    p.ok("different passwords are refused", refused);
    p.fill("owner-again", "mot cau dai de nho")?;
    p.press("Tạo khóa và mở kho")?;
    let shown = p.sees("Trang này chỉ hiện một lần");
    p.ok("shares are shown", shown);
    p.audit("shares")?;
    let shares = p.texts(".shares code")?;
    p.ok("five shares", shares.len() == 5);
    let [first, second, .., last] = shares.as_slice() else {
        return Err("no shares".into());
    };
    let off = !p.can_press("Tiếp tục: nhập lại để kiểm tra")?;
    p.ok("no way on before the tick", off);
    p.tick("kept")?;
    p.press("Tiếp tục: nhập lại để kiểm tra")?;
    p.appears("#back-share")?;
    let gone = !p
        .eval_text("document.documentElement.outerHTML")?
        .contains(first);
    p.ok("shares are gone from the page", gone);
    let three = p.has("Hãy nhập lại 3 mảnh khóa")?;
    p.ok("asks for three", three);
    p.audit("shareback")?;
    let give = |p: &mut Page, share: &str| {
        p.fill("back-share", share)?;
        p.press("Kiểm tra mảnh này")
    };
    give(p, "khong dung")?;
    let wrong = p.sees("Mảnh khóa không đúng");
    p.ok("wrong share is refused", wrong);
    give(p, last)?;
    let one = p.sees("Đã nhập 1");
    p.ok("one is counted", one);
    give(p, last)?;
    let same = p.sees("Mảnh khóa không đúng") && p.has("Đã nhập 1")?;
    p.ok("the same share is refused", same);
    give(p, second)?;
    let closed = p.count("#back-share")? == 1;
    p.ok("still closed after two", closed);
    give(p, first)?;
    let open = p.sees("Đăng nhập bằng Microsoft");
    p.ok("sign-in only after enough shares", open);
    Ok(())
}

fn rekey(p: &mut Page) -> Out {
    p.open("/#/system")?;
    p.press("Thay các mảnh khóa")?;
    p.fill("shares", "3")?;
    p.fill("threshold", "2")?;
    p.audit("rekey-ask")?;
    p.press("Tạo mảnh khóa mới")?;
    step_up(p)?;
    p.appears(".shares code")?;
    let shares = p.texts(".shares code")?;
    p.ok("three new shares", shares.len() == 3);
    p.audit("rekey-shares")?;
    p.tick("kept")?;
    p.press("Tiếp tục: nhập lại để kiểm tra")?;
    p.appears("#back-share")?;
    p.audit("rekey-back")?;
    for s in shares.iter().take(2) {
        p.fill("back-share", s)?;
        p.press("Kiểm tra mảnh này")?;
    }
    let valid = p.sees("Các mảnh khóa mới đã có hiệu lực") && p.vanishes("dialog[open]");
    p.ok("new shares are valid", valid);
    Ok(())
}

fn keep_text(p: &mut Page) -> Out {
    p.open("/#/system")?;
    p.press("Thay các mảnh khóa")?;
    p.fill("shares", "7")?;
    for _ in 0..4 {
        p.key("Shift", 8)?;
        p.later(35)?;
    }
    let asked = p.probe("sent", "/auth/me", "")?.lines().count();
    p.ok("the session was refreshed", asked > 1);
    let kept = p.value("shares")? == "7";
    p.ok("typed text survives a session refresh", kept);
    Ok(())
}

fn idle(p: &mut Page) -> Out {
    p.open("/")?;
    p.later(9 * 60 + 5)?;
    let warned = p.sees("Bạn còn làm việc không");
    p.ok("idle warning", warned);
    p.audit("idle")?;
    p.later(70)?;
    let closed = p.sees("Phiên đã đóng");
    p.ok("session closes", closed);
    Ok(())
}

fn network(p: &mut Page) -> Out {
    p.open("/#/settings/network")?;
    p.fill("n-addr", "10.0.0.300/24")?;
    let off = p.until(|p| Ok(!p.can_press("Xem lại thay đổi")?));
    p.ok("review is off for a wrong address", off);
    let said = p.sees("Nhập địa chỉ kèm mặt nạ");
    p.ok("wrong address is refused", said);
    p.fill("n-addr", "10.0.0.30/24")?;
    p.press("Xem lại thay đổi")?;
    p.audit("net-review")?;
    p.press("Áp dụng")?;
    p.appears("a[href*=network-confirm]")?;
    let to =
        p.eval_text("document.querySelector('a[href*=network-confirm]').getAttribute('href')")?;
    let good = to.starts_with("https://10.0.0.30") && to.contains("/#/network-confirm/");
    p.ok("link leads to the new address", good);
    p.audit("net-wait")?;
    p.later(121)?;
    let over = p.sees("Đã hết thời gian");
    p.ok("time over is said", over);
    Ok(())
}

fn branding(p: &mut Page) -> Out {
    p.open("/#/settings/branding")?;
    let folder = std::env::temp_dir().join(format!("sv-ui-brand-{}", std::process::id()));
    std::fs::create_dir_all(&folder).map_err(text("folder"))?;
    let (svg, font) = (folder.join("l.svg"), folder.join("f.woff2"));
    let logo = r#"<svg xmlns="http://www.w3.org/2000/svg"/>"#;
    std::fs::write(&svg, logo).map_err(text("logo"))?;
    std::fs::write(&font, "wOF2x").map_err(text("font"))?;
    for i in 0..p.count("input[type=file]")? {
        let takes = p.eval_text(&format!(
            "document.querySelectorAll('input[type=file]')[{i}].accept"
        ))?;
        let file = if takes.contains("woff2") { &font } else { &svg };
        p.choose_file(i, file)?;
    }
    std::fs::remove_dir_all(&folder).map_err(text("folder"))?;
    const IMG: &str = ".nav .brand-slot img";
    p.appears(IMG)?;
    let quiet = !p.eval_text("document.title")?.contains("hacked");
    p.ok("logo only as <img>, script did not run", quiet);
    let away = !p
        .eval_text("document.documentElement.outerHTML")?
        .contains("Sample Co");
    p.ok("no foreign svg in the page", away);
    let clear = p.eval(
        "(() => {const i = document.querySelector('.nav .brand-slot img').getBoundingClientRect(), \
         s = document.querySelector('.nav .brand-slot').getBoundingClientRect(), half = i.height / 2 - 0.5; \
         return i.height > 4 && i.top - s.top >= half && s.bottom - i.bottom >= half && i.left - s.left >= half})()",
    )?;
    p.ok("clear space half the height", clear == true);
    let style = |p: &mut Page, name: &str| {
        p.eval_text(&format!(
            "getComputedStyle(document.documentElement).getPropertyValue('{name}').trim()"
        ))
    };
    let font = style(p, "--font-head")?.contains("Brand Headline");
    p.ok("brand font in use", font);
    p.fill("b-accent", "#00a7b5")?;
    p.fill("b-ink", "#7a7a7a")?;
    let refused = p.sees("Không dùng được");
    p.ok("light ink is refused", refused);
    p.fill("b-ink", "#1d1d3b")?;
    p.fill("b-action", "#7bba3e")?;
    let moved = p.sees("Liên kết sẽ dùng");
    p.ok("light link colour is adjusted", moved);
    p.press("Lưu")?;
    let used = p.until(|p| Ok(style(p, "--primary")? == "#00a7b5"));
    p.ok("palette is on the page", used);
    p.eval("scrollTo(0, 0)")?;
    // The message about the saved palette lies over the page for five seconds, on purpose.
    let quiet = p.vanishes(".toasts > *");
    p.ok("the message goes away", quiet);
    p.audit("brand-custom")?;
    p.press("Về mặc định")?;
    p.press("Về mặc định")?;
    let back = p.until(|p| Ok(style(p, "--primary")? == "#fdb913" && p.count(IMG)? == 0));
    p.ok("default is back", back);
    Ok(())
}

fn keyboard(p: &mut Page) -> Out {
    p.open("/")?;
    p.key("Tab", 0)?;
    let first = p.eval_text("document.activeElement.className")?;
    p.ok("first stop is the skip link", first == "skip");
    p.key("Enter", 0)?;
    let main = p.until(|p| Ok(p.eval_text("document.activeElement.id")? == "main"));
    p.ok("skip link moves to main", main);
    p.key("k", 2)?;
    p.appears("dialog.palette[open], dialog[open] input[type=search]")?;
    p.write("sql-app")?;
    let found = p.until(|p| Ok(p.count("#palette-list li")? > 0 && p.has("sql-app")?));
    p.ok("quick search finds a secret", found);
    p.audit("palette")?;
    p.key("Enter", 0)?;
    let opened = p.until(|p| Ok(p.address()?.contains("#/secrets/")));
    p.ok("quick search opens a secret", opened);
    p.rest()?;
    p.eval("document.querySelector('.panel button').focus()")?;
    p.key("Tab", 0)?;
    let line = p.eval_text("getComputedStyle(document.activeElement).outlineStyle")?;
    p.ok("focus is visible", line != "none");
    p.key("Escape", 0)?;
    let closed = p.vanishes(".panel");
    p.ok("Escape closes the panel", closed);
    Ok(())
}

fn english(p: &mut Page) -> Out {
    p.open("/#/secrets")?;
    p.press("EN, English")?;
    let lang = p.eval_text("document.documentElement.lang")?;
    let now = p.sees("Add secret") && lang == "en";
    p.ok("English without a reload", now);
    let frame = p.eval_text(
        "document.querySelector('main h1').innerText + document.querySelector('nav').innerText",
    )?;
    let marks = "ăâđêôơưạảấầẩậắằặẹẻếềểễệỉịọỏốồổộớờởợụủứừửựỳỵỷ";
    let left = frame.to_lowercase().chars().any(|c| marks.contains(c));
    p.ok("no Vietnamese left in the frame", !left);
    p.audit("english")
}
