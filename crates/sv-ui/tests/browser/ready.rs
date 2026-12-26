//! Readiness, and the settings of the Microsoft and SAML sign-in (cases 48 to 50 and 53 to 56).
use crate::Case;
use crate::cdp::{Out, text};
use crate::keys::{microsoft_answers, step_up};
use crate::page::Page;

pub const CASES: &[Case] = &[
    ("readiness", |run| run.page("readiness", results)),
    ("ready-run", |run| {
        run.page("ready-run", whole_run)?;
        run.page("ready-follow", |p| {
            p.open("/#/readiness")?;
            p.press("Kiểm tra tất cả")?;
            p.press("Bắt đầu kiểm tra")?;
            let runs = p.sees("Đang kiểm tra:");
            p.go("#/")?;
            p.wait(300)?;
            let before = questions(p)?;
            p.wait(1600)?;
            let after = questions(p)?;
            p.ok(
                "leaving the page ends the questions",
                runs && after == before,
            );
            p.go("#/readiness")?;
            // Only a page that asks about the run gets to know its end.
            let followed = p.sees("Đã kiểm tra xong");
            p.ok("a run under way is followed", followed);
            Ok(())
        })
    }),
    ("ready-advice", |run| run.page("ready-advice", advice)),
    ("ready-browser", |run| {
        run.page("ready-browser", |p| {
            microsoft_answers(p);
            p.open("/#/readiness")?;
            p.press("Kiểm tra từ trình duyệt này")?;
            p.arrives("/signin/microsoft?check=")?;
            let done = p.sees("Đã gửi kết quả về kho");
            p.ok("the result goes to the vault", done);
            let sent = p.probe("sent", "/readiness/browser", "")?;
            let good = sent.matches(r#""state":"ok""#).count() == 4;
            p.ok("four checks passed", good);
            let keys = p.probe("sent", "/auth/microsoft/keys", "")?;
            p.ok("the keys go to the vault", keys.contains("made-up-key-3"));
            p.press("Quay lại")?;
            p.arrives("/#/readiness")
        })?;
        run.on(true, "ready-blocked", |p| {
            p.expect_noise("Content Security Policy");
            p.expect_noise("login.microsoftonline.com");
            p.open("/signin/microsoft?check=/readiness")?;
            let said = p.sees("không được phép kết nối tới Microsoft");
            p.ok("a call that the CSP stopped has its sentence", said);
            p.sees("Đã gửi kết quả về kho");
            let sent = p.probe("sent", "/readiness/browser", "")?;
            let none = !sent.contains(r#""state":"failed""#)
                && sent.matches(r#""state":"not_tested""#).count() == 3;
            p.ok("not tested, and not failed", none);
            let calls = p.take_calls().len();
            p.ok("nothing left the vault", calls == 0);
            p.audit("check-blocked")
        })
    }),
    ("ms-settings", |run| run.page("ms-settings", settings)),
    ("saml", |run| run.page("saml", saml)),
];

fn questions(p: &mut Page) -> Out<usize> {
    Ok(p.probe("sent", "/readiness/runs/", "")?.lines().count())
}

fn results(p: &mut Page) -> Out {
    p.open("/#/readiness")?;
    let open = p.has("Còn 2 điểm chặn")?;
    p.ok("not tested counts where it blocks", open);
    let untested = p.texts(".result.untested .state")?;
    let own = !untested.is_empty() && untested.iter().all(|t| t == "Chưa kiểm tra");
    p.ok("not tested has its own word", own);
    let frames = p.eval(
        "(() => {const f = s => {const c = getComputedStyle(document.querySelector('.result.' + s)); \
         return c.borderTopStyle + c.borderLeftStyle + c.borderLeftColor}; return f('untested') !== f('passed')})()",
    )?;
    p.ok("and its own frame", frames == true);
    let whose = p.has("Từ trình duyệt của Nguyễn Văn An")?;
    p.ok("says whose browser it was", whose);
    let all = p.count(".result")?;
    p.press("Chỉ hiện điểm cần xử lý")?;
    let rest = p.count(".result")?;
    let passed = p.count(".result.passed, .result.unneeded")?;
    p.ok("only what is open", rest > 0 && rest < all && passed == 0);
    Ok(())
}

fn whole_run(p: &mut Page) -> Out {
    p.open("/#/readiness")?;
    p.press("Kiểm tra tất cả")?;
    let list = p.texts(".targets label")?;
    p.ok("the addresses are shown first", list.len() > 1);
    let nothing = p.probe("sent", "/readiness/run", "")?.is_empty();
    p.ok("nothing is sent before the start", nothing);
    let [left_out, others @ ..] = list.as_slice() else {
        return Err("no addresses".into());
    };
    p.press(left_out)?;
    p.press("Bắt đầu kiểm tra")?;
    let runs = p.sees("Đang kiểm tra:");
    p.ok("progress is shown", runs);
    let sent = p.probe("sent", "/readiness/run", "")?;
    let first = sent.lines().next().unwrap_or_default();
    let chosen = !first.contains(left_out) && others.iter().all(|o| first.contains(o));
    p.ok("only the chosen addresses are checked", chosen);
    p.later(60)?;
    let done = p.sees("Đã kiểm tra xong");
    p.ok("the end is said", done);
    Ok(())
}

fn advice(p: &mut Page) -> Out {
    p.open("/#/readiness")?;
    p.press_in("Dùng cấu hình này", "Chuyển nhật ký ra máy chủ")?;
    let there = p.until(|p| Ok(p.address()?.ends_with("#/settings/syslog")));
    p.ok("leads to the settings", there);
    let draft = p.sees("Chưa lưu gì");
    p.ok("says that nothing is saved", draft);
    // Reading the settings sends an empty body.
    let sent = p.probe("sent", "/settings/syslog", "")?;
    p.ok("and saves nothing", sent.trim().is_empty());
    p.audit("draft")?;
    p.go("#/")?;
    p.go("#/settings/syslog")?;
    let gone = !p.has("Chưa lưu gì")?;
    p.ok("good for one look only", gone);
    Ok(())
}

fn settings(p: &mut Page) -> Out {
    const FORM: &str = "Tenant ID|Client ID";
    p.open("/#/settings/microsoft")?;
    let none = p.count("input[type=password]")? == 0;
    let says = p.has("không hỏi client secret")?;
    p.ok("no field for a secret", none && says);
    let tenant = p.eval_text(
        "[...document.querySelectorAll('input')].find(i => i.value.startsWith('11111111-')).id",
    )?;
    let good = p.probe("able", "Lưu", FORM)? == "yes";
    p.ok("whole ids can be saved", good);
    p.fill(&tenant, "11111111-2222")?;
    let said = p.sees("Mỗi ID có dạng");
    let _ = p.probe("press", "Lưu", FORM)?;
    p.wait(400)?;
    let sent = p.probe("sent", "/settings/microsoft", "")?;
    p.ok(
        "half an id is not saved",
        said && !sent.contains("11111111-2222"),
    );

    let waits = |p: &mut Page| p.has("Chờ xác nhận");
    let before = waits(p)?;
    p.press_in("Chấp nhận", "made-up-key-3")?;
    p.press("Chấp nhận")?;
    step_up(p)?;
    let done = p.sees("Đã cập nhật khóa");
    let after = waits(p)?;
    p.ok(
        "a key is accepted after a fresh code",
        before && done && !after,
    );
    let keys = p.count(".keys > li")?;
    p.press_in("Gỡ", "made-up-key-1")?;
    p.press("Gỡ")?;
    let fewer = p.until(|p| Ok(p.count(".keys > li")? + 1 == keys));
    p.ok("a key is removed", fewer);
    Ok(())
}

fn saml(p: &mut Page) -> Out {
    const OTHER: &str = "99999999-2222-4333-8444-555555555555";
    p.open("/#/settings/saml")?;
    let folder = std::env::temp_dir().join(format!("sv-ui-saml-{}", std::process::id()));
    std::fs::create_dir_all(&folder).map_err(text("folder"))?;
    let (bad, good) = (folder.join("bad.xml"), folder.join("good.xml"));
    std::fs::write(&bad, "<html/>").map_err(text("file"))?;
    let metadata = format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sts.windows.net/{OTHER}/"/>"#
    );
    std::fs::write(&good, metadata).map_err(text("file"))?;
    p.choose_file(0, &bad)?;
    let refused = p.sees("không phải metadata");
    let kept = !p.has(OTHER)?;
    p.ok("a file that is no metadata is refused", refused && kept);
    p.choose_file(0, &good)?;
    let read = p.sees("Đã đọc tệp") && p.has(OTHER)?;
    p.ok("the organisation in the file is shown", read);
    std::fs::remove_dir_all(&folder).map_err(text("folder"))?;
    p.probe("press", "Lưu", "Hai giá trị cần chép vào Entra")?;
    let sent = p.until(|p| {
        Ok(p.probe("sent", "/settings/saml", "")?
            .contains("\"step_up_tolerance_seconds\":30"))
    });
    p.ok("settings that are not shown are kept", sent);
    Ok(())
}
