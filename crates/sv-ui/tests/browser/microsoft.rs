//! The settings of the Microsoft sign-in, the test sign-in, the signing keys and the waiting links (cases 66 to 68, 71, 72).
use crate::Case;
use crate::cdp::Out;
use crate::keys::{ACCESS_TOKEN, ID_TOKEN, MICROSOFT, microsoft_answers, step_up};
use crate::page::Page;

const OTHER_ID: &str = "99999999-2222-4333-8444-555555555555";
const TRY: &str = "Thử đăng nhập";
const ON: &str = "Bật";

pub const CASES: &[Case] = &[
    ("ms-settings", |run| {
        run.page("ms-ids", ids)?;
        run.page("ms-keylist", keys)
    }),
    ("ms-switch", |run| {
        run.page("ms-untested", |p| {
            p.open("/?mock=msoff#/settings/microsoft")?;
            locked(p, "Đăng nhập thử đã đạt trong vòng một ngày qua")
        })?;
        run.page("ms-noway", |p| {
            p.open("/?mock=msnoway#/settings/microsoft")?;
            locked(
                p,
                "Có tài khoản khẩn cấp đã đăng nhập được bằng mã xác thực",
            )
        })?;
        run.page("ms-switch", switch)
    }),
    ("ms-trial", |run| {
        run.page("ms-trial", trial)?;
        run.page("ms-trial-bad", |p| {
            leaves(p, "msfail")?;
            p.open("/signin/microsoft?code=made-up-code&state=made-up-state&mock=msfail")?;
            let why = p.sees("Đăng nhập thử chưa đạt") && p.has("chưa được gán vào ứng dụng")?;
            p.ok("a failed test says why", why);
            Ok(())
        })?;
        run.page("ms-trial-declined", |p| {
            leaves(p, "msoff")?;
            p.open("/signin/microsoft?error=access_denied&error_description=AADSTS65001%3A+x&state=made-up-state&mock=msoff")?;
            let why = p.sees("Đăng nhập thử chưa đạt") && p.has("cấp quyền (consent)")?;
            p.ok("what Microsoft refuses in a test has its sentence", why);
            let told = p.until(|p| {
                Ok(p.probe("sent", "/settings/microsoft/test/finish", "")?.contains("AADSTS65001"))
            });
            p.ok("and the vault gets to know it", told);
            Ok(())
        })?;
        run.page("ms-trial-alone", |p| {
            leaves(p, "msoff")?;
            p.open("/signin/microsoft?code=made-up-code&state=made-up-state&mock=signin")?;
            let said = p.sees("Đăng nhập thử chưa đạt");
            let quiet = p.probe("sent", "/microsoft/", "")?.is_empty() && p.take_calls().len() <= 1;
            p.ok("without a session nothing is sent", said && quiet);
            Ok(())
        })
    }),
    ("ms-told", |run| {
        run.page("ms-told", |p| {
        p.open("/signin/microsoft?error=access_denied&error_description=AADSTS50105%3A+x&state=made-up-state&mock=signin")?;
        let told = p.until(|p| {
            let sent = p.probe("sent", "/auth/microsoft/finish", "")?;
            Ok(sent.contains("AADSTS50105") && sent.contains("made-up-state") && sent.contains(r#""id_token":"""#))
        });
        p.ok("a refusal is told to the vault", told);
        let own = p.has("chưa được gán")? && !p.has("AADSTS50105: x")?;
        p.ok("the page shows its own sentence", own);
        Ok(())
    })
    }),
    ("ms-waiting", |run| {
        run.page("ms-waiting", accepted)?;
        run.page("ms-refused-link", |p| {
            people(p)?;
            p.press("Từ chối")?;
            p.press("Từ chối")?;
            step_up(p)?;
            let done = p.sees("Đã từ chối yêu cầu") && nobody_waits(p);
            p.ok("a link can be refused without a code", done);
            Ok(())
        })
    }),
];

fn ids(p: &mut Page) -> Out {
    const FORM: &str = "Tenant ID|Client ID";
    p.open("/?mock=msoff#/settings/microsoft")?;
    let none = p.count("input[type=password]")? == 0;
    let says = p.has("không hỏi client secret")?;
    p.ok("no field for a secret", none && says);
    let address = p.has("https://vault.corp.example/signin/microsoft")?;
    p.ok("shows the address that the vault names", address);
    let good = p.probe("able", "Lưu", FORM)? == "yes";
    p.ok("whole ids can be saved", good);
    let can = p.can_press(TRY)?;
    p.ok("saved ids can be tried", can);
    p.fill("tenant", "11111111-2222")?;
    let said = p.sees("Mỗi ID có dạng");
    let _ = p.probe("press", "Lưu", FORM)?;
    p.wait(400)?;
    let sent = p.probe("sent", "/settings/microsoft", "")?;
    p.ok(
        "half an id is not saved",
        said && !sent.contains("11111111-2222"),
    );
    p.fill("tenant", OTHER_ID)?;
    let first = p.sees("Hãy lưu hai ID trước") && !p.can_press(TRY)?;
    p.ok("a test needs saved ids", first);

    p.open("/#/settings/microsoft")?;
    let way = p.has("Khi Microsoft không hoạt động")? && p.has("/signin?manual=1")?;
    p.ok("the way back is on the page", way);
    p.fill("client", OTHER_ID)?;
    let off_first = p.sees("Hãy tắt đăng nhập Microsoft trước");
    let shut = p.probe("able", "Lưu", FORM)? == "no";
    p.ok("other ids only after switching off", off_first && shut);
    Ok(())
}

fn keys(p: &mut Page) -> Out {
    p.open("/#/settings/microsoft")?;
    let waits = |p: &mut Page| p.has("Chờ xác nhận");
    let before = waits(p)?;
    p.press_in("Chấp nhận", "made-up-key-3")?;
    step_up(p)?;
    p.appears("#own-code")?;
    p.code("own-code", "000000")?;
    p.wait(400)?;
    let still = p.count("#own-code")? == 1 && waits(p)?;
    p.ok("a wrong code accepts nothing", still);
    p.code("own-code", "123456")?;
    let done = p.sees("Đã cập nhật khóa");
    let after = p.until(|p| Ok(!waits(p)?));
    p.ok("a key is accepted with a code", before && done && after);
    let keys = p.count(".keys > li")?;
    p.press_in("Gỡ", "made-up-key-1")?;
    p.appears("#own-code")?;
    p.code("own-code", "123456")?;
    let gone = p.sees("Đã gỡ, không được tin") && p.count(".keys > li")? == keys;
    p.ok("a removed key stays in the list, not trusted", gone);
    Ok(())
}

/// The button to switch on is there, but it stays locked and this need is the one that is open.
fn locked(p: &mut Page, need: &str) -> Out {
    let shut = !p.can_press(ON)?;
    let four = p.count(".needs li")? == 4;
    let named = p.eval_text(
        "[...document.querySelectorAll('.needs li')].filter(l => l.textContent.includes('Còn thiếu')).map(l => l.textContent).join('|')",
    )?;
    p.ok(
        &format!("locked: {need}"),
        shut && four && named.contains(need) && !named.contains('|'),
    );
    Ok(())
}

fn switch(p: &mut Page) -> Out {
    p.open("/?mock=mstested#/settings/microsoft")?;
    let all = !p.has("Còn thiếu")? && p.can_press(ON)?;
    p.ok("nothing is missing, so it can be switched on", all);
    p.press(ON)?;
    step_up(p)?;
    let on = p.sees("Đang bật. Trang đăng nhập có nút Microsoft");
    let sent = p.probe("sent", "/settings/microsoft", "")?;
    p.ok("it is on", on && sent.contains(r#""enabled":true"#));
    p.press("Tắt")?;
    let asked = p.sees("Tắt đăng nhập Microsoft?");
    p.press("Tắt")?;
    let off = p.vanishes("dialog") && p.sees("Nút bật mở khi đủ bốn điều này");
    p.ok("it is switched off after a question", asked && off);
    Ok(())
}

/// Starts the test on the settings page and goes to Microsoft.
pub fn leaves(p: &mut Page, scene: &str) -> Out {
    microsoft_answers(p);
    p.open(&format!("/?mock={scene}#/settings/microsoft"))?;
    p.press(TRY)?;
    p.appears("#step-up-code")?;
    p.code("step-up-code", "123456")?;
    if p.until(|p| Ok(p.address()?.starts_with(MICROSOFT))) {
        p.take_calls();
        Ok(())
    } else {
        Err("the test did not go to Microsoft".into())
    }
}

fn trial(p: &mut Page) -> Out {
    const RETURN: &str = "/signin/microsoft?code=made-up-code&state=made-up-state&mock=msoff";
    leaves(p, "msoff")?;
    p.open(RETURN)?;
    let good = p.sees("Đăng nhập thử đã đạt") && p.has("minh.anh@corp.example")?;
    p.ok("the test passed, with the account", good);
    let nobody = p.has("Không ai được đăng nhập")?;
    p.ok("says that nobody was signed in", nobody);
    let sent = p.probe("sent", "/settings/microsoft/test/", "")?;
    let only_id = sent.contains(ID_TOKEN) && !sent.contains(ACCESS_TOKEN);
    let code = sent.contains("made-up-code");
    p.ok("only the ID token goes to the vault", only_id && !code);
    let real = p.probe("sent", "/auth/microsoft/finish", "")?;
    p.ok("it is no sign-in", real.is_empty());
    let kept = p.eval_text("JSON.stringify(sessionStorage) + JSON.stringify(localStorage)")?;
    p.ok("the note is used up", !kept.contains("made-up"));
    p.press("Về trang cài đặt")?;
    p.arrives("/#/settings/microsoft")?;
    p.open(RETURN)?;
    p.arrives("/#/secrets")?;
    p.ok("without the note it is an ordinary sign-in", true);
    Ok(())
}

fn people(p: &mut Page) -> Out {
    p.open("/#/access")?;
    p.press("Người dùng")?;
    let both = p.sees("Chờ quản trị viên xác nhận")
        && p.has("le.hoang.minh@corp.example")?
        && p.has("minhlh")?;
    p.ok("both accounts are shown", both);
    Ok(())
}
fn nobody_waits(p: &mut Page) -> bool {
    p.until(|p| Ok(!p.has("Chờ quản trị viên xác nhận")?))
}

fn accepted(p: &mut Page) -> Out {
    people(p)?;
    p.press("Chấp nhận nối")?;
    step_up(p)?;
    p.appears("#own-code")?;
    p.code("own-code", "123456")?;
    let done = p.sees("Đã nối hai tài khoản") && nobody_waits(p);
    let sent = p.probe("sent", "/auth/microsoft/links", "")?;
    let whole = sent.contains(r#""accept":true"#) && sent.contains(r#""code":"123456""#);
    p.ok("a link is accepted with a code", done && whole);
    Ok(())
}
