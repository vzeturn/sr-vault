//! Every screen in four widths and two looks: src/mock/probe.rs measures the places, axe-core the accessibility rules.
use crate::cdp::Out;
use crate::keys::{microsoft_answers, sign_in, step_up};
use crate::microsoft::leaves;
use crate::page::Page;
use crate::signin::{link_names, link_waits};
use crate::{Case, Run};
use sv_ui::parts::{Part, released};
use sv_ui::route::Route;

type Steps = fn(&mut Page) -> Out;

const WIDE: &[u32] = &[1920, 1280];
const NARROW: &[u32] = &[768, 390];
const ALL: &[u32] = &[1920, 1280, 768, 390];

/// The address as the run wants it: with SV_PARTS=release nothing of a part that is switched off, and None for its own screens.
fn shown(name: &str, address: &str) -> Option<String> {
    if std::env::var("SV_PARTS").as_deref() != Ok("release") {
        return Some(address.to_owned());
    }
    let hash = address.find('#').map_or("#/", |at| &address[at..]);
    let microsoft = name.starts_with("ms") || name == "going";
    if Route::parse_with(hash, |p| p.is_none_or(released)) == Route::Missing && name != "missing"
        || (microsoft && !released(Part::Microsoft))
    {
        return None;
    }
    let (path, rest) = address.split_at(address.find('#').unwrap_or(address.len()));
    let sign = if path.contains('?') { '&' } else { '?' };
    Some(format!("{path}{sign}parts=release{rest}"))
}

/// Opens one screen and measures it. A page is loaded once and then takes every width and look.
fn screen(run: &mut Run, name: &str, address: &str, widths: &[u32], steps: Steps) -> Out {
    let Some(address) = shown(name, address) else {
        return Ok(());
    };
    run.page(name, |p| {
        microsoft_answers(p);
        p.open(&address)?;
        steps(p)?;
        for width in widths {
            p.size(*width)?;
            for look in ["light", "dark"] {
                p.look(look)?;
                p.audit(&format!("{name}-{width}-{look}"))?;
            }
        }
        Ok(())
    })
}

fn case(name: &'static str, run: fn(&mut Run) -> Out) -> Case {
    (name, run)
}

macro_rules! screens { ($($name:literal, $address:literal $(, $steps:expr)?;)*) => {
    pub fn cases() -> Vec<Case> {
        let mut all: Vec<Case> = vec![$(case($name, |run| {
            let steps: Steps = |_| Ok(());
            $(let steps: Steps = { let _ = steps; $steps };)?
            screen(run, $name, $address, ALL, steps)
        })),*];
        all.push(case("planted", |run| run.page("planted", planted)));
        // This one stays for ten seconds only.
        all.push(case("going", |run| {
            screen(run, "going", "/?mock=auto", WIDE, going)?;
            screen(run, "going", "/?mock=auto", NARROW, going)
        }));
        all
    }
}; }

fn open_help(p: &mut Page) -> Out {
    p.appears(".lost summary")?;
    p.eval("document.querySelectorAll('.lost details').forEach(d => d.open = true)")?;
    Ok(())
}

/// Faults put into a good page on purpose: a measurement that finds nothing proves nothing.
fn planted(p: &mut Page) -> Out {
    const FAULTS: &str = "(() => {
        const add = (tag, text, style) => {
            const e = document.createElement(tag);
            e.textContent = text;
            Object.assign(e.style, style);
            document.querySelector('main').append(e);
            return e;
        };
        add('p', 'first text here', {height: '0'});
        add('p', 'second text here', {margin: '0'});
        add('p', 'a text that has no room at all', {width: '40px', overflow: 'hidden', whiteSpace: 'nowrap'});
        add('div', 'a wide text', {width: '9000px'});
        add('button', 'x', {width: '10px', height: '10px', padding: '0', display: 'block'});
        add('p', 'a pale text', {color: '#eee', background: '#fff'});
        add('img', '', {width: '30px'}).src = '/favicon.svg';
    })()";
    p.open("/#/secrets")?;
    let before = p.measure()?.len();
    p.ok("nothing is wrong before", before == 0);
    p.eval(FAULTS)?;
    p.rest()?;
    let found = p.measure()?.join("\n");
    for fault in [
        "text over text: \"first text here\"",
        "cut off: \"a text that has no room at all\"",
        "the page scrolls sideways",
        "small target 10x10: x",
        "axe color-contrast",
        "axe image-alt",
    ] {
        p.ok(&format!("finds: {fault}"), found.contains(fault));
    }
    Ok(())
}

fn going(p: &mut Page) -> Out {
    let there = p.sees("Đang chuyển tới Microsoft");
    p.ok("is on the way", there);
    Ok(())
}

screens! {
    "setup", "/?mock=setup";
    "confirm", "/?mock=confirm";
    "unseal", "/?mock=sealed";
    "signin", "/?mock=signin";
    "ssofailed", "/?mock=signin#/signin-failed";
    "emergency", "/?mock=signin", |p| p.press("Đăng nhập bằng tài khoản nội bộ");
    "onlysso", "/signin?manual=1&mock=onlysso";
    "manual", "/signin?manual=1&mock=auto";
    "slow", "/?mock=auto", |p| {
        let slow = p.within(std::time::Duration::from_secs(15), &mut |p| p.has("chưa trả lời"));
        p.ok("gives up after a while", slow);
        Ok(())
    };
    "refused", "/?refused=oidc_not_assigned&mock=auto";
    "twocodes", "/?mock=signin", |p| {
        p.fill("user", "minh.anh")?;
        p.fill("pass", "mat khau dai")?;
        p.press("Tiếp tục")?;
        p.code("totp", "111111")?;
        p.appears("#totp-next")
    };
    "enrol", "/?mock=signin", |p| {
        p.fill("user", "moi")?;
        p.fill("pass", "mat khau dai")?;
        p.press("Tiếp tục")?;
        p.fill("enrol-code", "abc123")?;
        p.press("Tiếp tục")?;
        p.appears("svg.qr")
    };
    "wrongcodes", "/?mock=signin", |p| {
        sign_in(p, "111111", Some("654321"))?;
        p.appears(".wrong-codes")
    };
    "msfailed", "/signin/microsoft?error=access_denied&error_description=AADSTS99999";
    "mslink", "/signin/microsoft?code=made-up&state=made-up&mock=mslink", |p| p.appears("#pass");
    "msnames", "/signin/microsoft?mock=signin", |p| link_names(p, "an.nguyen");
    "msenrol", "/signin/microsoft?mock=signin", |p| link_names(p, "moi");
    "mswaits", "/signin/microsoft?mock=signin", link_waits;
    "mstested", "/?mock=msoff", |p| {
        leaves(p, "msoff")?;
        p.open("/signin/microsoft?code=made-up&state=made-up-state&mock=msoff")?;
        p.appears(".notice.good")
    };
    "mstestfailed", "/?mock=msfail", |p| {
        leaves(p, "msfail")?;
        p.open("/signin/microsoft?code=made-up&state=made-up-state&mock=msfail")?;
        p.appears(".notice.bad")
    };
    "msoff", "/?mock=msoff#/settings/microsoft";
    "msready", "/?mock=mstested#/settings/microsoft";
    "mslinkask", "/#/access", |p| {
        p.press("Người dùng")?;
        p.press("Chấp nhận nối")?;
        step_up(p)?;
        p.appears("#own-code")
    };
    "mscheck", "/signin/microsoft?check=/readiness", |p| {
        let done = p.sees("Đã gửi kết quả về kho");
        p.ok("the check ends", done);
        Ok(())
    };
    "guidefactor", "/?mock=factor";
    "guiderestart", "/?mock=restart";
    "guidebyhand", "/?mock=byhand";
    "guidereopen", "/?mock=reopen";
    "guideagain", "/?mock=again";
    "guidefinish", "/?mock=finish";
    "guideclock", "/?mock=clock";
    "guide-en", "/?mock=setup", |p| p.press("EN, English");
    "guidefinish-en", "/?mock=finish", |p| p.press("EN, English");
    "ownerreset", "/?mock=factor", |p| {
        p.press("Quên mật khẩu hoặc mất điện thoại?")?;
        p.appears("dialog[open] input")
    };
    "startagain", "/?mock=factor", |p| {
        p.press("Làm lại từ đầu")?;
        p.appears("dialog[open] input")
    };
    "restorenew", "/?mock=setup#/restore", |p| p.appears("#restore-file");
    "restoreshares", "/?mock=restoringnew#/restore", |p| p.appears("form input");
    "restorerunning", "/?mock=restoring#/restore", |p| p.appears("form input");
    "help-onlylocal", "/?mock=onlylocal", open_help;
    "help-lost", "/?mock=signin", open_help;
    "help-lost-en", "/?mock=signin", |p| {
        p.press("EN, English")?;
        open_help(p)
    };
    "help-enrolask", "/?mock=signin", |p| {
        p.fill("user", "moi")?;
        p.fill("pass", "mat khau dai")?;
        p.press("Tiếp tục")?;
        p.appears("#enrol-code")
    };
    "help-newaccount", "/#/access", |p| {
        p.press("Tài khoản nội bộ")?;
        p.press("Thêm tài khoản")?;
        p.fill("a-user", "binh.le")?;
        p.fill("a-shown", "Bình Lê")?;
        p.fill("a-pass", "mot cau dai de nho")?;
        p.press("Lưu")?;
        if p.count("#step-up-code")? > 0 {
            step_up(p)?;
        }
        p.appears("dialog[open] code")
    };
    "help-code", "/#/access", |p| {
        p.press("Tài khoản nội bộ")?;
        p.press("Tạo mã đăng ký")?;
        p.appears("#e-user")
    };
    "dashboard", "/";
    "secrets", "/#/secrets";
    "panel", "/#/secrets/s-1";
    "secretadd", "/#/secrets", |p| p.press("Thêm bí mật");
    "approvals", "/#/approvals";
    "machines", "/#/machines";
    "machineadd", "/#/machines", |p| p.press("Thêm máy");
    "rotation", "/#/rotation";
    "audit", "/#/audit";
    "damaged", "/?mock=damaged#/audit";
    "access", "/#/access";
    "grantadd", "/#/access", |p| p.press("Cấp quyền");
    "people", "/#/access", |p| p.press("Người dùng");
    "peoplelink", "/#/access", |p| {
        p.press("Người dùng")?;
        p.press("Nối tài khoản")
    };
    "microsoft", "/#/settings/microsoft";
    "mskey", "/#/settings/microsoft", |p| {
        p.press_in("Chấp nhận", "made-up-key-3")?;
        step_up(p)?;
        p.appears("#own-code")
    };
    "saml", "/#/settings/saml";
    "ldap", "/#/settings/ldap";
    "session", "/#/settings/session";
    "network", "/#/settings/network";
    "ntp", "/#/settings/ntp";
    "firewall", "/#/settings/firewall";
    "tls", "/#/settings/tls";
    "syslog", "/#/settings/syslog";
    "branding", "/#/settings/branding";
    "system", "/#/system";
    "readiness", "/#/readiness";
    "readysetup", "/#/readiness/setup";
    "readyempty", "/?mock=empty#/readiness";
    "readyask", "/#/readiness", |p| p.press("Kiểm tra tất cả");
    "empty", "/?mock=empty#/secrets";
    "error", "/?mock=error#/secrets";
    "noperm", "/?mock=noperm#/access";
    "missing", "/#/not-there";
    "changeready", "/#/secrets/s-15";
    "changefilled", "/#/secrets/s-15", |p| p.press("Sửa");
    "offline", "/?mock=offline";
}
