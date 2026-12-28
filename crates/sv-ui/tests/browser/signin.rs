//! Signing in: domain account, first code, the way to the identity provider and back (cases 20, 41 to 48, 51, 52).
use crate::Case;
use crate::cdp::Out;
use crate::keys::{ACCESS_TOKEN, ID_TOKEN, MICROSOFT, TENANT, microsoft_answers, sign_in};
use crate::page::Page;
use std::time::Duration;

const OTHER_WAY: &str = "Đăng nhập cách khác";
/// Only on the page with all ways in.
const ALL_WAYS: &str = "Đăng nhập bằng tài khoản nội bộ";
/// Longer than the page waits before it goes to the identity provider.
const LONG_ENOUGH: u64 = 1500;

pub const CASES: &[Case] = &[
    ("signin", |run| run.page("signin", domain_account)),
    ("late-clock", |run| run.page("late-clock", late_clock)),
    ("next-person", |run| {
        run.page("next-person", next_person)?;
        run.page("finish-again", finish_again)
    }),
    ("codes", |run| {
        run.page("codes", codes)?;
        run.page("codes-out", |p| {
            p.open("/?mock=signin")?;
            sign_in(p, "111111", Some("654321"))?;
            p.appears(".wrong-codes")?;
            p.press("Đăng xuất")?;
            let gone = p.vanishes(".wrong-codes") && p.sees(ALL_WAYS);
            p.ok("the number is gone after signing out", gone);
            Ok(())
        })
    }),
    ("auto", |run| {
        run.page("auto", by_itself)?;
        run.page("auto-stop", |p| {
            p.open_at_once("/?mock=auto")?;
            p.press(OTHER_WAY)?;
            stays(p, "another way stops the way to the provider")
        })?;
        run.page("auto-slow", |p| {
            p.open("/?mock=auto")?;
            let gave_up = p.within(Duration::from_secs(15), &mut |p| p.has("chưa trả lời"));
            let ways = p.has(ALL_WAYS)?;
            p.ok("all ways after ten seconds", gave_up && ways);
            Ok(())
        })?;
        run.page("auto-saml", |p| {
            p.open("/?mock=autosaml")?;
            p.wait(LONG_ENOUGH)?;
            let to = p.server.take_asked().concat();
            p.ok(
                "SAML goes by itself too",
                to.starts_with("/api/v1/auth/saml/start"),
            );
            Ok(())
        })
    }),
    ("never-auto", |run| {
        for (name, address) in [
            ("manual", "/signin?manual=1&mock=auto"),
            ("refused", "/?refused=oidc_not_assigned&mock=auto"),
            ("sso-failed", "/?mock=auto#/signin-failed"),
        ] {
            run.page(name, |p| {
                p.open(address)?;
                stays(p, "stays and shows all ways")?;
                let clean = !p.address()?.contains("refused=");
                p.ok("the reason leaves the address", clean);
                Ok(())
            })?;
        }
        run.page("refused-why", |p| {
            p.open("/?refused=oidc_not_assigned&mock=auto")?;
            let known = p.has("chưa được gán vào ứng dụng")?;
            p.ok("a known reason has its sentence", known);
            p.open("/?refused=never_heard_of&mock=auto")?;
            let other = p.has("đã xác nhận bạn, nhưng kho không cho vào")?;
            p.ok("an unknown reason has a general one", other);
            Ok(())
        })?;
        run.page("signed-out", |p| {
            p.open("/signin?manual=1&mock=auto")?;
            // As if the keys had been reported a moment ago.
            p.eval("localStorage.setItem('ms-keys', String(Date.now()))")?;
            sign_in(p, "123456", None)?;
            p.press("Đăng xuất")?;
            stays(p, "stays after signing out")?;
            p.open("/?mock=auto")?;
            stays(p, "also after a reload")
        })
    }),
    ("microsoft", |run| run.page("microsoft", microsoft)),
    ("ms-refusals", |run| {
        for (query, says) in [
            (
                "error=access_denied&error_description=AADSTS65001%3A+x",
                "cấp quyền (consent)",
            ),
            (
                "error=access_denied&error_description=AADSTS50105%3A+x",
                "chưa được gán",
            ),
            (
                "error=invalid_request&error_description=AADSTS50011%3A+x",
                "Single-page application",
            ),
            (
                "error=unauthorized_client&error_description=AADSTS700016",
                "không tìm thấy ứng dụng",
            ),
            (
                "error=invalid_request&error_description=AADSTS90002",
                "không tìm thấy tổ chức",
            ),
            ("error=access_denied", "Bạn đã hủy"),
            (
                "error=server_error&error_description=AADSTS99999",
                "AADSTS99999",
            ),
            ("", "chỉ dùng khi Microsoft đưa bạn trở lại"),
        ] {
            run.page("ms-refused", |p| {
                p.open(&format!("/signin/microsoft?mock=signin&{query}"))?;
                refused(p, says)
            })?;
        }
        run.page("ms-too-late", |p| {
            p.expect_noise("Failed to load resource");
            p.reply(
                MICROSOFT,
                400,
                r#"{"error":"invalid_grant","error_codes":[70008]}"#,
            );
            p.open("/signin/microsoft?code=made-up&state=made-up&mock=signin")?;
            refused(p, "đã quá hạn")
        })?;
        run.page("ms-unreachable", |p| {
            p.expect_noise("Failed to load resource");
            p.reply(MICROSOFT, 0, "");
            p.open("/signin/microsoft?code=made-up&state=made-up&mock=signin")?;
            refused(p, "không kết nối được tới Microsoft")
        })?;
        run.page("ms-key", |p| {
            microsoft_answers(p);
            p.open("/signin/microsoft?code=made-up&state=made-up&mock=mskey")?;
            refused(p, "một khóa mà kho chưa chấp nhận")
        })
    }),
    ("ms-link", |run| {
        run.page("ms-link", link)?;
        run.page("ms-link-other", other_name)
    }),
    ("emergency", |run| {
        for address in [
            "/?mock=signin",
            "/?mock=onlysso",
            "/signin?manual=1&mock=auto",
            "/signin?manual=1&mock=autosaml",
        ] {
            run.page("emergency", |p| {
                p.open(address)?;
                // Microsoft first tries by itself and offers the other ways only when it gives up.
                p.within(Duration::from_secs(15), &mut |p| p.has(ALL_WAYS));
                p.press(ALL_WAYS)?;
                p.appears("#pass")?;
                p.ok(&format!("the emergency way is there: {address}"), true);
                Ok(())
            })?;
        }
        Ok(())
    }),
    ("onlylocal", |run| run.page("onlylocal", only_local)),
    ("ms-keys", |run| run.page("ms-keys", daily_report)),
];

/// A vault with local accounts only, used by the keyboard alone.
fn only_local(p: &mut Page) -> Out {
    p.open("/?mock=onlylocal")?;
    p.appears("#pass")?;
    let one = !p.texts("button.link")?.iter().any(|t| t == ALL_WAYS);
    p.ok("no second way that does not exist", one);
    p.appears(".lost summary")?;
    p.eval("document.querySelector('.lost summary').focus()")?;
    p.key("Enter", 0)?;
    let opened = p.until(|p| Ok(p.count(".lost details[open]")? == 1));
    p.ok("lost help opens with the keyboard", opened);
    p.fill("user", "minh.anh")?;
    p.fill("pass", "mat khau dai")?;
    p.eval("document.getElementById('pass').focus()")?;
    p.key("Enter", 0)?;
    p.appears("#totp")?;
    let there = p.until(|p| Ok(p.eval_text("document.activeElement.id")? == "totp"));
    p.ok("Enter sends and the code field has the focus", there);
    Ok(())
}

fn domain_account(p: &mut Page) -> Out {
    p.open("/?mock=signin#/signin-failed")?;
    let why = p.has("tài khoản và mật khẩu Windows")?;
    p.ok("SSO failure explains LDAP", why);
    let small = p.texts("button.link")?;
    let small = small.iter().any(|t| t == ALL_WAYS);
    p.ok("emergency is a small link", small);
    p.fill("user", "minh.anh")?;
    p.fill("pass", "x")?;
    p.press("Tiếp tục")?;
    let wrong = p.sees("Tên đăng nhập hoặc mật khẩu không đúng");
    p.ok("wrong password has a sentence", wrong);
    p.fill("user", "moi")?;
    p.fill("pass", "mat khau dai")?;
    p.press("Tiếp tục")?;
    p.appears("#enrol-code")?;
    // Without a code there is a way back, and the sign-in starts over.
    p.press("Quay lại các cách đăng nhập")?;
    let out = p.appears("#pass").is_ok() && p.count("#enrol-code")? == 0;
    p.ok("back from the code page without a code", out);
    p.fill("user", "moi")?;
    p.fill("pass", "mat khau dai")?;
    p.press("Tiếp tục")?;
    p.fill("enrol-code", "abc123")?;
    p.press("Tiếp tục")?;
    p.appears("svg[role=img]")?;
    p.ok("QR is drawn", true);
    p.code("totp", "123456")?;
    let inside = p.sees("Hoạt động gần đây");
    p.ok("signed in", inside);
    Ok(())
}

/// Whoever signs in next in the same tab is not left on a page that is not theirs.
fn next_person(p: &mut Page) -> Out {
    p.open("/?mock=signin")?;
    sign_in(p, "123456", None)?;
    p.go("#/access")?;
    p.press("Đăng xuất")?;
    p.appears("#pass")?;
    p.go("#/access")?;
    sign_in(p, "123456", None)?;
    let back = p.address()?.ends_with("#/access");
    p.ok("the same person is back on their page", back);
    p.press("Đăng xuất")?;
    p.appears("#pass")?;
    p.go("#/access")?;
    p.fill("user", "vanhanh")?;
    p.fill("pass", "mat khau dai")?;
    p.press("Tiếp tục")?;
    p.appears("#totp")?;
    p.code("totp", "123456")?;
    let inside = p.vanishes("#totp");
    p.rest()?;
    let first = inside && p.address()?.ends_with("#/") && !p.has("Bạn chưa có quyền")?;
    p.ok("another person starts on their own first page", first);
    Ok(())
}

/// The last step of the setup after the browser was closed: it asks to sign in, and says why.
fn finish_again(p: &mut Page) -> Out {
    p.open("/?mock=finishout")?;
    let titled = p.sees("Đăng nhập lại để hoàn tất") && !p.has("mà bạn vừa tạo")?;
    p.ok("the last step asks to sign in again", titled);
    p.audit("guide-finish-again")
}

/// The server only says that the code is wrong, so the page compares the clocks itself.
fn late_clock(p: &mut Page) -> Out {
    p.open("/?mock=lateclock")?;
    p.fill("user", "minh.anh")?;
    p.fill("pass", "mat khau dai")?;
    p.press("Tiếp tục")?;
    p.appears("#totp")?;
    let before = !p.has("Đồng hồ của máy chủ bị lệch")?;
    p.ok("nothing about the clock before a refusal", before);
    p.code("totp", "000000")?;
    let said = p.sees("Đồng hồ của máy chủ bị lệch");
    let how = p.has("Đổi mạng")? && p.has("Máy chủ giờ (NTP)")?;
    let still = p.count("#totp")? == 1;
    p.ok(
        "the clock is named beside the refusal",
        said && how && still,
    );
    p.audit("signin-clock")
}

fn codes(p: &mut Page) -> Out {
    p.open("/?mock=signin")?;
    p.fill("user", "minh.anh")?;
    p.fill("pass", "mat khau dai")?;
    p.press("Tiếp tục")?;
    p.appears("#totp")?;
    p.eval("document.querySelectorAll('.lost details').forEach(d => d.open = true)")?;
    let own = p.sees("Tài khoản Microsoft") && p.has("trang đăng nhập của Microsoft")?;
    p.ok(
        "the single sign-on account has its own lost-password line",
        own,
    );
    p.code("totp", "000000")?;
    let empty = p.until(|p| Ok(p.value("totp")?.is_empty()));
    p.ok("a wrong code empties the field", empty);
    let quiet = !p.has("Đồng hồ của máy chủ bị lệch")?;
    p.ok("clocks that agree are not mentioned", quiet);
    let one = p.count("#totp-next")? == 0;
    p.ok("one field as long as one is enough", one);
    p.code("totp", "111111")?;
    p.appears("#totp-next")?;
    let why = p.has("hai mã liên tiếp")?;
    p.ok("says why a second code is needed", why);
    p.fill("totp", "123456")?;
    p.code("totp-next", "000000")?;
    let both = p.until(|p| Ok(p.value("totp")?.is_empty() && p.value("totp-next")?.is_empty()));
    p.ok("does not tell which one was wrong", both);
    p.fill("totp", "123456")?;
    p.code("totp-next", "654321")?;
    let said = p.sees("đăng nhập trước: 3.");
    p.ok("wrong codes since the last sign-in are shown", said);
    p.go("#/secrets")?;
    let still = p.count(".wrong-codes")? == 1;
    p.ok("until they are confirmed", still);
    p.press("Đã hiểu")?;
    let gone = p.vanishes(".wrong-codes");
    p.ok("and then no more", gone);
    Ok(())
}

/// Nobody was sent to an identity provider, and all ways in are there.
fn stays(p: &mut Page, what: &str) -> Out {
    p.wait(LONG_ENOUGH)?;
    let ways = p.has(ALL_WAYS)?;
    let asked = p.server.take_asked();
    p.ok(what, ways && asked.is_empty());
    Ok(())
}

fn by_itself(p: &mut Page) -> Out {
    p.open("/?mock=auto#/secrets")?;
    let said = p.has("Đang chuyển tới Microsoft")?;
    p.ok("says where it goes", said);
    p.wait(LONG_ENOUGH)?;
    let asked = p.server.take_asked();
    let once = asked == ["/api/v1/auth/microsoft/start?return=%2Fsecrets"];
    p.ok("goes once, with the page that was asked for", once);
    p.reload()?;
    stays(p, "coming back without a session shows all ways")
}

fn microsoft(p: &mut Page) -> Out {
    microsoft_answers(p);
    p.open("/signin/microsoft?code=made-up-code&state=made-up-state&mock=signin")?;
    p.arrives("/#/secrets")?;
    p.ok("signed in, on the page asked for", true);
    let calls = p.take_calls();
    let first = calls.first();
    let to = format!("{MICROSOFT}{TENANT}/oauth2/v2.0/token");
    let good = first.is_some_and(|c| {
        c.method == "POST" && c.url == to && c.body.contains("&code=made-up-code&code_verifier=")
    });
    p.ok("the code goes to the token address of the tenant", good);
    let only = calls.iter().skip(1).all(|c| c.method == "GET");
    p.ok("and nowhere else", only);
    let told = |c: &crate::cdp::Call| {
        let h = c.headers.to_string().to_lowercase();
        h.contains("\"cookie\"") || h.contains("\"referer\"")
    };
    let quiet = !calls.iter().any(told);
    p.ok("Microsoft gets no cookie and no address", quiet);
    let kept = p.eval_text(
        "JSON.stringify(localStorage) + JSON.stringify(sessionStorage) + document.cookie + history.length \
         + document.documentElement.outerHTML",
    )?;
    let clean = ["made-up-code", "made-up-state", ACCESS_TOKEN, ID_TOKEN]
        .iter()
        .all(|t| !kept.contains(t));
    p.ok("nothing of it stays in the browser", clean);
    Ok(())
}

fn refused(p: &mut Page, says: &str) -> Out {
    let said = p.sees(says);
    p.ok(&format!("says: {says}"), said);
    let here = p.address()?;
    p.ok("the address is clean", here.ends_with("/signin/microsoft"));
    p.press(OTHER_WAY)?;
    p.arrives("/signin?manual=1")
}

fn link(p: &mut Page) -> Out {
    microsoft_answers(p);
    p.open("/signin/microsoft?code=made-up-code&state=made-up-state&mock=mslink")?;
    let asked = p.sees("Xác nhận tài khoản miền");
    p.ok("asks for the domain account", asked);
    let here = p.address()?;
    p.ok(
        "the code has left the address",
        here.ends_with("/signin/microsoft"),
    );
    let sent = p.probe("sent", "/auth/microsoft/", "")?;
    let only_id = sent.contains(ID_TOKEN) && !sent.contains(ACCESS_TOKEN);
    p.ok("only the ID token goes to the vault", only_id);
    let code = sent.contains("made-up-code");
    p.ok("the code does not go to the vault", !code);
    p.fill("user", "minh.anh")?;
    p.fill("pass", "x")?;
    p.press("Tiếp tục")?;
    let wrong = p.sees("mật khẩu không đúng") && p.count("#pass")? == 1;
    p.ok("a wrong password keeps the page", wrong);
    p.fill("pass", "mat khau dai")?;
    p.press("Tiếp tục")?;
    p.appears("#totp")?;
    let both = p.has("Tài khoản Microsoft")? && p.has("Tài khoản miền")? && p.has("minh.anh")?;
    p.ok("both names are shown before the code is typed", both);
    let quiet = !p.has("một quản trị viên phải xác nhận")?;
    p.ok("the same name needs no administrator", quiet);
    p.fill("totp", "123456")?;
    p.eval("document.getElementById('totp').focus()")?;
    p.key("Enter", 0)?;
    p.arrives("/#/secrets")?;
    p.ok("then the vault opens", true);
    Ok(())
}

/// The two accounts have different names, so an administrator has to look at them.
fn other_name(p: &mut Page) -> Out {
    link_waits(p)?;
    let waits = p.has("Yêu cầu được giữ đến")? && p.has("chưa dùng được")?;
    p.ok(
        "says that Microsoft does not count yet, and until when",
        waits,
    );
    p.press("Vào kho")?;
    p.arrives("/#/secrets")?;
    p.ok("the domain account lets the person in", true);
    p.open("/signin/microsoft?code=made-up&state=made-up&mock=mslink")?;
    p.appears("#pass")?;
    p.server.take_asked();
    p.press("Dùng tài khoản Microsoft khác")?;
    p.wait(LONG_ENOUGH)?;
    let to = p.server.take_asked().concat();
    let asks = to.starts_with("/api/v1/auth/microsoft/start") && to.contains("account=ask");
    p.ok("another account is asked for at Microsoft", asks);
    Ok(())
}

/// Goes as far as the page that says that an administrator has to confirm.
pub fn link_waits(p: &mut Page) -> Out {
    link_names(p, "an.nguyen")?;
    let said = p.has("một quản trị viên phải xác nhận")?;
    p.ok(
        "a different name says that an administrator is needed",
        said,
    );
    p.code("totp", "123456")?;
    if p.sees("Phần Microsoft còn chờ") {
        p.rest()
    } else {
        Err("the page about waiting did not come".into())
    }
}
/// The page with both names.
pub fn link_names(p: &mut Page, user: &str) -> Out {
    microsoft_answers(p);
    p.open("/signin/microsoft?code=made-up&state=made-up&mock=mslink")?;
    p.fill("user", user)?;
    p.fill("pass", "mat khau dai")?;
    p.press("Tiếp tục")?;
    p.appears("#totp, #enrol-code")
}

/// An administrator who signed in another way passes once a day through the page that may read the keys.
fn daily_report(p: &mut Page) -> Out {
    microsoft_answers(p);
    p.open("/signin?manual=1&mock=auto#/rotation")?;
    p.fill("user", "minh.anh")?;
    p.fill("pass", "mat khau dai")?;
    p.press("Tiếp tục")?;
    p.appears("#totp")?;
    p.fill("totp", "123456")?;
    p.eval("document.getElementById('totp').focus()")?;
    p.key("Enter", 0)?;
    let read = p.until(|p| {
        p.eval("0")?;
        Ok(p.has_called("/discovery/v2.0/keys?appid="))
    });
    p.ok("the keys are read", read);
    p.arrives("/#/rotation")?;
    p.ok("and the page comes back", true);
    let calls = p.take_calls().len();
    p.reload()?;
    p.wait(LONG_ENOUGH)?;
    let again = p.take_calls().len();
    p.ok("not again on the same day", calls == 1 && again == 0);
    Ok(())
}
