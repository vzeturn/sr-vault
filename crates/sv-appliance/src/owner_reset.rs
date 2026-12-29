//! "An owner lost the phone or the password" on the console (docs/tests/sv-appliance.md). The words and the steps
//! need only a `Backend` and a `Ui`, so another form of the console can use them. Nothing typed or shown is logged.
use crate::console::Backend;
use crate::recover::{ask_person, ask_shares, refused};
use crate::ui::{Lang, Ui};
use std::io;
use sv_types::recovery::{ConsoleRequest, ResetOwnerRequest};
use zeroize::Zeroize as _;

/// The line of the menu.
pub fn name(l: Lang) -> &'static str {
    match l {
        Lang::Vi => "Chủ sở hữu mất điện thoại hoặc quên mật khẩu",
        Lang::En => "Owner lost the phone or the password",
    }
}

/// The whole step. Going back anywhere sends nothing.
pub fn run(ui: &mut dyn Ui, b: &mut dyn Backend, l: Lang) -> io::Result<()> {
    let title = l.t("Chủ sở hữu", "Owner");
    let Ok(now) = b.recovery(&ConsoleRequest::default()) else {
        let text = l.t(
            "! Không liên lạc được với Kho. Chưa có gì thay đổi. Chờ một phút rồi làm lại.",
            "! The vault cannot be reached. Nothing was changed. Wait a minute and do it again.",
        );
        return ui.message(title, &[text.into()]);
    };
    if !now.status.initialised {
        return ui.message(title, &[refusal(l, "not_initialised").into()]);
    }
    if now.status.sealed {
        return ui.message(title, &[refusal(l, "sealed").into()]);
    }
    let intro: Vec<String> = vec![
        l.t(
            "Hãy chuẩn bị các mảnh khóa và tên đăng nhập của chủ sở hữu.",
            "Have the key shares and the sign-in name of the owner at hand.",
        )
        .into(),
        l.t(
            "Mật khẩu cũ, điện thoại cũ và các phiên đăng nhập của tài khoản này sẽ hết hiệu lực. Không có gì khác bị tắt.",
            "The old password, phone and sessions of this account end. Nothing else is switched off.",
        )
        .into(),
    ];
    let choice = [
        l.t("Không, quay lại", "No, go back").into(),
        l.t("Tiếp tục", "Go on").into(),
    ];
    if ui.menu(title, &mut || intro.clone(), &choice)? != 1 {
        return Ok(());
    }
    let hint = l.t("Tên đăng nhập của chủ sở hữu", "Sign-in name of the owner");
    let shares = now.status.shares_needed.max(1);
    let Some(mut typed) = ask_shares(ui, l, title, shares)? else {
        return Ok(());
    };
    let answer = loop {
        if !ask_person(ui, l, title, hint, &mut typed)? {
            return Ok(());
        }
        // Taken, not copied: each of the two wipes what it holds when it is dropped.
        let mut ask = ConsoleRequest {
            recover: None,
            reset_owner: Some(ResetOwnerRequest {
                shares: std::mem::take(&mut typed.shares),
                owner_username: std::mem::take(&mut typed.owner_username),
                owner_password: std::mem::take(&mut typed.owner_password),
            }),
        };
        let answer = b.recovery(&ask);
        let code = match &answer {
            Ok(a) if a.recovered.is_none() => a.code.clone().unwrap_or_default(),
            _ => String::new(),
        };
        match (&answer, ask.reset_owner.as_mut(), code.as_str()) {
            // The shares or the name: the server does not say which, and mostly it is a typing error in the name.
            (Ok(a), Some(asked), "owner_not_proven") => {
                let lines = refused(l, refusal(l, &code), a.message.as_ref());
                let next = [
                    l.t(
                        "Giữ các mảnh khóa, nhập lại tên và mật khẩu",
                        "Keep the shares, type the name and the password again",
                    )
                    .into(),
                    l.t("Nhập lại tất cả", "Type everything again").into(),
                    l.t("Quay lại", "Go back").into(),
                ];
                match ui.menu(title, &mut || lines.clone(), &next)? {
                    0 => typed.shares = std::mem::take(&mut asked.shares),
                    1 => {
                        drop(ask);
                        let Some(again) = ask_shares(ui, l, title, shares)? else {
                            return Ok(());
                        };
                        typed = again;
                    }
                    _ => return Ok(()),
                }
            }
            // Only the name or the password was not taken: the shares need not be typed again.
            (Ok(a), Some(asked), "invalid") => {
                typed.shares = std::mem::take(&mut asked.shares);
                let mut lines = refused(l, refusal(l, "invalid"), a.message.as_ref());
                lines.push(
                    l.t(
                        "Các mảnh khóa vẫn được giữ: chỉ nhập lại tên và mật khẩu.",
                        "The shares are kept: type only the name and the password again.",
                    )
                    .into(),
                );
                ui.message(title, &lines)?;
            }
            _ => break answer,
        }
    };
    let Ok(a) = answer else {
        let text = l.t(
            "! Không có câu trả lời: không biết bước này đã xong hay chưa. Hãy làm lại; chỉ mã cuối cùng có hiệu lực.",
            "! No answer: it is not known whether the step was done. Do it again; only the last code counts.",
        );
        return ui.message(title, &[text.into()]);
    };
    let Some(done) = &a.recovered else {
        let words = refusal(l, a.code.as_deref().unwrap_or_default());
        return ui.message(title, &refused(l, words, a.message.as_ref()));
    };
    let mut lines = vec![
        format!("{}: {}", l.t("Tài khoản", "Account"), done.owner_username),
        format!(
            "{}: {}",
            l.t("Mã đăng ký, chỉ hiện một lần", "Enrolment code, shown only once"),
            done.enrol_code
        ),
        l.t(
            "Làm ngay: mở trang của Kho, đăng nhập bằng tên này và mật khẩu mới, nhập Mã đăng ký, rồi cài Mã 6 số trên điện thoại.",
            "Do now: open the page of the vault, sign in with this name and the new password, type the enrolment code, then set up the six-digit code on the phone.",
        )
        .into(),
        l.t(
            "Mã bị mất hoặc hết hạn: làm lại bước này.",
            "If the code is lost or has expired: do this step again.",
        )
        .into(),
    ];
    let shown = ui.message(title, &lines);
    lines.zeroize();
    // Also when the screen failed: the code does not stay.
    ui.clear()?;
    shown
}

/// The words for a code of the server, each with the next step. An unknown code is a refusal like the others.
fn refusal(l: Lang, code: &str) -> &'static str {
    let (vi, en) = match code {
        "invalid" => (
            "! Tên hoặc mật khẩu mới không được chấp nhận. Kiểm tra tên đăng nhập của chủ sở hữu, dùng mật khẩu dài hơn rồi làm lại. Chưa có gì thay đổi.",
            "! The name or the new password was not accepted. Check the sign-in name of the owner, use a longer password and do it again. Nothing was changed.",
        ),
        "owner_not_proven" => (
            "! Tên đăng nhập của chủ sở hữu hoặc các mảnh khóa không đúng. Hãy kiểm tra tên trước. Chưa có gì thay đổi.",
            "! The sign-in name of the owner or the shares are not right. Check the name first. Nothing was changed.",
        ),
        "too_large" => (
            "! Dữ liệu nhập quá dài. Làm lại và nhập ngắn hơn. Chưa có gì thay đổi.",
            "! What was typed is too long. Do it again with less. Nothing was changed.",
        ),
        "not_initialised" => (
            "! Kho chưa được thiết lập: mở trang của Kho để thiết lập. Chưa có gì thay đổi.",
            "! The vault is not set up: open its page to set it up. Nothing was changed.",
        ),
        "setup_not_finished" => (
            "! Kho đang thiết lập: mở trang của Kho và dùng Mã thiết lập. Chưa có gì thay đổi.",
            "! The setup is not finished: open the page of the vault and use the setup code. Nothing was changed.",
        ),
        "sealed" => (
            "! Kho đang niêm phong: chọn mở niêm phong bằng mảnh khóa trước. Chưa có gì thay đổi.",
            "! The vault is sealed: open it with the shares first. Nothing was changed.",
        ),
        "restarting" => (
            "! Kho đang khởi động lại: chờ một phút rồi làm lại. Chưa có gì thay đổi.",
            "! The vault is restarting: wait a minute and do it again. Nothing was changed.",
        ),
        "bad_share" => (
            "! Mảnh khóa sai, thiếu, hoặc của Kho khác. Kiểm tra từng mảnh rồi làm lại. Chưa có gì thay đổi.",
            "! A share is wrong, of another vault, or there are too few. Check each one and do it again. Nothing was changed.",
        ),
        _ => (
            "! Kho đã từ chối. Chọn xem lại trạng thái rồi làm lại. Chưa có gì thay đổi.",
            "! The vault refused. Show the state again, then try again. Nothing was changed.",
        ),
    };
    match l {
        Lang::Vi => vi,
        Lang::En => en,
    }
}
