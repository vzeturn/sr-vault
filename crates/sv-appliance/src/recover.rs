//! The recovery on the console (docs/tests/sv-appliance.md): the shares and the new emergency account go to the server,
//! and the code of that account is shown once. Nothing of it is logged or kept.
use crate::console::Backend;
use crate::ui::{Lang, Ui};
use std::io::{self, ErrorKind, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;
use sv_types::recovery::{ConsoleAnswer, ConsoleRequest, RecoverRequest};
use zeroize::{Zeroize as _, Zeroizing};

/// systemd listens here for the console user alone and passes the call to the socket of the server (sv-recover.socket).
pub const SOCKET: &str = "/run/sv/recover.sock";
const MOST_ASKED: usize = 16 * 1024;
const MOST_ANSWERED: usize = 64 * 1024;
const TIME: Duration = Duration::from_secs(60);

/// One line out, one answer back. The errors carry nothing of either.
pub fn call(path: &Path, r: &ConsoleRequest) -> io::Result<ConsoleAnswer> {
    // Room for all of it at once: a buffer that grows leaves copies of the shares behind.
    let mut line = Zeroizing::new(Vec::with_capacity(2 * MOST_ASKED));
    serde_json::to_writer(&mut *line, r)?;
    line.push(b'\n');
    if line.len() > MOST_ASKED {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut c = UnixStream::connect(path)?;
    c.set_read_timeout(Some(TIME))?;
    c.set_write_timeout(Some(TIME))?;
    c.write_all(&line)?;
    let mut all = Zeroizing::new(Vec::with_capacity(MOST_ANSWERED + 64));
    c.take(MOST_ANSWERED as u64 + 1).read_to_end(&mut all)?;
    if all.len() > MOST_ANSWERED {
        return Err(ErrorKind::InvalidData.into());
    }
    serde_json::from_slice(&all).map_err(|_| ErrorKind::InvalidData.into())
}

/// The whole step, from the question what the vault says to the code. Going back anywhere sends nothing.
pub fn run(ui: &mut dyn Ui, b: &mut dyn Backend, l: Lang) -> io::Result<()> {
    let title = l.t("Khôi phục", "Recovery");
    let Ok(now) = b.recovery(&ConsoleRequest::default()) else {
        let text = l.t(
            "! Không liên lạc được với két. Chưa có gì thay đổi.",
            "! The vault cannot be reached. Nothing was changed.",
        );
        return ui.message(title, &[text.into()]);
    };
    if !now.status.initialised {
        return ui.message(title, &[refusal(l, "not_initialised").into()]);
    }
    if now.status.sealed {
        return ui.message(title, &[refusal(l, "sealed").into()]);
    }
    let warning = warning(l, now.status.recovery.as_deref());
    let choice = [
        l.t("Không, quay lại", "No, go back").into(),
        l.t("Tiếp tục", "Go on").into(),
    ];
    if ui.menu(title, &mut || warning.clone(), &choice)? != 1 {
        return Ok(());
    }
    let Some(recover) = ask_all(ui, l, now.status.shares_needed.max(1))? else {
        return Ok(());
    };
    let ask = ConsoleRequest {
        recover: Some(recover),
    };
    let answer = b.recovery(&ask);
    drop(ask);
    match answer {
        Err(_) => ui.message(
            title,
            &[l
                .t(
                    "! Không có câu trả lời: không biết bước này đã xong hay chưa. Hãy làm lại; chỉ mã cuối cùng có hiệu lực.",
                    "! No answer: it is not known whether the step was done. Do it again; only the last code counts.",
                )
                .into()],
        ),
        Ok(a) => match &a.recovered {
            Some(done) => {
                let mut lines = vec![
                    format!("{}: {}", l.t("Tài khoản", "Account"), done.owner_username),
                    format!("{}: {}", l.t("Mã đăng ký, chỉ hiện một lần", "Enrolment code, shown only once"), done.enrol_code),
                    format!("{}: {}", l.t("Số mục đã bị tắt", "Entries switched off"), done.off),
                    l.t(
                        "Mở trang của két, đăng nhập bằng tên và mật khẩu này, nhập mã, rồi cài yếu tố thứ hai.",
                        "Open the page of the vault, sign in with this name and password, type the code, set up the second factor.",
                    )
                    .into(),
                    l.t(
                        "Sau đó trang sẽ liệt kê những gì đang tắt.",
                        "The page then lists what is off.",
                    )
                    .into(),
                ];
                let shown = ui.message(title, &lines);
                lines.zeroize();
                // Also when the screen failed: the code does not stay.
                ui.clear()?;
                shown
            }
            None => {
                let mut lines = vec![refusal(l, a.code.as_deref().unwrap_or_default()).to_owned()];
                lines.extend(a.message.clone());
                ui.message(title, &lines)
            }
        },
    }
}

/// What a person reads before the step.
fn warning(l: Lang, reason: Option<&str>) -> Vec<String> {
    let why = match reason {
        Some(r) => format!("{}: {r}", l.t("Két cần khôi phục", "The vault needs recovery")),
        None => l
            .t(
                "Két không báo lỗi. Chỉ tiếp tục nếu mã của lần khôi phục trước bị mất.",
                "The vault reports no problem. Go on only if the code of an earlier recovery was lost.",
            )
            .into(),
    };
    vec![
        why,
        l.t(
            "! Sau bước này mọi thứ lấy từ tệp dữ liệu đều bị TẮT.",
            "! After this step everything from the file is OFF.",
        )
        .into(),
        l.t(
            "! Người được nêu tên ở đây là chủ sở hữu DUY NHẤT.",
            "! The person named here is the ONLY owner.",
        )
        .into(),
    ]
}

/// The words for a code of the server. An unknown code is a refusal like the others.
fn refusal(l: Lang, code: &str) -> &'static str {
    let (vi, en) = match code {
        "invalid" => (
            "! Tên hoặc mật khẩu không được chấp nhận. Chưa có gì thay đổi.",
            "! The name or the password was not accepted. Nothing was changed.",
        ),
        "too_large" => (
            "! Dữ liệu nhập quá dài. Chưa có gì thay đổi.",
            "! What was typed is too long. Nothing was changed.",
        ),
        "not_initialised" => (
            "! Két chưa được thiết lập. Chưa có gì thay đổi.",
            "! The vault is not set up. Nothing was changed.",
        ),
        "sealed" => (
            "! Két đang niêm phong: hãy mở bằng mảnh khóa trước. Chưa có gì thay đổi.",
            "! The vault is sealed: open it with the shares first. Nothing was changed.",
        ),
        "conflict" => (
            "! Một chủ sở hữu vẫn đăng nhập được: không cần khôi phục. Chưa có gì thay đổi.",
            "! An owner can sign in: no recovery is needed. Nothing was changed.",
        ),
        "restarting" => (
            "! Két đang khởi động lại sau khi nạp bản sao lưu: chờ rồi làm lại. Chưa có gì thay đổi.",
            "! The vault is restarting on a backup: wait and do it again. Nothing was changed.",
        ),
        "bad_share" => (
            "! Mảnh khóa sai, thiếu, hoặc của két khác. Chưa có gì thay đổi.",
            "! A share is wrong, of another vault, or there are too few. Nothing was changed.",
        ),
        _ => (
            "! Két đã từ chối. Chưa có gì thay đổi.",
            "! The vault refused. Nothing was changed.",
        ),
    };
    match l {
        Lang::Vi => vi,
        Lang::En => en,
    }
}

/// Asks until the text is not empty. None: the person went back.
fn filled(
    ui: &mut dyn Ui,
    title: &str,
    hint: &str,
    secret: bool,
) -> io::Result<Option<Zeroizing<String>>> {
    loop {
        let Some(text) = ui.input(title, &[hint.to_owned()], "", secret)? else {
            return Ok(None);
        };
        let text = Zeroizing::new(text);
        if !text.trim().is_empty() {
            return Ok(Some(text));
        }
    }
}

/// The shares, the name and the password twice. What was typed is wiped when the person goes back.
fn ask_all(ui: &mut dyn Ui, l: Lang, shares: u8) -> io::Result<Option<RecoverRequest>> {
    let title = l.t("Khôi phục", "Recovery");
    // It wipes itself when it is dropped.
    let mut r = RecoverRequest {
        shares: Vec::with_capacity(shares.into()),
        owner_username: String::new(),
        owner_password: String::new(),
    };
    for n in 1..=shares {
        let hint = format!("{} {n}/{shares}", l.t("Mảnh khóa", "Key share"));
        let Some(share) = filled(ui, title, &hint, true)? else {
            return Ok(None);
        };
        r.shares.push(share.trim().to_owned());
    }
    let hint = l.t(
        "Tên đăng nhập của tài khoản khẩn cấp mới",
        "User name of the new emergency account",
    );
    let Some(name) = filled(ui, title, hint, false)? else {
        return Ok(None);
    };
    r.owner_username = name.trim().to_owned();
    let mut wrong = "";
    loop {
        let hint = format!("{wrong}{}", l.t("Mật khẩu mới", "New password"));
        let Some(first) = filled(ui, title, &hint, true)? else {
            return Ok(None);
        };
        let hint = l.t("Nhập lại mật khẩu", "The password again");
        let Some(second) = filled(ui, title, hint, true)? else {
            return Ok(None);
        };
        if *first == *second {
            r.owner_password = first.as_str().to_owned();
            return Ok(Some(r));
        }
        wrong = l.t("! Hai lần nhập khác nhau. ", "! The two are different. ");
    }
}

#[cfg(test)]
#[path = "recover_tests.rs"]
mod tests;
