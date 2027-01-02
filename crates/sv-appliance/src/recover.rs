//! The recovery on the console (docs/tests/sv-appliance.md): the shares and the new local account go to the server,
//! and the code of that account is shown once. Nothing of it is logged or kept.
use crate::console::Backend;
use crate::owner_reset;
use crate::share;
use crate::ui::{Lang, Ui, held};
use crate::until::{LOOK, Until};
use std::io::{self, ErrorKind, Read as _, Write as _};
use std::mem::take;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};
use sv_types::recovery::{ConsoleAnswer, ConsoleRequest, RecoverRequest};
use zeroize::{Zeroize as _, Zeroizing};

/// systemd listens here for the console user alone and passes the call to the socket of the server (sv-recover.socket).
pub const SOCKET: &str = "/run/sv/recover.sock";
const MOST_ASKED: usize = 16 * 1024;
const MOST_ANSWERED: usize = 64 * 1024;
const TIME: Duration = Duration::from_secs(60);
/// So many names or passwords are refused before the shares have to be typed again.
const MOST_NAMES: usize = 5;

/// One line out, one answer back. The errors carry nothing of either.
pub fn call(path: &Path, r: &ConsoleRequest) -> io::Result<ConsoleAnswer> {
    // Room for all of it at once: a buffer that grows leaves copies of the shares behind.
    let mut line = Zeroizing::new(Vec::with_capacity(2 * MOST_ASKED));
    serde_json::to_writer(&mut *line, r)?;
    line.push(b'\n');
    if line.len() > MOST_ASKED {
        return Err(ErrorKind::InvalidInput.into());
    }
    // The question alone comes from the menu every few seconds; a vault that hangs must not hold the menu.
    let within = if r.recover.is_none() && r.reset_owner.is_none() {
        LOOK
    } else {
        TIME
    };
    let mut c = Until::new(UnixStream::connect(path)?, Instant::now() + within);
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
            "! Không liên lạc được với Kho. Chưa có gì thay đổi.",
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
    let warning = warning(l, &now);
    let choice = [
        l.t("Không, quay lại", "No, go back").into(),
        l.t("Tiếp tục", "Go on").into(),
    ];
    if ui.menu(title, &mut || warning.clone(), &choice)? != 1 {
        return Ok(());
    }
    let hint = l.t(
        "Tên đăng nhập của tài khoản nội bộ mới",
        "Sign-in name of the new local account",
    );
    let step = Step {
        title,
        name_hint: hint,
        refusal,
        request: |typed| ConsoleRequest {
            recover: Some(RecoverRequest {
                shares: take(&mut typed.shares),
                owner_username: take(&mut typed.owner_username),
                owner_password: take(&mut typed.owner_password),
            }),
            reset_owner: None,
        },
    };
    let Some(answer) = step.ask(ui, b, l, now.status.shares_needed.max(1))? else {
        return Ok(());
    };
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
                        "Mở trang của Kho, đăng nhập bằng tên và mật khẩu này, nhập mã, rồi cài yếu tố thứ hai.",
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
                let words = refusal(l, a.code.as_deref().unwrap_or_default());
                ui.message(title, &refused(l, words, a.message.as_ref()))
            }
        },
    }
}

/// What a person reads before the step.
fn warning(l: Lang, now: &ConsoleAnswer) -> Vec<String> {
    let mut why = Vec::new();
    if let Some(r) = &now.status.recovery {
        why.push(format!(
            "{}: {r}",
            l.t("Kho cần khôi phục", "The vault needs recovery")
        ));
    } else {
        why.push(
            l.t(
                "Không chủ sở hữu nào đăng nhập được bằng tài khoản nội bộ của Kho.",
                "No owner can sign in with a local account of the vault.",
            )
            .to_owned(),
        );
        // This step switches everything off, so whatever does less goes first.
        why.push(match (now.ways.reset_owner, l) {
            (true, Lang::Vi) => format!(
                "Nếu biết tên đăng nhập của chủ sở hữu, hãy quay lại và chọn \"{}\": bước đó không tắt gì khác.",
                owner_reset::name(l)
            ),
            (true, Lang::En) => format!(
                "If you know the sign-in name of the owner, go back and choose \"{}\": that step switches nothing else off.",
                owner_reset::name(l)
            ),
            (false, Lang::Vi) => "Nếu chủ sở hữu còn vào được bằng cách khác (SAML, LDAP, Microsoft), hãy dùng cách đó. Nếu không, đây là cách duy nhất.".into(),
            (false, Lang::En) => "If an owner still comes in another way (SAML, LDAP, Microsoft), use that. If not, this is the only way.".into(),
        });
    }
    why.extend([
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
    ]);
    why
}

/// The words for a code of the server. An unknown code is a refusal like the others.
fn refusal(l: Lang, code: &str) -> &'static str {
    let (vi, en) = match code {
        "invalid" => (
            "! Tên hoặc mật khẩu không được chấp nhận. Làm lại với tên khác hoặc mật khẩu dài hơn. Chưa có gì thay đổi.",
            "! The name or the password was not accepted. Do it again with another name or a longer password. Nothing was changed.",
        ),
        "too_large" => (
            "! Dữ liệu nhập quá dài. Làm lại và nhập ngắn hơn. Chưa có gì thay đổi.",
            "! What was typed is too long. Do it again with less. Nothing was changed.",
        ),
        "not_initialised" => (
            "! Kho chưa được thiết lập: mở trang của Kho để thiết lập. Chưa có gì thay đổi.",
            "! The vault is not set up: open its page to set it up. Nothing was changed.",
        ),
        "sealed" => (
            "! Kho đang niêm phong: hãy mở bằng mảnh khóa trước. Chưa có gì thay đổi.",
            "! The vault is sealed: open it with the shares first. Nothing was changed.",
        ),
        "conflict" => (
            "! Một chủ sở hữu vẫn đăng nhập được: không cần khôi phục. Nếu mất điện thoại hoặc quên mật khẩu, chọn mục dành cho chủ sở hữu. Chưa có gì thay đổi.",
            "! An owner can sign in: no recovery is needed. For a lost phone or password choose the line for the owner. Nothing was changed.",
        ),
        "restarting" => (
            "! Kho đang khởi động lại sau khi nạp bản sao lưu: chờ rồi làm lại. Chưa có gì thay đổi.",
            "! The vault is restarting on a backup: wait and do it again. Nothing was changed.",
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

/// Asks until the text is not empty. None: the person went back.
pub(crate) fn filled(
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

/// The shares. What was typed is wiped when the person goes back.
pub(crate) fn ask_shares(
    ui: &mut dyn Ui,
    l: Lang,
    title: &str,
    shares: u8,
) -> io::Result<Option<RecoverRequest>> {
    // It wipes itself when it is dropped.
    let mut r = RecoverRequest {
        shares: Vec::with_capacity(shares.into()),
        owner_username: String::new(),
        owner_password: String::new(),
    };
    for n in 1..=shares {
        let mut wrong = "";
        loop {
            let hint = format!("{wrong}{} {n}/{shares}", l.t("Mảnh khóa", "Key share"));
            let Some(text) = filled(ui, title, &hint, true)? else {
                return Ok(None);
            };
            // Found here and now: a typing error must not cost the shares that were typed after it.
            let Some(typed) = share::read(&text) else {
                wrong = l.t(
                    "! Mảnh này gõ sai hoặc thiếu ký tự, hãy nhập lại. ",
                    "! A letter of this share is wrong or missing, type it again. ",
                );
                continue;
            };
            if r.shares
                .iter()
                .any(|s| share::read(s).is_some_and(|s| *s == *typed))
            {
                wrong = l.t(
                    "! Mảnh này đã nhập rồi, hãy nhập mảnh khác. ",
                    "! This share was typed already, type another one. ",
                );
                continue;
            }
            r.shares.push(text.trim().to_owned());
            break;
        }
    }
    Ok(Some(r))
}

/// The name and the password twice, into `r`. False: the person went back.
pub(crate) fn ask_person(
    ui: &mut dyn Ui,
    l: Lang,
    title: &str,
    name_hint: &str,
    r: &mut RecoverRequest,
) -> io::Result<bool> {
    let Some(name) = filled(ui, title, name_hint, false)? else {
        return Ok(false);
    };
    r.owner_username.zeroize();
    r.owner_username.push_str(name.trim());
    let mut wrong = "";
    loop {
        let hint = format!(
            "{wrong}{}",
            l.t(
                "Mật khẩu mới: ít nhất 14 ký tự, không chứa tên đăng nhập, không chỉ gồm từ phổ biến",
                "New password: 14 or more characters, without the sign-in name, not only common words",
            )
        );
        let Some(first) = filled(ui, title, &hint, true)? else {
            return Ok(false);
        };
        if !password_fits(name.trim(), &first) {
            wrong = l.t(
                "! Mật khẩu quá ngắn, dễ đoán hoặc chứa tên đăng nhập. ",
                "! The password is too short, easy to guess or holds the sign-in name. ",
            );
            continue;
        }
        let hint = l.t("Nhập lại mật khẩu", "The password again");
        let Some(second) = filled(ui, title, hint, true)? else {
            return Ok(false);
        };
        if *first == *second {
            r.owner_password.zeroize();
            r.owner_password.push_str(&first);
            return Ok(true);
        }
        wrong = l.t("! Hai lần nhập khác nhau. ", "! The two are different. ");
    }
}

/// The rule of the server (sv-auth/src/local.rs), asked before anything is sent. The server still decides.
fn password_fits(name: &str, password: &str) -> bool {
    let holds = name.len() > 3 && {
        let lower = Zeroizing::new(password.to_lowercase());
        lower.contains(&name.to_ascii_lowercase())
    };
    password.chars().count() >= 14 && !holds && !sv_types::password::easy_to_guess(password)
}

/// A step that needs the shares, a name and a new password, and what is its own in it.
pub(crate) struct Step {
    pub title: &'static str,
    pub name_hint: &'static str,
    pub refusal: fn(Lang, &str) -> &'static str,
    /// Takes what was typed, never copies it: each of the two wipes what it holds when it is dropped.
    pub request: fn(&mut RecoverRequest) -> ConsoleRequest,
}

impl Step {
    /// Asks, sends, and gives the answer. A refused name or password does not cost the shares of several people. They
    /// wait for the next try only while somebody is at the keys, and only for so many tries. None: nothing was done.
    pub(crate) fn ask(
        &self,
        ui: &mut dyn Ui,
        b: &mut dyn Backend,
        l: Lang,
        shares: u8,
    ) -> io::Result<Option<io::Result<ConsoleAnswer>>> {
        held(ui, l, self.title, |ui| {
            let mut refusals = 0;
            let Some(mut typed) = ask_shares(ui, l, self.title, shares)? else {
                return Ok(None);
            };
            loop {
                if !ask_person(ui, l, self.title, self.name_hint, &mut typed)? {
                    return Ok(None);
                }
                let mut ask = (self.request)(&mut typed);
                let answer = b.recovery(&ask);
                let code = match &answer {
                    Ok(a) if a.recovered.is_none() => a.code.as_deref().unwrap_or_default(),
                    _ => "",
                };
                let server = match (code, &answer) {
                    ("invalid", Ok(a)) => a.message.as_ref(),
                    // Our words say the same and more.
                    ("owner_not_proven", _) => None,
                    _ => return Ok(Some(answer)),
                };
                refusals += 1;
                let kept = refusals < MOST_NAMES;
                let mut lines = refused(l, (self.refusal)(l, code), server);
                let mut next: Vec<String> = vec![];
                if kept {
                    next.push(
                        l.t(
                            "Giữ các mảnh khóa, nhập lại tên và mật khẩu",
                            "Keep the shares, type the name and the password again",
                        )
                        .into(),
                    );
                } else {
                    typed = nothing();
                    ask = ConsoleRequest::default();
                    lines.push(
                        l.t(
                            "Đã bị từ chối nhiều lần, nên các mảnh khóa đã bị xóa.",
                            "This was refused several times, so the shares are gone.",
                        )
                        .into(),
                    );
                }
                next.push(l.t("Nhập lại tất cả", "Type everything again").into());
                next.push(l.t("Quay lại", "Go back").into());
                match ui.menu(self.title, &mut || lines.clone(), &next)? + usize::from(!kept) {
                    0 => typed.shares = shares_of(&mut ask),
                    1 => {
                        drop(ask);
                        refusals = 0;
                        let Some(again) = ask_shares(ui, l, self.title, shares)? else {
                            return Ok(None);
                        };
                        typed = again;
                    }
                    _ => return Ok(None),
                }
            }
        })
    }
}

/// It wipes itself when it is dropped.
fn nothing() -> RecoverRequest {
    RecoverRequest {
        shares: vec![],
        owner_username: String::new(),
        owner_password: String::new(),
    }
}

fn shares_of(ask: &mut ConsoleRequest) -> Vec<String> {
    match (&mut ask.recover, &mut ask.reset_owner) {
        (Some(r), _) => take(&mut r.shares),
        (_, Some(r)) => take(&mut r.shares),
        _ => vec![],
    }
}

/// The words for a refusal. The server speaks English only, so its own words are left out where they do not fit.
pub(crate) fn refused(l: Lang, words: &str, server: Option<&String>) -> Vec<String> {
    let mut lines = vec![words.to_owned()];
    if matches!(l, Lang::En) {
        lines.extend(server.cloned());
    }
    lines
}

#[cfg(test)]
#[path = "recover_tests.rs"]
mod recover_tests;
