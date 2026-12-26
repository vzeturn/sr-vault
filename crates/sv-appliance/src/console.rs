//! Console of the installed machine (tty1, and the serial port when it was switched on). It never gives a shell.
use crate::client::{Client, ClientError};
use crate::proto::{DataState, ErrorCode, Request, Response, Status, UpdateSource, UpdateState};
use crate::secret::SecretText;
use crate::ui::{Lang, Ui, ask};
use crate::{https, recover, wizard};
use std::io;
use std::path::Path;
use sv_types::recovery::{ConsoleAnswer, ConsoleRequest};

pub trait Backend {
    fn call(&mut self, r: Request) -> Result<Response, ClientError>;
    fn vault(&mut self) -> io::Result<(sv_types::Status, String)>;
    fn unseal(&mut self, share: &SecretText) -> io::Result<bool>;
    /// One call on the recovery socket of the server.
    fn recovery(&mut self, r: &ConsoleRequest) -> io::Result<ConsoleAnswer>;
}

#[derive(Default)]
pub struct Real {
    client: Option<Client>,
    /// Under this the server collects the shares that were given here.
    shares: Option<SecretText>,
}
impl Backend for Real {
    fn call(&mut self, r: Request) -> Result<Response, ClientError> {
        if self.client.is_none() {
            self.client = Some(Client::connect(crate::SOCKET)?);
        }
        let out = self
            .client
            .as_mut()
            .map_or(Err(ClientError::Protocol), |c| c.call(&r));
        // After a lost connection the next call starts a new one, and the password is asked again.
        if matches!(out, Err(ClientError::Io(_) | ClientError::Protocol)) {
            self.client = None;
        }
        out
    }
    fn vault(&mut self) -> io::Result<(sv_types::Status, String)> {
        https::vault_status()
    }
    fn unseal(&mut self, share: &SecretText) -> io::Result<bool> {
        https::unseal(share, &mut self.shares)
    }
    fn recovery(&mut self, r: &ConsoleRequest) -> io::Result<ConsoleAnswer> {
        recover::call(Path::new(recover::SOCKET), r)
    }
}

fn status(b: &mut dyn Backend) -> Result<Status, ClientError> {
    match b.call(Request::Status)? {
        Response::Status(s) => Ok(*s),
        _ => Err(ClientError::Protocol),
    }
}

/// The state lines. In plain text they are "key: value", which the VM test reads too.
pub fn view(b: &mut dyn Backend, l: Lang) -> Vec<String> {
    let s = match status(b) {
        Ok(s) => s,
        Err(e) => return vec![format!("! {e}")],
    };
    let mut o = vec![format!(
        "SR Vault {}  {}: {}  slot: {}",
        s.version,
        l.t("máy", "host"),
        s.hostname,
        s.slot.letter()
    )];
    match s.data {
        DataState::Open => {}
        DataState::Locked => o.push(
            l.t(
                "! Phân vùng dữ liệu đang KHÓA: cần khóa khôi phục.",
                "! The data partition is LOCKED: the recovery key is needed.",
            )
            .into(),
        ),
        DataState::Damaged => o.push(
            l.t(
                "! Cấu hình bị hỏng: hãy đặt lại mạng.",
                "! The settings are damaged: set the network again.",
            )
            .into(),
        ),
    }
    if s.data == DataState::Open && s.data_key == "key_file" {
        o.push(
            l.t(
                "! Khóa của phân vùng dữ liệu nằm trên chính ổ đĩa này (không dùng TPM).",
                "! The disk key lies on this disk (no TPM is used).",
            )
            .into(),
        );
    }
    for i in &s.interfaces {
        let a = if i.addresses.is_empty() {
            l.t("chưa có địa chỉ", "no address").into()
        } else {
            i.addresses.join(", ")
        };
        o.push(format!(
            "{}: {a}  ({}{})",
            i.name,
            i.mac,
            if i.up {
                ""
            } else {
                l.t(", mất cáp", ", no cable")
            }
        ));
        for ip in &i.addresses {
            let ip = ip.split('/').next().unwrap_or_default();
            o.push(if ip.contains(':') {
                format!("  https://[{ip}]/")
            } else {
                format!("  https://{ip}/")
            });
        }
    }
    if s.data != DataState::Open {
        return o;
    }
    match b.vault() {
        Ok((v, print)) => {
            let state = match (v.initialised, v.sealed) {
                (false, _) => l.t("chưa khởi tạo", "not initialised").to_owned(),
                (true, true) => format!(
                    "{} ({}/{})",
                    l.t("ĐANG NIÊM PHONG", "SEALED"),
                    v.shares_given,
                    v.shares_needed
                ),
                (true, false) => l.t("đang mở", "unsealed").to_owned(),
            };
            o.push(format!("{}: {state}", l.t("Két", "Vault")));
            o.push(format!("TLS SHA-256: {print}"));
            if let Some(reason) = &v.recovery {
                o.push(format!(
                    "! {}: {reason}",
                    l.t("Két cần khôi phục", "The vault needs recovery")
                ));
            }
        }
        Err(_) if s.vault_running => o.push(l.t("Két: đang khởi động", "Vault: starting").into()),
        Err(_) => o.push(
            l.t(
                "! Két: dịch vụ không chạy",
                "! Vault: the service is not running",
            )
            .into(),
        ),
    }
    if s.setup_open
        && let Ok(Response::SetupCode(Some(c))) = b.call(Request::SetupCode)
    {
        o.push(format!(
            "{}: {}",
            l.t("Mã thiết lập lần đầu", "Setup code"),
            c.expose()
        ));
    }
    if !s.failed_units.is_empty() {
        o.push(format!(
            "! {}: {}",
            l.t("Dịch vụ lỗi", "Failed services"),
            s.failed_units.join(", ")
        ));
    }
    if !s.settings_applied {
        o.push(
            l.t(
                "! Chưa áp dụng được cấu hình mạng, đang thử lại.",
                "! The network settings could not be applied, trying again.",
            )
            .into(),
        );
    }
    if s.pending.is_some() {
        o.push(
            l.t(
                "! Thay đổi mạng đang chờ xác nhận.",
                "! A network change waits for its confirmation.",
            )
            .into(),
        );
    }
    let update = match &s.update {
        UpdateState::None => None,
        UpdateState::Writing { version } => {
            Some(format!("{version}: {}", l.t("đang ghi", "writing")))
        }
        UpdateState::Ready { version } => Some(format!(
            "{version}: {}",
            l.t("sẵn sàng, cần khởi động lại", "ready, restart needed")
        )),
        UpdateState::Trial { version } => {
            Some(format!("{version}: {}", l.t("đang chạy thử", "on trial")))
        }
        UpdateState::Active { version } => {
            Some(format!("{version}: {}", l.t("đang dùng", "active")))
        }
        UpdateState::Returned { version } => Some(format!(
            "! {version}: {}",
            l.t(
                "không ổn, đã quay về bản cũ",
                "not healthy, the old version is back"
            )
        )),
        UpdateState::Failed { message } => {
            Some(format!("! {}: {message}", l.t("thất bại", "failed")))
        }
    };
    if let Some(u) = update {
        o.push(format!("{}: {u}", l.t("Cập nhật", "Update")));
    }
    if s.break_glass_until.is_some() {
        o.push(
            l.t(
                "! Tài khoản khẩn cấp đang được mở.",
                "! The break-glass account is open.",
            )
            .into(),
        );
    }
    o
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Refresh,
    Network,
    Clients,
    Unseal,
    /// The vault asks for it.
    Recover,
    /// The vault asks for nothing: for a code that was lost.
    RecoverAgain,
    BreakGlass,
    Update,
    Downgrade,
    Previous,
    Password,
    Unlock,
    Restart,
    PowerOff,
}
use Action as A;

const OPEN: [Action; 11] = [
    A::Refresh,
    A::Network,
    A::Clients,
    A::Unseal,
    A::BreakGlass,
    A::Update,
    A::Downgrade,
    A::Previous,
    A::Password,
    A::Restart,
    A::PowerOff,
];
const LOCKED: [Action; 4] = [A::Refresh, A::Unlock, A::Restart, A::PowerOff];
const DAMAGED: [Action; 5] = [A::Refresh, A::Network, A::Password, A::Restart, A::PowerOff];

impl Action {
    fn name(self, l: Lang) -> String {
        match self {
            A::Refresh => l.t("Xem lại trạng thái", "Show the state again"),
            A::Network => l.t("Đổi mạng", "Change network"),
            A::Clients => l.t("Đổi mạng được phép kết nối", "Change allowed networks"),
            A::Unseal => l.t("Mở niêm phong bằng mảnh khóa", "Unseal with key shares"),
            A::Recover => l.t(
                "Khôi phục: tạo tài khoản khẩn cấp mới",
                "Recovery: make a new emergency account",
            ),
            A::RecoverAgain => l.t(
                "Mất mã khôi phục? Làm lại bước khôi phục",
                "Lost the recovery code? Do the recovery again",
            ),
            A::BreakGlass => l.t("Mở tài khoản khẩn cấp", "Open break-glass account"),
            A::Update => l.t(
                "Cập nhật từ đĩa (nhãn SVUPDATE)",
                "Update from medium (label SVUPDATE)",
            ),
            A::Downgrade => l.t(
                "Cài bản cũ hơn từ đĩa",
                "Install an older version from medium",
            ),
            A::Previous => l.t("Quay về phiên bản trước", "Go back to the previous version"),
            A::Password => l.t("Đổi mật khẩu console", "Change console password"),
            A::Unlock => l.t(
                "Mở phân vùng dữ liệu bằng khóa khôi phục",
                "Open the data partition with the recovery key",
            ),
            A::Restart => l.t("Khởi động lại", "Restart"),
            A::PowerOff => l.t("Tắt máy", "Power off"),
        }
        .into()
    }
}

/// Runs a request, asks for the password when it is needed. None: the person went back.
fn with_login(
    ui: &mut dyn Ui,
    b: &mut dyn Backend,
    l: Lang,
    r: &Request,
) -> io::Result<Option<Result<Response, String>>> {
    let mut hint: Vec<String> = vec![];
    loop {
        match b.call(r.clone()) {
            Err(ClientError::Refused {
                code: ErrorCode::LoginNeeded,
                ..
            }) => {}
            Err(e) => return Ok(Some(Err(e.to_string()))),
            Ok(x) => return Ok(Some(Ok(x))),
        }
        let Some(p) = ui.input(l.t("Mật khẩu console", "Console password"), &hint, "", true)?
        else {
            return Ok(None);
        };
        hint.clear();
        if let Err(e) = b.call(Request::Login {
            password: SecretText::new(p),
        }) {
            hint.push(format!("! {e}"));
        }
    }
}

fn sure(ui: &mut dyn Ui, l: Lang, title: &str) -> io::Result<bool> {
    Ok(ui.menu(
        title,
        &mut Vec::new,
        &[
            l.t("Không, quay lại", "No, go back").into(),
            l.t("Có", "Yes").into(),
        ],
    )? == 1)
}

/// The change waits like one from the browser: a typing mistake at the console also returns by itself.
fn change(
    ui: &mut dyn Ui,
    b: &mut dyn Backend,
    l: Lang,
    config: crate::config::SystemConfig,
    damaged: bool,
) -> io::Result<()> {
    let title = l.t("Đổi mạng", "Change network");
    let config = Box::new(config);
    let request = if damaged {
        Request::SetConfigNow { config }
    } else {
        Request::SetConfig { config }
    };
    let id = match with_login(ui, b, l, &request)? {
        None => return Ok(()),
        Some(Ok(Response::Pending(p))) => p.change_id,
        Some(Ok(_)) => return ui.message(title, &["OK".into()]),
        Some(Err(e)) => return ui.message(title, &[format!("! {e}")]),
    };
    let keep = [
        l.t("Giữ thay đổi", "Keep the change"),
        l.t("Trả lại như cũ", "Go back to the old settings"),
    ]
    .map(String::from);
    let mut lines = || {
        let mut o = vec![
            l.t(
                "! Nếu không chọn trong 120 giây, cấu hình cũ tự trở lại.",
                "! Without a choice within 120 seconds the old settings return by themselves.",
            )
            .to_owned(),
        ];
        o.extend(view(b, l));
        o
    };
    let choice = ui.menu(title, &mut lines, &keep)?;
    let r = if choice == 0 {
        Request::Confirm {
            change_id: id,
            local_ip: None,
        }
    } else {
        Request::CancelChange { change_id: id }
    };
    match with_login(ui, b, l, &r)? {
        Some(Err(e)) => ui.message(title, &[format!("! {e}")]),
        _ => ui.message(title, &["OK".into()]),
    }
}

fn act(ui: &mut dyn Ui, b: &mut dyn Backend, l: Lang, s: &Status, a: Action) -> io::Result<()> {
    let name = a.name(l);
    let request = match a {
        A::Refresh => return Ok(()),
        A::Network | A::Clients => {
            let damaged = s.data == DataState::Damaged;
            let now = if damaged {
                None
            } else {
                match with_login(ui, b, l, &Request::GetConfig)? {
                    Some(Ok(Response::Config(c))) => Some(*c),
                    Some(Err(e)) => return ui.message(&name, &[format!("! {e}")]),
                    _ => return Ok(()),
                }
            };
            let cards: Vec<String> = s
                .interfaces
                .iter()
                .map(|i| i.name.clone())
                .filter(|n| n != crate::render::VLAN_DEVICE)
                .collect();
            let new = match (&now, a) {
                (Some(c), A::Clients) => {
                    wizard::clients_form(ui, l, &c.firewall)?.map(|firewall| {
                        crate::config::SystemConfig {
                            firewall,
                            ..c.clone()
                        }
                    })
                }
                _ => wizard::network_form(ui, l, &cards, now.as_ref())?,
            };
            return match new {
                Some(c) => change(ui, b, l, c, damaged),
                None => Ok(()),
            };
        }
        A::Recover | A::RecoverAgain => return recover::run(ui, b, l),
        A::Unseal => {
            let hint = [l
                .t("Nhập từng mảnh một.", "Give one share at a time.")
                .to_owned()];
            let Some(share) = ui.input(&name, &hint, "", true)?.map(SecretText::new) else {
                return Ok(());
            };
            let text = match b.unseal(&share) {
                Ok(true) => l
                    .t("Đã nhận mảnh khóa.", "The share was accepted.")
                    .to_owned(),
                Ok(false) => l
                    .t("! Mảnh khóa không đúng.", "! The share is not right.")
                    .to_owned(),
                Err(e) => format!("! {e}"),
            };
            return ui.message(&name, &[text]);
        }
        A::BreakGlass => {
            let hint = [l
                .t(
                    "Mở trong bao nhiêu phút (1-60)?",
                    "For how many minutes (1-60)?",
                )
                .to_owned()];
            let minutes = ask(ui, &name, &hint, "15", &|t| {
                t.parse::<u16>()
                    .ok()
                    .filter(|m| (1..=60).contains(m))
                    .ok_or_else(|| "1-60".to_owned())
            })?;
            let Some(minutes) = minutes else {
                return Ok(());
            };
            Request::BreakGlass { minutes }
        }
        A::Password => {
            let Some(new) = wizard::password_form(ui, l)? else {
                return Ok(());
            };
            Request::SetConsolePassword { new }
        }
        A::Unlock => {
            let Some(k) = ui.input(&name, &[], "", true)? else {
                return Ok(());
            };
            Request::UnlockData {
                recovery_key: SecretText::new(k),
            }
        }
        _ if !sure(ui, l, &name)? => return Ok(()),
        A::Update => Request::ApplyUpdate {
            source: UpdateSource::Medium,
            allow_downgrade: false,
        },
        A::Downgrade => Request::ApplyUpdate {
            source: UpdateSource::Medium,
            allow_downgrade: true,
        },
        A::Previous => Request::PreviousSlot,
        A::Restart => Request::Restart,
        A::PowerOff => Request::PowerOff,
    };
    // Without the data partition there is no password to check, and these are the only ways on.
    match with_login(ui, b, l, &request)? {
        None => Ok(()),
        Some(Ok(_)) => ui.message(&name, &["OK".into()]),
        Some(Err(e)) => ui.message(&name, &[format!("! {e}")]),
    }
}

/// One round: state, choice, action, in the language of the installation.
pub fn round(ui: &mut dyn Ui, b: &mut dyn Backend) -> io::Result<()> {
    let s = status(b).ok();
    let l = s.as_ref().map_or(Lang::Vi, |s| {
        if s.language == "en" {
            Lang::En
        } else {
            Lang::Vi
        }
    });
    ui.language(l);
    let mut actions: Vec<Action> = match s.as_ref().map(|s| s.data) {
        None => vec![A::Refresh],
        Some(DataState::Open) => OPEN.to_vec(),
        Some(DataState::Locked) => LOCKED.to_vec(),
        Some(DataState::Damaged) => DAMAGED.to_vec(),
    };
    if s.as_ref().is_some_and(|s| s.data == DataState::Open)
        && let Ok((v, _)) = b.vault()
        && v.initialised
    {
        if v.recovery.is_some() {
            actions.insert(1, A::Recover);
        } else if !v.sealed {
            actions.push(A::RecoverAgain);
        }
    }
    let items: Vec<String> = actions.iter().map(|a| a.name(l)).collect();
    let n = ui.menu(
        l.t("Bảng điều khiển", "Console"),
        &mut || view(b, l),
        &items,
    )?;
    // The state can have changed while the menu was open.
    if let (Some(a), Ok(s)) = (actions.get(n), status(b)) {
        act(ui, b, l, &s, *a)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::config::tests::sample;
    use crate::proto::{Change, Interface};
    use crate::secret::code;
    use crate::slots::Slot;
    use crate::ui::testing::Script;

    pub(crate) struct Fake {
        status: Status,
        password: SecretText,
        login: bool,
        got: Vec<String>,
    }
    pub(crate) fn fake(data: DataState) -> Fake {
        let status = Status {
            version: "1.0.0".into(),
            hostname: "vault".into(),
            language: "en".into(),
            slot: Slot::A,
            other_slot_usable: false,
            data,
            data_key: "tpm".into(),
            interfaces: vec![Interface {
                name: "eth0".into(),
                mac: "02".into(),
                up: true,
                addresses: vec!["10.0.0.20/24".into()],
            }],
            pending: None,
            settings_applied: true,
            update: UpdateState::None,
            vault_running: true,
            failed_units: vec![],
            setup_open: false,
            break_glass_until: None,
        };
        Fake {
            status,
            password: code(4).unwrap(),
            login: false,
            got: vec![],
        }
    }
    impl Backend for Fake {
        fn call(&mut self, r: Request) -> Result<Response, ClientError> {
            let refuse = |code| {
                Err(ClientError::Refused {
                    code,
                    message: "no".into(),
                })
            };
            match r {
                Request::Status => Ok(Response::Status(Box::new(self.status.clone()))),
                Request::Login { password } if password == self.password => {
                    self.login = true;
                    Ok(Response::Done)
                }
                Request::Login { .. } => refuse(ErrorCode::WrongPassword),
                Request::UnlockData { .. } => {
                    self.got.push("unlock".into());
                    Ok(Response::Done)
                }
                _ if !self.login => refuse(ErrorCode::LoginNeeded),
                Request::GetConfig => Ok(Response::Config(Box::new(sample("10.0.0.20/24")))),
                Request::SetConfig { config } => {
                    self.got
                        .push(format!("set {}", config.network.static_ip().unwrap()));
                    Ok(Response::Pending(Change {
                        change_id: "c1".into(),
                        confirm_before: 0,
                    }))
                }
                r => {
                    self.got.push(format!("{r:?}"));
                    Ok(Response::Done)
                }
            }
        }
        fn vault(&mut self) -> io::Result<(sv_types::Status, String)> {
            Err(io::ErrorKind::ConnectionRefused.into())
        }
        fn unseal(&mut self, _: &SecretText) -> io::Result<bool> {
            self.got.push("share".into());
            Ok(true)
        }
        fn recovery(&mut self, _: &ConsoleRequest) -> io::Result<ConsoleAnswer> {
            Err(io::ErrorKind::ConnectionRefused.into())
        }
    }

    #[test]
    fn a_disk_key_on_the_disk_stays_on_the_screen() {
        let mut b = fake(DataState::Open);
        let shown = |b: &mut Fake| {
            view(b, Lang::En)
                .iter()
                .any(|l| l.contains("disk key lies on this disk"))
        };
        assert!(!shown(&mut b));
        b.status.data_key = "key_file".into();
        assert!(shown(&mut b) && shown(&mut b));
        assert!(
            view(&mut b, Lang::Vi)
                .iter()
                .any(|l| l.contains("không dùng TPM"))
        );
    }

    #[test]
    fn network_change_with_password() {
        let mut b = fake(DataState::Open);
        let p = b.password.clone();
        let mut ui = Script::new(&[
            "1",
            "wrong",
            p.expose(),
            "vault",
            "0",
            "10.0.0.99/24",
            "",
            "0",
            "-",
            "-",
            "0",
        ]);
        round(&mut ui, &mut b).unwrap();
        assert_eq!(b.got[0], "set 10.0.0.99");
        assert!(b.got[1].contains("Confirm") && b.got[1].contains("local_ip: None"));
        assert!(ui.seen[0].contains("https://10.0.0.20/"));
        let mut ui = Script::new(&["1", "vault", "0", "10.0.0.98/24", "", "0", "-", "-", "1"]);
        round(&mut ui, &mut b).unwrap();
        assert!(b.got[3].contains("CancelChange"));
    }

    #[test]
    fn dangerous_actions_ask_twice_and_need_the_password() {
        let mut b = fake(DataState::Open);
        round(&mut Script::new(&["10", "0"]), &mut b).unwrap();
        round(&mut Script::new(&["10", "1", "<back>"]), &mut b).unwrap();
        assert!(b.got.is_empty());
        let p = b.password.clone();
        round(&mut Script::new(&["9", "1", p.expose()]), &mut b).unwrap();
        assert_eq!(b.got, ["Restart"]);
        round(&mut Script::new(&["3", "a share"]), &mut b).unwrap();
        round(&mut Script::new(&["4", "99", "10"]), &mut b).unwrap();
        assert_eq!(
            b.got[1..],
            ["share".to_string(), "BreakGlass { minutes: 10 }".into()]
        );
    }

    #[test]
    fn locked_machine_offers_only_the_recovery_key() {
        let mut b = fake(DataState::Locked);
        let mut ui = Script::new(&["1", "key"]);
        round(&mut ui, &mut b).unwrap();
        assert_eq!(b.got, ["unlock"]);
        assert!(ui.seen[0].contains("LOCKED") && !ui.seen[0].contains("Change network"));
    }
}
