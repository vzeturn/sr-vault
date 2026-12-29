//! Console of the installed machine (tty1, and the serial port when it was switched on). It never gives a shell.
use crate::client::{Client, ClientError};
use crate::proto::{DataState, ErrorCode, Request, Response, Status, UpdateSource, UpdateState};
use crate::secret::SecretText;
use crate::ui::{Lang, Ui};
use crate::{https, owner_reset, recover, wizard};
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

/// Tells the helper that somebody is at the keys. Refused when nobody has given the password: then nothing is to be kept open.
fn present(b: &mut dyn Backend) {
    let _ = b.call(Request::Present);
}

/// What the machine and the vault say, asked once for the lines and for the list below them: both fit together, and a
/// vault that hangs is waited for once.
struct Seen {
    machine: Result<Status, ClientError>,
    vault: io::Result<(sv_types::Status, String)>,
}

fn look(b: &mut dyn Backend) -> Seen {
    let machine = status(b);
    let vault = if machine.as_ref().is_ok_and(|s| s.data == DataState::Open) {
        b.vault()
    } else {
        Err(io::ErrorKind::NotConnected.into())
    };
    Seen { machine, vault }
}

/// The server knows whether the setup is over. The file with the code decides only while the server does not answer: it
/// can come back with an old copy of the folder.
fn setup_open(s: &Status, vault: &io::Result<(sv_types::Status, String)>) -> bool {
    vault.as_ref().map_or(s.setup_open, |(v, _)| v.setup_open)
}

/// The state lines. In plain text they are "key: value", which the VM test reads too.
pub fn view(b: &mut dyn Backend, l: Lang) -> Vec<String> {
    let seen = look(b);
    lines(b, &seen, l)
}

fn lines(b: &mut dyn Backend, seen: &Seen, l: Lang) -> Vec<String> {
    let s = match &seen.machine {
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
        for a in &i.addresses {
            o.push(format!("  {}", page(a)));
        }
    }
    if s.data != DataState::Open {
        return o;
    }
    let setup_open = setup_open(s, &seen.vault);
    match &seen.vault {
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
            o.push(format!("{}: {state}", l.t("Kho", "Vault")));
            o.push(format!("TLS SHA-256: {print}"));
            if v.initialised && v.sealed && v.recovery.is_none() && !setup_open {
                o.extend(sealed_words(l));
            }
            if let Some(reason) = &v.recovery
                && !setup_open
            {
                o.push(format!(
                    "! {}: {reason}",
                    l.t("Kho cần khôi phục", "The vault needs recovery")
                ));
            }
        }
        Err(_) if s.vault_running => o.push(l.t("Kho: đang khởi động", "Vault: starting").into()),
        Err(_) => o.push(
            l.t(
                "! Kho: dịch vụ không chạy",
                "! Vault: the service is not running",
            )
            .into(),
        ),
    }
    if setup_open && let Ok(Response::SetupCode(Some(c))) = b.call(Request::SetupCode) {
        o.push(format!(
            "{}: {}",
            l.t("Mã thiết lập", "Setup code"),
            c.expose()
        ));
        o.extend(setup_words(s, l));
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
    o
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Refresh,
    Network,
    Clients,
    Unseal,
    /// A new owner, and everything else is off (`WaysBack::recover`).
    Recover,
    /// A new password for an owner whose account works (`WaysBack::reset_owner`).
    ResetOwner,
    Update,
    Downgrade,
    Previous,
    Password,
    Unlock,
    Restart,
    PowerOff,
}
use Action as A;

const OPEN: [Action; 10] = [
    A::Refresh,
    A::Network,
    A::Clients,
    A::Unseal,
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
                "Khôi phục: tạo tài khoản nội bộ mới",
                "Recovery: make a new local account",
            ),
            A::ResetOwner => owner_reset::name(l),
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

impl Action {
    /// What a person should know before they say yes.
    fn before(self, l: Lang) -> Vec<String> {
        let sealed = l.t(
            "Sau khi khởi động, kho cần các mảnh khóa để mở, nếu không tự mở.",
            "After the start the vault needs its key shares, unless it opens by itself.",
        );
        let medium = l.t(
            "Đọc tệp update.svu từ đĩa có nhãn SVUPDATE và kiểm tra chữ ký.",
            "Reads update.svu from the medium labelled SVUPDATE, checks its signature.",
        );
        let kept = l.t(
            "Dữ liệu giữ nguyên. Bản mới chỉ chạy sau khi khởi động lại.",
            "The data stays. The other version runs only after a restart.",
        );
        let words: &[&str] = match self {
            A::Update => &[medium, kept, l.t("Cập nhật?", "Update?")],
            A::Downgrade => &[
                medium,
                kept,
                l.t("Cài bản cũ hơn?", "Install an older version?"),
            ],
            A::Previous => &[
                l.t(
                    "Máy sẽ dùng lại phiên bản trước lần cập nhật gần nhất.",
                    "The machine goes back to the version before the last update.",
                ),
                kept,
                l.t("Quay về?", "Go back to it?"),
            ],
            A::Restart => &[sealed, l.t("Khởi động lại?", "Restart?")],
            A::PowerOff => &[sealed, l.t("Tắt máy?", "Power off?")],
            _ => &[],
        };
        words.iter().map(|w| (*w).to_owned()).collect()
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

/// What the step does, above "No" and "Yes".
fn sure(ui: &mut dyn Ui, l: Lang, title: &str, words: &[String]) -> io::Result<bool> {
    Ok(ui.menu(
        title,
        &mut || words.to_vec(),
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
        A::Recover => return recover::run(ui, b, l),
        A::ResetOwner => return owner_reset::run(ui, b, l),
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
        _ if !sure(ui, l, &name, &a.before(l))? => return Ok(()),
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
        Some(Ok(_)) => {
            let mut words = vec!["OK".to_owned()];
            if matches!(a, A::Update | A::Downgrade | A::Previous) {
                words.extend(ready_words(b, l));
            }
            ui.message(&name, &words)
        }
        Some(Err(e)) => ui.message(&name, &[format!("! {e}")]),
    }
}

/// After an update: which version waits, and what is still to do.
fn ready_words(b: &mut dyn Backend, l: Lang) -> Vec<String> {
    let mut o = vec![];
    if let Ok(Status {
        update: UpdateState::Ready { version },
        ..
    }) = status(b)
    {
        o.push(format!(
            "{} {version}.",
            l.t(
                "Đã kiểm tra và ghi xong bản",
                "Checked and written: version"
            )
        ));
    }
    o.push(
        l.t(
            "Chọn \"Khởi động lại\" ở menu để dùng bản này.",
            "Choose \"Restart\" in the menu to use it.",
        )
        .into(),
    );
    o.push(
        l.t(
            "Sau đó mở kho bằng các mảnh khóa, nếu kho không tự mở.",
            "Then open the vault with the key shares, unless it opens by itself.",
        )
        .into(),
    );
    o
}

/// A sealed vault cannot say whether its setup is finished, and somebody may wait for the code just here.
fn sealed_words(l: Lang) -> [String; 2] {
    [
        l.t(
            "Mở trang của kho và nhập đủ các mảnh khóa.",
            "Open the page of the vault and enter the key shares.",
        )
        .into(),
        l.t(
            "Nếu cài đặt chưa xong, mã thiết lập hiện ở đây sau khi kho mở.",
            "If the setup is not finished, its code shows here once the vault is open.",
        )
        .into(),
    ]
}

/// The page of the vault at an address of an interface ("10.0.0.20/24").
fn page(address: &str) -> String {
    let ip = address.split('/').next().unwrap_or_default();
    if ip.contains(':') {
        format!("https://[{ip}]/")
    } else {
        format!("https://{ip}/")
    }
}

/// What to do with the setup code.
fn setup_words(s: &Status, l: Lang) -> [String; 2] {
    let first = s.interfaces.iter().flat_map(|i| &i.addresses).next();
    let open = match (first.map(|a| page(a)), l) {
        (Some(p), Lang::Vi) => format!("Mở {p}, nhập mã này."),
        (Some(p), Lang::En) => format!("Open {p} and type this code."),
        (None, Lang::Vi) => "Chưa có địa chỉ mạng: chọn đổi mạng trước.".into(),
        (None, Lang::En) => "No network address yet: change the network first.".into(),
    };
    let until = l.t(
        "Mã dùng được cho đến khi thiết lập xong.",
        "The code is good until the setup is finished.",
    );
    [open, until.into()]
}

/// What the menu offers in this state of the machine and of the vault.
fn offered(b: &mut dyn Backend, seen: &Seen) -> Vec<Action> {
    let mut actions: Vec<Action> = match seen.machine.as_ref().ok().map(|s| s.data) {
        None => vec![A::Refresh],
        Some(DataState::Open) => OPEN.to_vec(),
        Some(DataState::Locked) => LOCKED.to_vec(),
        Some(DataState::Damaged) => DAMAGED.to_vec(),
    };
    if let Ok((v, _)) = &seen.vault
        // While the setup is open the setup code is the way.
        && v.initialised
        && !v.setup_open
        && let Ok(now) = b.recovery(&ConsoleRequest::default())
    {
        // The rule of the server, so nothing is offered that it would refuse. Always at the end: a person who knows the
        // number of a line gets that line. Where both are open the step that switches nothing off comes first.
        if now.ways.reset_owner {
            actions.push(A::ResetOwner);
        }
        if now.ways.recover {
            actions.push(A::Recover);
        }
    }
    actions
}

/// One round: state, choice, action, in the language of the installation.
pub fn round(ui: &mut dyn Ui, b: &mut dyn Backend) -> io::Result<()> {
    let seen = look(b);
    let actions = offered(b, &seen);
    let mut found = Some((seen, actions));
    while let Some((seen, actions)) = found.take() {
        let l = seen.machine.as_ref().map_or(Lang::Vi, |s| {
            if s.language == "en" {
                Lang::En
            } else {
                Lang::Vi
            }
        });
        ui.language(l);
        let items: Vec<String> = actions.iter().map(|a| a.name(l)).collect();
        let mut just_made = Some(seen);
        // The vault can be opened or set up in the browser while the menu stands here. The list follows, as the lines above it
        // do. The answers that show the change make the next list: a slow vault is not asked twice for one picture.
        let mut view = |pressed: bool| {
            if pressed {
                present(b);
            }
            let seen = match just_made.take() {
                Some(seen) => seen,
                None => {
                    let seen = look(b);
                    let now = offered(b, &seen);
                    if now != actions {
                        found = Some((seen, now));
                        return None;
                    }
                    seen
                }
            };
            Some(lines(b, &seen, l))
        };
        let n = ui.menu_while(l.t("Bảng điều khiển", "Console"), &mut view, &items)?;
        let Some(n) = n else {
            continue;
        };
        // The choice is a key too.
        present(b);
        // The state can have changed while the menu was open.
        if let (Some(a), Ok(s)) = (actions.get(n), status(b)) {
            act(ui, b, l, &s, *a)?;
        }
        return Ok(());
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
        pub(crate) status: Status,
        password: SecretText,
        login: bool,
        /// How often the screen said that somebody is at the keys.
        keys: u32,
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
        };
        Fake {
            status,
            password: code(4).unwrap(),
            login: false,
            keys: 0,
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
                Request::SetupCode => Ok(Response::SetupCode(
                    self.status.setup_open.then(|| code(4).unwrap()),
                )),
                Request::Login { password } if password == self.password => {
                    self.login = true;
                    Ok(Response::Done)
                }
                Request::Login { .. } => refuse(ErrorCode::WrongPassword),
                Request::UnlockData { .. } => {
                    self.got.push("unlock".into());
                    Ok(Response::Done)
                }
                Request::Present => {
                    self.keys += 1;
                    if self.login {
                        Ok(Response::Done)
                    } else {
                        refuse(ErrorCode::LoginNeeded)
                    }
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

    /// The menu asks for the state again and again; only a key says that somebody is there.
    #[test]
    fn the_menu_reports_keys_and_not_its_own_questions() {
        let mut b = fake(DataState::Open);
        round(&mut Script::new(&["<wait>"; 40]), &mut b).unwrap_err();
        assert_eq!(b.keys, 0, "nobody was there");
        round(&mut Script::new(&["<wait>", "<key>", "<wait>"]), &mut b).unwrap_err();
        assert_eq!(b.keys, 1);
        round(&mut Script::new(&["<wait>", "0"]), &mut b).unwrap();
        assert_eq!(b.keys, 2, "a choice is a key too");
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
        round(&mut Script::new(&["9", "0"]), &mut b).unwrap();
        round(&mut Script::new(&["9", "1", "<back>"]), &mut b).unwrap();
        assert!(b.got.is_empty());
        let p = b.password.clone();
        round(&mut Script::new(&["8", "1", p.expose()]), &mut b).unwrap();
        assert_eq!(b.got, ["Restart"]);
        round(&mut Script::new(&["3", "a share"]), &mut b).unwrap();
        assert_eq!(b.got[1..], ["share".to_string()]);
    }

    /// "Yes" and "No" alone are no question, and "OK" alone does not say that a restart is still to come.
    #[test]
    fn a_step_says_before_what_it_does_and_an_update_after_what_is_left() {
        for l in [Lang::Vi, Lang::En] {
            for a in [
                A::Update,
                A::Downgrade,
                A::Previous,
                A::Restart,
                A::PowerOff,
            ] {
                let words = a.before(l);
                assert!(words.last().is_some_and(|w| w.ends_with('?')), "{a:?}");
                assert!(words.len() > 1, "{a:?}");
            }
        }
        let mut b = fake(DataState::Open);
        let p = b.password.clone();
        b.status.update = UpdateState::Ready {
            version: "1.1.0".into(),
        };
        let mut ui = Script::new(&["4", "1", p.expose()]);
        round(&mut ui, &mut b).unwrap();
        assert!(ui.seen[1].contains("The data stays."), "{}", ui.seen[1]);
        let last = ui.seen.last().unwrap();
        for part in ["OK", "1.1.0", "\"Restart\"", "key shares"] {
            assert!(last.contains(part), "{last}");
        }
        // The restart itself needs no such words.
        let mut ui = Script::new(&["8", "1"]);
        round(&mut ui, &mut b).unwrap();
        assert!(!ui.seen.last().unwrap().contains("1.1.0"));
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
