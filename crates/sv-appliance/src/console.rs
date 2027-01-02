//! Console of the installed machine (tty1, and the serial port when it was switched on). It never gives a shell.
use crate::client::{Client, ClientError};
use crate::proto::{DataState, ErrorCode, Request, Response, Status, UpdateSource, UpdateState};
use crate::secret::SecretText;
use crate::ui::{Lang, Ui};
use crate::{https, owner_reset, recover, refused, wizard};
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
        Err(e) => return vec![format!("! {}", refused::words(l, &e.to_string()))],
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
        UpdateState::Failed { message } => Some(format!(
            "! {}: {}",
            l.t("thất bại", "failed"),
            refused::words(l, message)
        )),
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
            Err(e) => return Ok(Some(Err(refused::words(l, &e.to_string())))),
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
            hint.push(format!("! {}", refused::words(l, &e.to_string())));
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
            let words = match a {
                A::Update | A::Downgrade => {
                    update_words(status(b).ok().map(|s| s.update).as_ref(), l)
                }
                A::Previous => previous_words(l),
                _ => vec!["OK".to_owned()],
            };
            ui.message(&name, &words)
        }
        Some(Err(e)) => ui.message(&name, &[format!("! {e}")]),
    }
}

/// After "Update": the helper answers before it has looked at the file, so only the state says what is true. Where it says
/// nothing yet, the file can still be refused.
fn update_words(update: Option<&UpdateState>, l: Lang) -> Vec<String> {
    let wait = |first: String| {
        vec![
            first,
            l.t(
                "Việc này mất vài phút. CHƯA khởi động lại.",
                "This takes some minutes. Do NOT restart yet.",
            )
            .into(),
            l.t(
                "Đợi dòng \"sẵn sàng, cần khởi động lại\" ở màn hình chính, rồi chọn \"Khởi động lại\".",
                "Wait for the line \"ready, restart needed\" on the main screen, then choose \"Restart\".",
            )
            .into(),
            l.t(
                "Nếu tệp bị từ chối, lý do hiện ở dòng đó.",
                "If the file is refused, that line says why.",
            )
            .into(),
        ]
    };
    let mut o = match update {
        Some(UpdateState::Writing { version }) => {
            return wait(format!(
                "{} {version}.",
                l.t("Đang ghi vào ổ đĩa bản", "Writing to the disk: version")
            ));
        }
        Some(UpdateState::Failed { message }) => {
            return vec![format!(
                "! {}: {}",
                l.t("Không cập nhật được", "The update failed"),
                refused::words(l, message)
            )];
        }
        Some(UpdateState::Ready { version }) => vec![format!(
            "{} {version}.",
            l.t(
                "Đã kiểm tra và ghi xong bản",
                "Checked and written: version"
            )
        )],
        _ => {
            return wait(
                l.t(
                    "Đang kiểm tra tệp cập nhật.",
                    "The update file is being checked.",
                )
                .into(),
            );
        }
    };
    o.push(
        l.t(
            "Chọn \"Khởi động lại\" ở menu để dùng bản này.",
            "Choose \"Restart\" in the menu to use it.",
        )
        .into(),
    );
    o.push(then_open(l));
    o
}

/// The machine restarts by itself into the version before.
fn previous_words(l: Lang) -> Vec<String> {
    vec![
        l.t(
            "OK. Máy tự khởi động lại ngay bằng phiên bản trước.",
            "OK. The machine restarts now with the version before.",
        )
        .into(),
        then_open(l),
    ]
}

fn then_open(l: Lang) -> String {
    l.t(
        "Sau đó mở kho bằng các mảnh khóa, nếu kho không tự mở.",
        "Then open the vault with the key shares, unless it opens by itself.",
    )
    .into()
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
#[path = "console_tests.rs"]
pub(crate) mod console_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_update_that_is_written_asks_for_a_restart() {
        let version = "1.0".to_owned();
        let now = update_words(
            Some(&UpdateState::Writing {
                version: version.clone(),
            }),
            Lang::En,
        );
        assert!(now[0].contains("Writing") && now[1].contains("Do NOT restart"));
        for state in [None, Some(&UpdateState::None)] {
            let now = update_words(state, Lang::En);
            assert!(now[0].contains("being checked") && now[1].contains("Do NOT restart"));
        }
        let done = update_words(Some(&UpdateState::Ready { version }), Lang::En);
        assert!(done[0].contains("Checked and written") && done[1].contains("Restart"));
    }
}
