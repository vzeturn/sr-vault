//! Questions of the installer. The network form is shared with the console.
use crate::config::{FirewallConfig, Ipv4, SystemConfig, from_api, to_api};
use crate::disks::{self, Disk};
use crate::secret::{self, SecretText, password};
use crate::setup::{Finish, Plan};
use crate::ui::{Lang, Ui, ask};
use crate::values::{HostName, IfName, TimeZone};
use ipnet::{IpNet, Ipv4Net};
use std::io;
use std::net::{IpAddr, Ipv4Addr};

/// What the wizard has to know about the machine.
pub struct Machine<'a> {
    pub disks: Vec<Disk>,
    pub medium: Option<String>,
    pub cards: Vec<String>,
    pub has_tpm: bool,
    pub empty: &'a dyn Fn(&Disk) -> bool,
    pub zone_exists: &'a dyn Fn(&TimeZone) -> bool,
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(ToString::to_string).collect()
}

fn some_or_none<T: ToString>(v: &[T], l: Lang) -> String {
    if v.is_empty() {
        return l.t("không có", "none").into();
    }
    v.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// A line of the installer in the language of the person. The journal and the serial port keep the English one.
pub fn progress_words(line: &str, l: Lang) -> String {
    if l == Lang::En {
        return line.to_owned();
    }
    if let Some(disk) = line.strip_prefix("disk: erasing ") {
        return format!("Đang xóa ổ đĩa {disk}");
    }
    match line {
        "check: settings and network" => "Đang kiểm tra cấu hình và mạng",
        "check: system image" => "Đang kiểm tra tệp hệ thống",
        "system: writing the image" => "Đang ghi hệ thống",
        "boot: writing the start files" => "Đang ghi phần khởi động",
        "data: making the encrypted partition" => "Đang tạo phân vùng dữ liệu mã hóa",
        "data: binding to the TPM" => "Đang gắn khóa dữ liệu với TPM",
        other => other,
    }
    .to_owned()
}

/// Comma or space separated values.
fn list<T: std::str::FromStr>(text: &str) -> Result<Vec<T>, String> {
    text.split([',', ' ', ';'])
        .filter(|p| !p.is_empty())
        .map(|p| p.parse().map_err(|_| format!("{p}: ?")))
        .collect()
}

/// A subnet, or one address as /32 or /128.
fn networks(text: &str) -> Result<Vec<IpNet>, String> {
    let one = |p: &str| {
        p.parse::<IpNet>()
            .ok()
            .or_else(|| p.parse::<IpAddr>().ok().map(IpNet::from))
            .ok_or_else(|| format!("{p}: ?"))
    };
    text.split([',', ' ', ';'])
        .filter(|p| !p.is_empty())
        .map(one)
        .collect()
}

fn join<T: ToString>(v: &[T]) -> String {
    v.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// None: the person went back.
pub fn network_form(
    ui: &mut dyn Ui,
    l: Lang,
    cards: &[String],
    now: Option<&SystemConfig>,
) -> io::Result<Option<SystemConfig>> {
    macro_rules! want {
        ($e:expr) => {
            match $e? {
                Some(v) => v,
                None => return Ok(None),
            }
        };
    }
    if cards.is_empty() {
        ui.message(
            l.t("Mạng", "Network"),
            &s(&[l.t(
                "! Máy này không có card mạng.",
                "! This machine has no network card.",
            )]),
        )?;
        return Ok(None);
    }
    let old = now.map(|c| to_api(&c.network));
    let had = |f: fn(&sv_types::NetworkSettings) -> String| old.as_ref().map(f).unwrap_or_default();
    let hostname = want!(ask(
        ui,
        l.t("Tên máy", "Host name"),
        &s(&[l.t(
            "Ví dụ: vault hoặc vault.congty.local",
            "For example vault or vault.company.local"
        )]),
        &had(|o| o.hostname.clone()),
        &|t| { HostName::parse(t).map_err(|e| e.to_string()) }
    ));
    let interface = match cards {
        [one] => one.clone(),
        _ => cards[ui.menu(l.t("Card mạng", "Network card"), &mut Vec::new, cards)?].clone(),
    };
    let modes = s(&[
        l.t("Địa chỉ IP cố định", "Static IP address"),
        l.t("DHCP (tự động)", "DHCP (automatic)"),
    ]);
    let dhcp = ui.menu(l.t("Địa chỉ IP", "IP address"), &mut Vec::new, &modes)? == 1;
    let (mut address, mut gateway) = (None, None);
    if !dhcp {
        let a: Ipv4Net = want!(ask(
            ui,
            l.t("Địa chỉ IP", "IP address"),
            &s(&[l.t("Dạng 10.0.0.20/24", "Form 10.0.0.20/24")]),
            &had(|o| o.address.clone().unwrap_or_default()),
            &|t| {
                let net: Ipv4Net = t.parse().map_err(|_| {
                    l.t("phải có dạng 10.0.0.20/24", "must look like 10.0.0.20/24")
                        .to_owned()
                })?;
                try_address(net, None)?;
                Ok(net)
            }
        ));
        let gw: Option<Ipv4Addr> = want!(ask(
            ui,
            "Gateway",
            &s(&[l.t("Để trống nếu không có.", "Leave empty when there is none.")]),
            &had(|o| o.gateway.clone().unwrap_or_default()),
            &|t| {
                if t.is_empty() || t == "-" {
                    return Ok(None);
                }
                let g: Ipv4Addr = t.parse().map_err(|_| {
                    l.t("không phải địa chỉ IPv4", "is not an IPv4 address")
                        .to_owned()
                })?;
                try_address(a, Some(g))?;
                Ok(Some(g))
            }
        ));
        (address, gateway) = (Some(a.to_string()), gw.map(|g| g.to_string()));
    }
    let vlan = want!(ask(
        ui,
        "VLAN",
        &s(&[l.t(
            "Số từ 1 đến 4094; 0 là không dùng.",
            "A number from 1 to 4094; 0 means none."
        )]),
        &had(|o| o.vlan.unwrap_or(0).to_string()).replace(' ', ""),
        &|t| {
            match if t.is_empty() {
                Ok(0)
            } else {
                t.parse::<u16>()
            } {
                Ok(0) => Ok(None),
                Ok(v) if v <= 4094 => Ok(Some(v)),
                _ => Err("1-4094".to_owned()),
            }
        }
    ));
    let hint = s(&[l.t(
        "Địa chỉ IP, cách nhau bằng dấu phẩy. Gõ - nếu không có.",
        "IP addresses, separated by commas. Type - for none.",
    )]);
    let ips = |t: &str| list::<IpAddr>(if t == "-" { "" } else { t });
    let dns = want!(ask(
        ui,
        l.t("Máy chủ DNS", "DNS servers"),
        &hint,
        &had(|o| o.dns.join(", ")),
        &ips
    ));
    let ntp = want!(ask(
        ui,
        l.t("Máy chủ giờ (NTP)", "Time servers (NTP)"),
        &hint,
        &had(|o| o.ntp.join(", ")),
        &ips
    ));
    let api = sv_types::NetworkSettings {
        interface,
        hostname: hostname.to_string(),
        dhcp,
        address,
        gateway,
        dns: dns.iter().map(ToString::to_string).collect(),
        search_domains: old.map(|o| o.search_domains).unwrap_or_default(),
        ntp: ntp.iter().map(ToString::to_string).collect(),
        vlan,
    };
    let checked = from_api(&api, now.map(|c| &c.network)).and_then(|network| {
        let c = SystemConfig {
            network,
            firewall: now.map(|c| c.firewall.clone()).unwrap_or_default(),
            timezone: match now {
                Some(c) => c.timezone.clone(),
                None => TimeZone::parse("Asia/Ho_Chi_Minh")?,
            },
        };
        c.check().map(|()| c)
    });
    match checked {
        Ok(c) => Ok(Some(c)),
        Err(e) => {
            ui.message(l.t("Mạng", "Network"), &[format!("! {e}")])?;
            Ok(None)
        }
    }
}

/// The rules of the settings themselves, for one address.
fn try_address(address: Ipv4Net, gateway: Option<Ipv4Addr>) -> Result<(), String> {
    let field = |e: crate::values::Invalid| e.to_string();
    crate::config::NetConfig {
        interface: IfName::parse("eth0").map_err(field)?,
        hostname: HostName::parse("x").map_err(field)?,
        ipv4: Ipv4::Static { address, gateway },
        ipv6: None,
        dns: vec![],
        search_domains: vec![],
        ntp: vec![],
        vlan: None,
    }
    .check()
    .map_err(field)
}

pub fn clients_form(
    ui: &mut dyn Ui,
    l: Lang,
    now: &FirewallConfig,
) -> io::Result<Option<FirewallConfig>> {
    let hint = s(&[
        l.t(
            "Các mạng con được phép kết nối, ví dụ 10.0.0.0/8, 192.168.1.0/24.",
            "Subnets that may connect, for example 10.0.0.0/8, 192.168.1.0/24.",
        ),
        l.t(
            "Gõ - để cho phép mọi địa chỉ.",
            "Type - to allow every address.",
        ),
    ]);
    let clients = ask(
        ui,
        l.t("Mạng được phép", "Allowed networks"),
        &hint,
        &join(&now.clients),
        &|t| {
            let clients = networks(if t == "-" { "" } else { t })?;
            let f = FirewallConfig {
                clients,
                admins: vec![],
                ..now.clone()
            };
            f.check().map_err(|e| e.to_string())?;
            Ok(f)
        },
    )?;
    Ok(clients)
}

/// New password, typed twice.
pub fn password_form(ui: &mut dyn Ui, l: Lang) -> io::Result<Option<SecretText>> {
    let title = l.t("Mật khẩu màn hình console", "Console password");
    let base = s(&[l.t(
        "Ít nhất 12 ký tự. Cần cho mọi thao tác tại console.",
        "At least 12 characters. Needed for every action at the console.",
    )]);
    let mut hint = base.clone();
    loop {
        let Some(a) = ui.input(title, &hint, "", true)?.map(SecretText::new) else {
            return Ok(None);
        };
        hint = base.clone();
        if let Err(e) = password::check_rules(a.expose()) {
            hint.push(format!("! {e}"));
            continue;
        }
        let Some(b) = ui
            .input(
                title,
                &s(&[l.t("Gõ lại mật khẩu.", "Type it again.")]),
                "",
                true,
            )?
            .map(SecretText::new)
        else {
            return Ok(None);
        };
        if a == b {
            return Ok(Some(a));
        }
        hint.push(
            l.t(
                "! Hai lần gõ khác nhau.",
                "! The two entries are different.",
            )
            .into(),
        );
    }
}

/// None: start again.
pub fn plan(ui: &mut dyn Ui, l: Lang, m: &Machine<'_>) -> io::Result<Option<Plan>> {
    macro_rules! want {
        ($e:expr) => {
            match $e? {
                Some(v) => v,
                None => return Ok(None),
            }
        };
    }
    let good: Vec<&Disk> = m
        .disks
        .iter()
        .filter(|d| disks::usable(d, m.medium.as_deref()).is_ok())
        .collect();
    if good.is_empty() {
        ui.message(
            l.t("Ổ đĩa", "Disk"),
            &s(&[l.t(
                "! Không có ổ đĩa nào dùng được (cần ít nhất 12 GiB).",
                "! There is no usable disk (at least 12 GiB are needed).",
            )]),
        )?;
        return Ok(None);
    }
    let names: Vec<String> = good.iter().map(|d| d.describe()).collect();
    let d = good[ui
        .menu(
            l.t("Cài vào ổ đĩa nào?", "Install on which disk?"),
            &mut Vec::new,
            &names,
        )?
        .min(good.len() - 1)];
    let state = if (m.empty)(d) {
        l.t("Ổ đĩa này đang trống.", "This disk is empty.")
    } else {
        l.t(
            "! Ổ đĩa này ĐANG CÓ DỮ LIỆU. Tất cả sẽ mất.",
            "! This disk HAS DATA on it. All of it will be lost.",
        )
    };
    let typed = want!(ui.input(
        l.t("Xác nhận xóa ổ đĩa", "Confirm erasing"),
        &[
            d.describe(),
            state.into(),
            format!(
                "{} {}",
                l.t(
                    "Gõ tên ổ đĩa để đồng ý xóa:",
                    "Type the name of the disk to agree:"
                ),
                d.name
            )
        ],
        "",
        false
    ));
    if typed.trim() != d.name {
        ui.message(
            l.t("Ổ đĩa", "Disk"),
            &s(&[l.t(
                "Tên không khớp. Chưa có gì bị xóa.",
                "The name does not match. Nothing was erased.",
            )]),
        )?;
        return Ok(None);
    }
    let mut config = want!(network_form(ui, l, &m.cards, None));
    config.timezone = want!(ask(
        ui,
        l.t("Múi giờ", "Time zone"),
        &s(&["Asia/Ho_Chi_Minh, UTC, Europe/Berlin ..."]),
        "Asia/Ho_Chi_Minh",
        &|t| {
            let z = TimeZone::parse(t).map_err(|e| e.to_string())?;
            if (m.zone_exists)(&z) {
                Ok(z)
            } else {
                Err(l
                    .t("không có múi giờ này", "there is no such time zone")
                    .into())
            }
        }
    ));
    config.firewall = want!(clients_form(ui, l, &config.firewall));
    let pass = want!(password_form(ui, l));
    let yes_no = s(&[l.t("Không", "No"), l.t("Có", "Yes")]);
    let serial_console = ui.menu(
        l.t(
            "Bật console trên cổng serial COM1?",
            "Console on serial port COM1 too?",
        ),
        &mut || {
            vec![
                l.t(
                    "Chỉ cần khi máy không có màn hình. Không chắc thì chọn \"Không\".",
                    "Only for a machine without a screen. If in doubt, choose \"No\".",
                )
                .into(),
            ]
        },
        &yes_no,
    )? == 1;
    let mut recovery_key = None;
    if m.has_tpm {
        let key = secret::code(8)?;
        let last = key
            .expose()
            .rsplit('-')
            .next()
            .unwrap_or_default()
            .to_owned();
        want!(ask(
            ui,
            l.t("Khóa khôi phục", "Recovery key"),
            &[
                l.t("Máy có TPM: phân vùng dữ liệu được gắn với TPM.", "This machine has a TPM: the data partition is bound to it.").into(),
                l.t("! Khóa chỉ hiện một lần. Hãy chép lại và cất an toàn. Mất khóa và TPM đổi là mất dữ liệu.", "! Shown only once. Write this key down and keep it safe. If it is lost and the TPM changes, the data is lost.").into(),
                key.expose().to_owned(),
                l.t("Gõ 4 ký tự cuối của khóa:", "Type the last 4 characters of the key:").into(),
            ],
            "",
            &|t| if secret::normal_code(t).expose() == last { Ok(()) } else { Err(l.t("không đúng", "is not right").into()) }
        ));
        recovery_key = Some(key);
    } else {
        ui.message("TPM", &s(&[l.t(
            "! Máy không có TPM 2.0 dùng được (cần khởi động UEFI). Khóa của phân vùng dữ liệu nằm trên cùng ổ đĩa: ai chép hoặc sửa được ổ đĩa thì mở được phân vùng. Các bí mật bên trong vẫn được két bảo vệ bằng lớp niêm phong riêng.",
            "! There is no TPM 2.0 that can be used (it needs a UEFI start). The key of the data partition lies on the same disk: whoever can copy or change the disk can open the partition. The secrets in it stay protected by the seal of the vault.",
        )]))?;
    }
    let n = to_api(&config.network);
    let summary = vec![
        format!("{}: {}", l.t("Ổ đĩa sẽ XÓA", "Disk to ERASE"), d.describe()),
        format!(
            "{}: {}  ({})",
            l.t("Tên máy", "Host name"),
            n.hostname,
            n.interface
        ),
        format!(
            "IP: {}  gateway: {}",
            n.address.as_deref().unwrap_or("DHCP"),
            n.gateway.as_deref().unwrap_or("-")
        ),
        format!(
            "DNS: {}  NTP: {}  VLAN: {}",
            some_or_none(&n.dns, l),
            some_or_none(&n.ntp, l),
            n.vlan.unwrap_or(0)
        ),
        format!("{}: {}", l.t("Múi giờ", "Time zone"), config.timezone),
        format!(
            "{}: {}",
            l.t("Mạng được phép", "Allowed networks"),
            if config.firewall.clients.is_empty() {
                l.t("tất cả", "all").into()
            } else {
                join(&config.firewall.clients)
            }
        ),
        format!(
            "TPM: {}",
            if recovery_key.is_some() {
                l.t("có", "yes")
            } else {
                l.t("không", "no")
            }
        ),
    ];
    let go = s(&[
        l.t("Làm lại từ đầu", "Start again"),
        l.t("XÓA ổ đĩa và cài đặt", "ERASE the disk and install"),
    ]);
    if ui.menu(l.t("Tóm tắt", "Summary"), &mut || summary.clone(), &go)? != 1 {
        return Ok(None);
    }
    Ok(Some(Plan {
        language: l,
        disk: d.clone(),
        password_hash: password::hash(pass.expose())?,
        serial_console,
        config,
        recovery_key,
        finish: Finish::Reboot,
        source: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disks::tests::disk;
    use crate::ui::testing::Script;

    fn run(answers: &[&str], has_tpm: bool) -> (io::Result<Option<Plan>>, Script) {
        let mut ui = Script::new(answers);
        let m = Machine {
            disks: vec![
                disk("sda", "S1"),
                Disk {
                    bytes: 1,
                    ..disk("sdb", "S2")
                },
            ],
            medium: None,
            cards: vec!["eth0".into()],
            has_tpm,
            empty: &|_| false,
            zone_exists: &|z| z.as_str() != "Asia/Nowhere",
        };
        let r = plan(&mut ui, Lang::En, &m);
        (r, ui)
    }

    #[test]
    fn whole_way_with_wrong_answers_in_between() {
        let p = secret::code(4).unwrap();
        let p = p.expose();
        let (r, ui) = run(
            &[
                "0",
                "sda",
                "a b",
                "vault",
                "0",
                "10.0.0.255/24",
                "10.0.0.20/24",
                "10.1.0.1",
                "10.0.0.1",
                "0",
                "x",
                "10.0.0.2, 10.0.0.3",
                "-",
                "Asia/Nowhere",
                "UTC",
                "10.0.0.0/33",
                "10.0.0.0/8 192.168.1.7",
                "short",
                p,
                "different-text",
                p,
                p,
                "0",
                "1",
            ],
            false,
        );
        let plan = r.unwrap().unwrap();
        assert!(ui.answers.is_empty());
        assert_eq!(plan.disk.name, "sda");
        assert_eq!(plan.config.network.dns.len(), 2);
        assert_eq!(
            join(&plan.config.firewall.clients),
            "10.0.0.0/8, 192.168.1.7/32"
        );
        assert_eq!(plan.config.timezone.as_str(), "UTC");
        assert!(
            password::verify(p, &plan.password_hash)
                && !plan.serial_console
                && plan.recovery_key.is_none()
        );
        assert!(ui.seen.iter().any(|x| x.contains("HAS DATA")));
        assert!(
            ui.seen[0].contains("/dev/sda") && !ui.seen[0].contains("/dev/sdb"),
            "too small disk is not offered"
        );
        assert!(ui.seen.iter().any(|x| x.starts_with("TPM|!")));
    }

    /// Every line that the installer writes has its Vietnamese words; a warning ("! ...") stays as it is.
    #[test]
    fn the_progress_is_read_in_the_language_of_the_person() {
        let source = include_str!("install.rs");
        let lines: Vec<&str> = source
            .split("(self.progress)(")
            .skip(1)
            .filter_map(|rest| rest.split('"').nth(1))
            .filter(|line| !line.starts_with('!'))
            .collect();
        assert!(lines.len() >= 6, "{lines:?}");
        for line in lines {
            assert_ne!(progress_words(line, Lang::Vi), line);
            assert_eq!(progress_words(line, Lang::En), line);
        }
        assert_eq!(
            progress_words("disk: erasing /dev/sda", Lang::Vi),
            "Đang xóa ổ đĩa /dev/sda"
        );
        assert_eq!(some_or_none::<u8>(&[], Lang::Vi), "không có");
        assert_eq!(some_or_none(&[1, 2], Lang::En), "1, 2");
    }

    #[test]
    fn wrong_disk_name_or_back_starts_nothing() {
        for a in ["sdb", "", "SDA", "/dev/sda", "<back>"] {
            assert!(run(&["0", a], false).0.unwrap().is_none(), "{a}");
        }
        assert!(
            run(&["0", "sda", "vault", "0", "<back>"], false)
                .0
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn tpm_needs_the_recovery_key_read_back() {
        let p = secret::code(4).unwrap();
        let (r, ui) = run(
            &[
                "0",
                "sda",
                "vault",
                "1",
                "0",
                "-",
                "-",
                "UTC",
                "-",
                p.expose(),
                p.expose(),
                "1",
                "0000-no",
            ],
            true,
        );
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        assert!(ui.seen.last().unwrap().contains("is not right"));
    }
}
