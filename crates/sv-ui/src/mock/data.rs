//! Made-up data. No name, address or value here belongs to a real system.
use super::extra::{audit, network, settings};
use super::second::Second;
use serde_json::Value;
use std::collections::BTreeMap;
use sv_types::admin::BackupInfo;
use sv_types::*;

pub const MINUTE: i64 = 60_000;
pub const HOUR: i64 = 60 * MINUTE;
pub const DAY: i64 = 24 * HOUR;

pub struct Store {
    pub scene: String,
    pub initialised: bool,
    pub sealed: bool,
    pub shares_given: u8,
    pub me: Option<Me>,
    pub secrets: Vec<SecretMeta>,
    pub rotations: BTreeMap<Id, RotationConfig>,
    pub machines: Vec<Machine>,
    pub targets: Vec<RotationTarget>,
    pub approvals: Vec<Approval>,
    pub grants: Vec<Grant>,
    pub accounts: Vec<LocalAccount>,
    pub audit: Vec<AuditRecord>,
    pub backups: Vec<BackupInfo>,
    pub brand: Brand,
    pub second: Second,
    /// A backup file waits to replace the vault: how many shares were given for it.
    pub restore: Option<u8>,
    pub keys: Vec<MicrosoftKeyInfo>,
    pub links: Vec<MicrosoftLinkInfo>,
    /// A first Microsoft sign-in is under way: may it count without an administrator?
    pub linking: Option<bool>,
    pub run: Option<ReadinessRun>,
    pub settings: BTreeMap<String, Value>,
    pub network: NetworkState,
    pub tls: TlsInfo,
    pub address: VaultAddress,
    pub update: UpdateInfo,
    /// Shared state of the number source.
    pub seed: u64,
}

pub fn tags(list: &[(&str, &str)]) -> BTreeMap<String, String> {
    list.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}
pub fn list(items: &[&str]) -> Vec<String> {
    items.iter().map(|x| (*x).to_owned()).collect()
}

use Capability::{List, Manage, Reveal, Rotate, Use, Write};
use SecretKind as K;
use Sensitivity as S;

/// name, kind, level, description, fields, days since the change, days until it ends, reason, approval
type Row = (
    &'static str,
    K,
    S,
    &'static str,
    &'static [&'static str],
    i64,
    Option<i64>,
    bool,
    bool,
);
const SECRETS: &[Row] = &[
    (
        "erp/prod/sql-app",
        K::Login,
        S::High,
        "Tài khoản SQL của ứng dụng ERP",
        &["username", "password"],
        4,
        None,
        true,
        false,
    ),
    (
        "erp/prod/sql-sa",
        K::Login,
        S::Critical,
        "Quản trị SQL Server của ERP. Chỉ dùng khi có sự cố.",
        &["username", "password"],
        12,
        None,
        true,
        true,
    ),
    (
        "erp/prod/connection",
        K::ConnectionString,
        S::High,
        "Chuỗi kết nối cho dịch vụ nền",
        &["connection_string"],
        4,
        None,
        true,
        false,
    ),
    (
        "erp/test/sql-app",
        K::Login,
        S::Normal,
        "Tài khoản SQL của môi trường thử",
        &["username", "password"],
        31,
        None,
        false,
        false,
    ),
    (
        "erp/test/api-hoa-don",
        K::ApiKey,
        S::Normal,
        "Khóa API hóa đơn điện tử, môi trường thử",
        &["api_key"],
        77,
        Some(18),
        false,
        false,
    ),
    (
        "ha-tang/ad/svc-backup",
        K::ServiceAccount,
        S::High,
        "Tài khoản dịch vụ sao lưu",
        &["username", "password", "domain"],
        9,
        None,
        true,
        false,
    ),
    (
        "ha-tang/ad/svc-monitor",
        K::ServiceAccount,
        S::Normal,
        "Tài khoản dịch vụ giám sát",
        &["username", "password", "domain"],
        26,
        None,
        false,
        false,
    ),
    (
        "ha-tang/linux/web-01-root",
        K::Login,
        S::Critical,
        "Tài khoản root của máy web-01",
        &["username", "password"],
        2,
        None,
        true,
        false,
    ),
    (
        "ha-tang/linux/deploy-key",
        K::SshKey,
        S::High,
        "Khóa SSH dùng để triển khai",
        &["private_key", "public_key", "passphrase"],
        140,
        None,
        true,
        false,
    ),
    (
        "ha-tang/mang/core-switch",
        K::Login,
        S::High,
        "Thiết bị chuyển mạch lõi, tầng 3",
        &["username", "password", "enable"],
        210,
        None,
        true,
        false,
    ),
    (
        "ha-tang/mang/wifi-khach",
        K::KeyValue,
        S::Normal,
        "Mạng Wi-Fi cho khách, đổi mỗi quý",
        &["ssid", "password"],
        45,
        Some(6),
        false,
        false,
    ),
    (
        "kho-du-lieu/pg-bao-cao",
        K::Login,
        S::Normal,
        "PostgreSQL chỉ đọc cho báo cáo",
        &["username", "password", "host"],
        15,
        None,
        false,
        false,
    ),
    (
        "kho-du-lieu/pg-etl",
        K::Login,
        S::High,
        "PostgreSQL cho luồng nạp dữ liệu",
        &["username", "password"],
        1,
        None,
        true,
        false,
    ),
    (
        "web/chung-chi/cong-thong-tin",
        K::Certificate,
        S::High,
        "Chứng chỉ của cổng thông tin nội bộ",
        &["certificate", "private_key"],
        330,
        Some(12),
        true,
        false,
    ),
    (
        "web/thanh-toan/webhook",
        K::ApiKey,
        S::High,
        "Khóa ký thông báo thanh toán",
        &["key_id", "signing_key"],
        63,
        None,
        true,
        false,
    ),
    (
        "web/<img src=x onerror=alert(1)>",
        K::Note,
        S::Normal,
        "<script>alert(1)</script> chỉ là chữ",
        &["note"],
        5,
        None,
        false,
        false,
    ),
];

pub const PEOPLE: [(&str, &str); 4] = [
    ("minh.anh", "Nguyễn Minh Anh"),
    ("quoc.bao", "Trần Quốc Bảo"),
    ("thu.ha", "Lê Thu Hà"),
    ("duc.long", "Phạm Đức Long"),
];

impl Store {
    pub fn new(scene: &str, now: i64) -> Store {
        let empty = scene == "empty";
        let mut s = Store {
            scene: scene.to_owned(),
            initialised: !matches!(scene, "setup" | "restoringnew"),
            sealed: matches!(scene, "sealed" | "setup" | "restoringnew"),
            shares_given: u8::from(scene == "sealed"),
            me: None,
            secrets: if empty {
                vec![]
            } else {
                SECRETS
                    .iter()
                    .enumerate()
                    .map(|(i, r)| secret(i, r, now))
                    .collect()
            },
            rotations: BTreeMap::new(),
            machines: if empty { vec![] } else { machines(now) },
            targets: if empty { vec![] } else { targets() },
            approvals: if empty { vec![] } else { approvals(now) },
            grants: if empty { vec![] } else { grants(now) },
            accounts: if empty { vec![] } else { accounts(now) },
            audit: if empty { vec![] } else { audit(now) },
            backups: if empty { vec![] } else { backups(now) },
            brand: Brand::default(),
            second: Second::default(),
            restore: matches!(scene, "restoring" | "restoringnew").then_some(1),
            settings: settings(
                now,
                !matches!(scene, "msoff" | "mstested" | "msfail" | "msnoway"),
            ),
            network: NetworkState {
                current: network(),
                pending: None,
            },
            address: VaultAddress {
                url: "https://vault.corp.example".into(),
                names: vec![],
            },
            tls: TlsInfo {
                subject: "CN=vault.corp.example".into(),
                issuer: "CN=SR Vault Internal CA".into(),
                names: list(&["vault.corp.example", "10.0.0.20"]),
                not_after: now + 23 * DAY,
                fingerprint_sha256: hash(77),
                self_issued: true,
            },
            update: UpdateInfo {
                current_version: "0.1.0".into(),
                current_slot: "A".into(),
                previous_version: Some("0.0.9".into()),
                staged_version: None,
            },
            seed: now.unsigned_abs() | 1,
            keys: if empty {
                vec![]
            } else {
                super::auth::keys(now)
            },
            links: if empty {
                vec![]
            } else {
                super::auth::links(now)
            },
            linking: None,
            run: None,
        };
        for (name, target, driver) in ROTATED {
            if let Some(m) = s.secrets.iter().find(|m| m.name == *name) {
                s.rotations.insert(
                    m.id.clone(),
                    RotationConfig {
                        driver: *driver,
                        strategy: if *target == "t-1" {
                            RotationStrategy::AlternatingUsers
                        } else {
                            RotationStrategy::SingleUser
                        },
                        target_id: (*target).into(),
                        interval_days: 30,
                        window: Some((2, 3)),
                        password_length: 32,
                        after_reveal: true,
                    },
                );
            }
        }
        s.second = Second::new(empty, &s.secrets, now);
        if !super::setup::signed_out(scene) {
            s.sign_in(now, scene == "noperm");
        }
        s.setup_scene();
        s
    }

    pub fn sign_in(&mut self, now: i64, small: bool) {
        self.me = Some(Me {
            id: "u-1".into(),
            display: PEOPLE[0].1.into(),
            method: AuthMethod::Saml,
            roles: vec![if small {
                SystemRole::Auditor
            } else {
                SystemRole::Owner
            }],
            groups: list(&["IT-Admins"]),
            csrf: format!("{:016x}", self.number()),
            expires_at: now + 10 * MINUTE,
            step_up_until: None,
            enrol_until: None,
            wrong_codes: 0,
        });
    }

    /// Not for real keys: only fills made-up fields.
    pub fn number(&mut self) -> u64 {
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        self.seed
    }

    pub fn made_up(&mut self, len: usize) -> String {
        const LETTERS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789-_+=";
        (0..len)
            .map(|_| char::from(LETTERS[(self.number() >> 20) as usize % LETTERS.len()]))
            .collect()
    }
}

pub fn hash(n: u64) -> String {
    (1..5u64)
        .map(|i| {
            format!(
                "{:016x}",
                (n + 1)
                    .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    .wrapping_mul(i * 2 + 1)
                    .rotate_left(23)
            )
        })
        .collect()
}

const ROTATED: &[(&str, &str, RotationDriver)] = &[
    ("erp/prod/sql-app", "t-1", RotationDriver::Mssql),
    (
        "ha-tang/ad/svc-backup",
        "t-3",
        RotationDriver::ActiveDirectory,
    ),
    ("ha-tang/linux/web-01-root", "t-4", RotationDriver::Linux),
    ("kho-du-lieu/pg-etl", "t-2", RotationDriver::Postgres),
    ("kho-du-lieu/pg-bao-cao", "t-2", RotationDriver::Postgres),
];

fn secret(i: usize, r: &Row, now: i64) -> SecretMeta {
    let (
        name,
        kind,
        sensitivity,
        description,
        fields,
        changed,
        ends,
        require_reason,
        require_approval,
    ) = *r;
    let rotation = ROTATED
        .iter()
        .find(|(n, ..)| *n == name)
        .map(|(_, _, driver)| {
            let failed = name == "ha-tang/ad/svc-backup";
            RotationSummary {
                driver: *driver,
                state: if failed {
                    RotationState::Failed
                } else {
                    RotationState::Finished
                },
                last_success: Some(now - changed * DAY - 5 * HOUR),
                next_run: Some(
                    now + if failed {
                        40 * MINUTE
                    } else {
                        (30 - changed) * DAY
                    },
                ),
                last_error: failed
                    .then(|| "0000052D: password does not meet the policy of the domain".into()),
            }
        });
    SecretMeta {
        id: format!("s-{}", i + 1),
        name: name.into(),
        kind,
        sensitivity,
        description: description.into(),
        fields: list(fields),
        tags: tags(&[
            ("nhom", name.split('/').next().unwrap_or_default()),
            (
                "moi-truong",
                if name.contains("test") {
                    "thu"
                } else {
                    "chinh"
                },
            ),
        ]),
        current_version: 3,
        created_at: now - (changed + 200) * DAY,
        updated_at: now - changed * DAY - 3 * HOUR,
        expires_at: ends.map(|d| now + d * DAY),
        deleted_at: None,
        require_reason,
        require_approval,
        rotation,
        // Its values stay hidden, but it may be changed: a change of it waits for approval.
        allowed: if name == "web/thanh-toan/webhook" {
            vec![List, Write]
        } else {
            vec![List, Reveal, Use, Write, Rotate, Manage]
        },
    }
}

fn machines(now: i64) -> Vec<Machine> {
    let one = |id: &str,
               name: &str,
               cidrs: &[&str],
               cert: bool,
               key: bool,
               on: bool,
               used: Option<i64>| Machine {
        id: id.into(),
        name: name.into(),
        allowed_cidrs: list(cidrs),
        cert_fingerprints: if cert {
            vec![hash(id.len() as u64)]
        } else {
            vec![]
        },
        access_key_id: key.then(|| format!("SRV{}", hash(name.len() as u64)[..13].to_uppercase())),
        token_ttl_secs: 900,
        enabled: on,
        last_used: used.map(|m| now - m * MINUTE),
    };
    vec![
        one(
            "m-1",
            "erp-web-01",
            &["10.0.4.11"],
            false,
            true,
            true,
            Some(2),
        ),
        one(
            "m-2",
            "erp-web-02",
            &["10.0.4.12"],
            false,
            true,
            true,
            Some(3),
        ),
        one(
            "m-3",
            "erp-worker",
            &["10.0.4.0/28"],
            true,
            false,
            true,
            Some(18),
        ),
        one(
            "m-4",
            "bao-cao-python",
            &["10.0.7.0/24", "10.0.8.15"],
            false,
            true,
            true,
            Some(410),
        ),
        one("m-5", "ci-runner", &[], false, true, true, Some(1500)),
        one(
            "m-6",
            "cong-thong-tin-cu",
            &["10.0.9.3"],
            false,
            true,
            false,
            None,
        ),
    ]
}

fn targets() -> Vec<RotationTarget> {
    let one = |id: &str,
               name: &str,
               driver,
               host: &str,
               port,
               options: &[(&str, &str)],
               admin: Option<&str>| RotationTarget {
        id: id.into(),
        name: name.into(),
        driver,
        host: host.into(),
        port,
        options: tags(options),
        admin_secret_id: admin.map(Into::into),
    };
    vec![
        one(
            "t-1",
            "SQL Server ERP",
            RotationDriver::Mssql,
            "sql-erp.corp.example",
            1433,
            &[("instance", "PROD")],
            Some("s-2"),
        ),
        one(
            "t-2",
            "PostgreSQL báo cáo",
            RotationDriver::Postgres,
            "pg01.corp.example",
            5432,
            &[],
            None,
        ),
        one(
            "t-3",
            "Active Directory",
            RotationDriver::ActiveDirectory,
            "dc01.corp.example",
            636,
            &[("ou", "Dich vu")],
            Some("s-6"),
        ),
        one(
            "t-4",
            "Máy web Linux",
            RotationDriver::Linux,
            "web-01.corp.example",
            22,
            &[],
            None,
        ),
    ]
}

fn approvals(now: i64) -> Vec<Approval> {
    let one = |id: &str,
               who: usize,
               reason: &str,
               state,
               ago: i64,
               until: Option<i64>,
               by: Option<usize>| Approval {
        id: id.into(),
        secret_id: "s-2".into(),
        secret_name: "erp/prod/sql-sa".into(),
        requester: PEOPLE[who].1.into(),
        reason: reason.into(),
        state,
        created_at: now - ago * MINUTE,
        release_until: until.map(|m| now + m * MINUTE),
        decided_by: by.map(|b| PEOPLE[b].1.into()),
        change: None,
    };
    vec![
        one(
            "a-1",
            1,
            "Khôi phục cơ sở dữ liệu ERP sau sự cố mất điện, phiếu INC-1042",
            ApprovalState::Waiting,
            6,
            None,
            None,
        ),
        one(
            "a-2",
            0,
            "Kiểm tra quyền trước đợt nâng cấp SQL Server",
            ApprovalState::Waiting,
            25,
            None,
            None,
        ),
        one(
            "a-3",
            2,
            "Đối chiếu số liệu cuối tháng với kế toán",
            ApprovalState::Approved,
            95,
            Some(20),
            Some(3),
        ),
        one(
            "a-4",
            3,
            "Muốn xem thử",
            ApprovalState::Refused,
            1500,
            None,
            Some(2),
        ),
        one(
            "a-5",
            1,
            "Sao chép cấu hình sang máy thử",
            ApprovalState::Expired,
            4000,
            None,
            None,
        ),
    ]
}

fn grants(now: i64) -> Vec<Grant> {
    let one = |id: &str,
               kind,
               subject: &str,
               shown: &str,
               folder: &str,
               caps: &[Capability],
               role,
               ends: Option<i64>| Grant {
        id: id.into(),
        subject_kind: kind,
        subject: subject.into(),
        subject_display: shown.into(),
        folder: folder.into(),
        capabilities: caps.to_vec(),
        system_role: role,
        expires_at: ends.map(|d| now + d * DAY),
    };
    vec![
        one(
            "g-1",
            SubjectKind::SamlGroup,
            "Vault.Admin",
            "IT-Admins",
            "",
            &[],
            Some(SystemRole::Admin),
            None,
        ),
        one(
            "g-2",
            SubjectKind::SamlGroup,
            "Vault.Audit",
            "Kiểm soát nội bộ",
            "",
            &[],
            Some(SystemRole::Auditor),
            None,
        ),
        one(
            "g-3",
            SubjectKind::LdapGroup,
            "CN=ERP Dev,OU=Groups,DC=corp,DC=example",
            "Nhóm phát triển ERP",
            "erp/test",
            &[List, Reveal, Write],
            None,
            None,
        ),
        one(
            "g-4",
            SubjectKind::LdapGroup,
            "CN=ERP Ops,OU=Groups,DC=corp,DC=example",
            "Nhóm vận hành ERP",
            "erp",
            &[List, Reveal, Rotate],
            None,
            None,
        ),
        one(
            "g-5",
            SubjectKind::Machine,
            "m-1",
            "erp-web-01",
            "erp/prod",
            &[Use],
            None,
            None,
        ),
        one(
            "g-6",
            SubjectKind::Machine,
            "m-4",
            "bao-cao-python",
            "kho-du-lieu",
            &[Use],
            None,
            None,
        ),
        one(
            "g-7",
            SubjectKind::User,
            "duc.long",
            PEOPLE[3].1,
            "ha-tang",
            &[List, Reveal],
            None,
            Some(9),
        ),
    ]
}

fn accounts(now: i64) -> Vec<LocalAccount> {
    let one = |id: &str, user: &str, shown: &str, enabled, totp, used: Option<i64>| LocalAccount {
        id: id.into(),
        username: user.into(),
        display: shown.into(),
        roles: vec![SystemRole::Owner],
        enabled,
        totp_enrolled: totp,
        last_used: used.map(|d| now - d * DAY),
    };
    vec![
        one("l-1", "khan-cap-1", "Phong bì số 1", true, true, Some(88)),
        one("l-2", "khan-cap-2", "Phong bì số 2", true, false, None),
    ]
}

fn backups(now: i64) -> Vec<BackupInfo> {
    (0..4)
        .map(|i| BackupInfo {
            id: format!("b-{i}"),
            created_at: now - i * DAY - 5 * HOUR,
            bytes: 48_300_000 - i.unsigned_abs() * 310_000,
            sha256: hash(i.unsigned_abs() + 300),
            created_by: if i == 2 {
                PEOPLE[0].1.into()
            } else {
                "SR Vault".into()
            },
        })
        .collect()
}
