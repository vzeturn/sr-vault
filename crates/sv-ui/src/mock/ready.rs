//! Made-up results of the environment checks. The run moves on with the clock.
use super::answer::{MISSING, NONE, Out, body, ok};
use super::data::{HOUR, MINUTE, Store};
use crate::api::Verb::{self, Get, Post};
use sv_types::CheckState::{Failed, NotNeeded, NotTested, Ok as Good, Warning};
use sv_types::ReadinessArea as A;
use sv_types::ReadinessOrigin::{Browser, Installer, Vault};
use sv_types::*;

/// code, area, origin, state, blocking, tested, message, repair, command
type Line = (
    &'static str,
    A,
    ReadinessOrigin,
    CheckState,
    bool,
    &'static str,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
);
const LINES: &[Line] = &[
    (
        "memory",
        A::Machine,
        Installer,
        Good,
        true,
        "Bộ nhớ: 8 GB",
        "Đủ cho 500 người dùng.",
        None,
        None,
    ),
    (
        "tpm",
        A::Machine,
        Vault,
        Warning,
        false,
        "Chip TPM 2.0",
        "Máy ảo không có TPM. Mỗi lần khởi động cần nhập các phần khóa.",
        Some("Tắt máy ảo rồi thêm TPM ảo. Trên Hyper-V chạy lệnh sau với quyền quản trị."),
        Some("Enable-VMTPM -VMName 'sr-vault'"),
    ),
    (
        "dns_forward",
        A::Network,
        Vault,
        Good,
        true,
        "vault.corp.example qua 10.0.0.5",
        "Tên của kho trỏ đúng địa chỉ.",
        None,
        None,
    ),
    (
        "dns_reverse",
        A::Network,
        Vault,
        Warning,
        false,
        "10.0.0.20 qua 10.0.0.5",
        "Chưa có bản ghi ngược. Nhật ký của máy khác chỉ hiện địa chỉ, không hiện tên.",
        Some("Thêm bản ghi PTR trên máy chủ DNS."),
        Some(
            "Add-DnsServerResourceRecordPtr -Name '20' -ZoneName '0.0.10.in-addr.arpa' -PtrDomainName 'vault.corp.example'",
        ),
    ),
    (
        "time_server",
        A::Time,
        Vault,
        Good,
        true,
        "10.0.0.5:123",
        "Lệch 0,2 giây.",
        None,
        None,
    ),
    (
        "cert_name",
        A::Certificate,
        Vault,
        Failed,
        true,
        "Chứng chỉ của vault.corp.example",
        "Chứng chỉ đang dùng do kho tự cấp. Trình duyệt sẽ cảnh báo từng người.",
        Some(
            "Tạo yêu cầu cấp chứng chỉ trong Cài đặt, mục Chứng chỉ máy chủ, rồi ký bằng CA nội bộ.",
        ),
        None,
    ),
    (
        "ldaps",
        A::Directory,
        Vault,
        Good,
        true,
        "dc01.corp.example:636",
        "Kết nối mã hóa hoạt động, chứng chỉ hợp lệ.",
        None,
        None,
    ),
    (
        "controllers",
        A::Directory,
        Vault,
        Warning,
        false,
        "dc02.corp.example:636",
        "Máy chủ miền thứ hai không trả lời trong 5 giây. Khi máy thứ nhất dừng, không ai đăng nhập được.",
        Some("Mở tường lửa từ kho tới cổng 636 của máy này."),
        Some("Test-NetConnection dc02.corp.example -Port 636"),
    ),
    (
        "ms_sign_in_page",
        A::Microsoft,
        Browser,
        Good,
        false,
        "login.microsoftonline.com",
        "Trình duyệt tới được Microsoft.",
        None,
        None,
    ),
    (
        "ms_tenant",
        A::Microsoft,
        Browser,
        Good,
        false,
        "Tổ chức 11111111-2222-4333-8444-555555555555",
        "Microsoft biết tổ chức này.",
        None,
        None,
    ),
    (
        "ms_test_sign_in",
        A::Microsoft,
        Browser,
        NotTested,
        false,
        "Đăng nhập thử bằng Microsoft",
        "Chưa ai thử. Chưa biết địa chỉ quay lại và quyền của ứng dụng đã đúng chưa.",
        Some("Mở Cài đặt, mục Đăng nhập Microsoft, chọn Thử đăng nhập."),
        None,
    ),
    (
        "ms_vault_direct",
        A::Microsoft,
        Vault,
        NotNeeded,
        false,
        "Kho kết nối thẳng tới Microsoft",
        "Không cần: trình duyệt của quản trị viên gửi khóa về kho.",
        None,
        None,
    ),
    (
        "break_glass",
        A::People,
        Vault,
        Good,
        true,
        "Tài khoản nội bộ",
        "Hai tài khoản đã có mã xác thực.",
        None,
        None,
    ),
    (
        "administrators",
        A::People,
        Vault,
        Good,
        false,
        "Quản trị viên",
        "Có 2 người.",
        None,
        None,
    ),
    (
        "log_message",
        A::LogTarget,
        Vault,
        Good,
        false,
        "siem.corp.example:6514",
        "Đã nhận một dòng thử.",
        None,
        None,
    ),
    (
        "restore_test",
        A::Backup,
        Vault,
        NotTested,
        true,
        "Khôi phục thử từ bản sao lưu",
        "Chưa thử lần nào. Bản sao lưu chưa được chứng minh là dùng được.",
        Some("Chạy khôi phục thử trên một máy khác theo tài liệu vận hành."),
        None,
    ),
];

fn results(now: i64) -> Vec<ReadinessResult> {
    LINES
        .iter()
        .map(
            |(code, area, origin, state, blocking, tested, message, repair, command)| {
                ReadinessResult {
                    code: (*code).into(),
                    area: *area,
                    origin: *origin,
                    reported_by: (*origin == Browser).then(|| "Nguyễn Văn An".into()),
                    state: *state,
                    blocking: *blocking,
                    tested: (*tested).into(),
                    message: (*message).into(),
                    repair: repair.map(Into::into),
                    command: command.map(Into::into),
                    checked_at: now - 12 * MINUTE,
                    changed_at: (*code == "controllers").then_some(now - 5 * HOUR),
                    before: (*code == "controllers").then_some(Good),
                }
            },
        )
        .collect()
}

fn advice() -> Vec<Recommendation> {
    let one = |id: &str,
               area,
               title: &str,
               reason: &str,
               consequence: Option<&str>,
               in_use,
               can_apply| Recommendation {
        id: id.into(),
        area,
        title: title.into(),
        reason: reason.into(),
        facts: vec![],
        consequence: consequence.map(Into::into),
        in_use,
        can_apply,
    };
    vec![
        one(
            "microsoft_first",
            A::Microsoft,
            "Đăng nhập bằng Microsoft trước, tài khoản miền là cách thứ hai",
            "Trình duyệt tới được Microsoft và tổ chức đã được tìm thấy.",
            Some("Không bật thì mỗi người phải nhập mật khẩu và mã mỗi ngày."),
            true,
            true,
        ),
        one(
            "log_target",
            A::LogTarget,
            "Chuyển nhật ký ra máy chủ siem.corp.example",
            "Máy chủ nhật ký trả lời qua TLS và đã nhận dòng thử.",
            Some("Không có bản ngoài thì không phát hiện được nhật ký bị sửa."),
            false,
            true,
        ),
        one(
            "tpm",
            A::Machine,
            "Thêm TPM ảo để kho tự mở khi khởi động",
            "Máy ảo không có TPM, nên mỗi lần khởi động cần ba người nhập phần khóa.",
            None,
            false,
            false,
        ),
    ]
}

const TOTAL: u32 = 16;

impl Store {
    pub fn readiness(&mut self, verb: Verb, parts: &[&str], json: &str, now: i64) -> Out {
        let empty = self.scene == "empty";
        match (verb, parts) {
            (Get, []) => ok(&Readiness {
                results: if empty { vec![] } else { results(now) },
                recommendations: if empty { vec![] } else { advice() },
                may_go_live: false,
                run: self.run.as_ref().map(|r| r.id.clone()),
                entered: [
                    "dc01.corp.example:636",
                    "dc02.corp.example:636",
                    "siem.corp.example:6514",
                    "login.microsoftonline.com:443",
                ]
                .map(str::to_owned)
                .into(),
            }),
            (Post, ["run"]) => {
                body::<ReadinessRunRequest>(json)?;
                if self.run.is_some() {
                    return Err((409, "conflict"));
                }
                let run = ReadinessRun {
                    id: format!("run-{}", self.number() % 1000),
                    state: ReadinessRunState::Running,
                    started_at: now,
                    finished_at: None,
                    done: 0,
                    total: TOTAL,
                    results: vec![],
                };
                self.run = Some(run.clone());
                ok(&run)
            }
            (Get, ["runs", id]) => {
                let mut run = self.run.clone().filter(|r| r.id == *id).ok_or(MISSING)?;
                let steps = u32::try_from((now - run.started_at) / 200).unwrap_or(TOTAL);
                run.done = steps.min(TOTAL);
                if run.done == TOTAL {
                    run.state = ReadinessRunState::Finished;
                    run.finished_at = Some(now);
                    self.run = None;
                }
                ok(&run)
            }
            (Post, ["browser"]) => {
                body::<BrowserReport>(json)?;
                NONE
            }
            (Post, ["apply"]) => {
                let r: ReadinessApply = body(json)?;
                let draft = |path: &str, fields: &[(&str, &str)]| ReadinessDraft {
                    path: path.into(),
                    fields: fields
                        .iter()
                        .map(|(k, v)| ((*k).into(), (*v).into()))
                        .collect(),
                };
                match r.recommendation.as_str() {
                    "log_target" => ok(&draft(
                        "/settings/syslog",
                        &[
                            ("enabled", "true"),
                            ("host", "siem2.corp.example"),
                            ("port", "6514"),
                        ],
                    )),
                    _ => Err(MISSING),
                }
            }
            _ => Err(MISSING),
        }
    }
}
