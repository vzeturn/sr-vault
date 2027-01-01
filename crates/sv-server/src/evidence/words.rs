//! The first page of the evidence file and the sentences in its tables, in Vietnamese and in English. The column
//! names of the tables are English in both.

/// One line of the table of controls: id of NIST SP 800-53 Rev. 5, ITGC area, what the vault does, the files.
pub(super) struct Control {
    pub id: &'static str,
    pub area: Area,
    en: &'static str,
    vi: &'static str,
    pub files: &'static str,
}

#[derive(Clone, Copy)]
pub(super) enum Area {
    Access,
    Change,
    Operations,
}

#[derive(Clone, Copy)]
pub struct Words(pub(super) bool);

impl Words {
    /// Vietnamese when the page asks for it, else English.
    pub fn of(accept_language: Option<&str>) -> Words {
        Words(accept_language.is_some_and(|l| l.trim_start().starts_with("vi")))
    }
    fn pick(self, vi: &'static str, en: &'static str) -> &'static str {
        if self.0 { vi } else { en }
    }
    pub fn lang(self) -> &'static str {
        self.pick("vi", "en")
    }
    pub fn title(self) -> &'static str {
        self.pick(
            "Bằng chứng kiểm soát của kho bí mật",
            "Evidence of the controls of the vault",
        )
    }
    pub fn plain(self) -> &'static str {
        self.pick(
            "Đây là bằng chứng cho kiểm toán viên. Tệp này không phải chứng chỉ và không phải tuyên bố về sự phù hợp.",
            "This is evidence for an auditor. It is not a certificate and no statement of conformity.",
        )
    }
    pub fn period(self) -> &'static str {
        self.pick("Kỳ", "Period")
    }
    pub fn made(self) -> &'static str {
        self.pick("Lập lúc", "Made at")
    }
    pub fn made_by(self) -> &'static str {
        self.pick("Người lập", "Made by")
    }
    pub fn kept(self) -> &'static str {
        self.pick(
            "Số ngày bản ghi kiểm toán được giữ trực tuyến theo cài đặt",
            "Days audit records are set to be kept online",
        )
    }
    pub fn oldest(self) -> &'static str {
        self.pick(
            "Bản ghi kiểm toán cũ nhất kho còn giữ",
            "Oldest audit record the vault still holds",
        )
    }
    pub fn before_oldest(self) -> &'static str {
        self.pick(
            "Kỳ này bắt đầu trước bản ghi cũ nhất. Tệp này không cho biết gì về thời gian trước đó.",
            "The period begins before the oldest record. This file shows nothing of the time before it.",
        )
    }
    pub fn control(self) -> &'static str {
        self.pick("Kiểm soát", "Control")
    }
    pub fn does(self) -> &'static str {
        self.pick("Kho làm gì", "What the vault does")
    }
    pub fn shows(self) -> &'static str {
        self.pick("Tệp cho thấy điều đó", "Which file shows it")
    }
    pub fn area_head(self) -> &'static str {
        self.pick("Nhóm ITGC", "ITGC area")
    }
    pub(super) fn area(self, area: Area) -> &'static str {
        match area {
            Area::Access => self.pick("quyền truy cập", "access"),
            Area::Change => self.pick("thay đổi", "change"),
            Area::Operations => self.pick("vận hành", "operations"),
        }
    }
    pub fn files(self) -> &'static str {
        self.pick("Các tệp và số dòng", "Files and their number of rows")
    }
    pub fn signature(self) -> &'static str {
        self.pick(
            "SHA256SUMS ghi SHA-256 của từng tệp. SHA256SUMS.sig giữ khóa công khai Ed25519 của nhật ký kiểm toán và chữ ký trên chuỗi \"sv/v1/audit/evidence\" nối liền với SHA-256 (dạng hex) của tệp SHA256SUMS. Hãy so khóa công khai với khóa mà kho hiển thị.",
            "SHA256SUMS holds the SHA-256 of every file. SHA256SUMS.sig holds the Ed25519 public key of the audit log and the signature over the text \"sv/v1/audit/evidence\" followed by the SHA-256 (hex) of SHA256SUMS. Compare the public key with the one the vault shows.",
        )
    }
    pub fn empty(self) -> &'static str {
        self.pick(
            "Không có dữ liệu trong kỳ này.",
            "There is no data for this period.",
        )
    }
    pub fn note_people(self) -> &'static str {
        self.pick(
            "Lưu ý: người và vai trò là tại lúc lập tệp. Kho không lưu vai trò của một ngày đã qua.",
            "Note: people and roles are as they are when this file is made. The vault does not keep the roles at a past date.",
        )
    }
    pub fn note_rules(self) -> &'static str {
        self.pick(
            "Lưu ý: dòng \"rules now\" là quy tắc tại lúc lập tệp. Các thay đổi trong kỳ nằm ở các dòng sau.",
            "Note: the line \"rules now\" holds the rules as they are when this file is made. Changes within the period follow it.",
        )
    }
    pub fn note_separation(self) -> &'static str {
        self.pick(
            "Lưu ý: bảng phân tách nhiệm vụ là tại lúc lập tệp, không phải của kỳ.",
            "Note: the separation table is as it is when this file is made, not as it was in the period.",
        )
    }
    pub fn note_overdue(self) -> &'static str {
        self.pick(
            "Lưu ý: đây là các lần đổi mật khẩu đến hạn hoặc quá hạn tại lúc lập tệp. Kho không lưu danh sách này cho ngày đã qua.",
            "Note: these are the rotations due or overdue when this file is made. The vault does not keep this list for past dates.",
        )
    }
    pub fn note_upgrades(self) -> &'static str {
        self.pick(
            "Lưu ý: kho không ghi lại các lần nâng cấp. Phiên bản đã lập tệp này:",
            "Note: the vault does not record upgrades. The version that made this file:",
        )
    }

    pub fn note_version(self) -> &'static str {
        self.pick(
            "Bảng có các lần nâng cấp mà kho đã nhận được từ máy này; nếu kho chưa lấy được nhật ký của máy thì bảng có thể thiếu. Phiên bản đã lập tệp này:",
            "The table has the upgrades that the vault has taken over from this machine; where it could not reach the log of the machine, some can be missing. The version that made this file:",
        )
    }
    pub fn check_made(self) -> &'static str {
        self.pick(
            "Lần kiểm tra chuỗi nhật ký cho tệp này",
            "Check of the audit chain made for this file",
        )
    }
    pub fn check_before(self) -> &'static str {
        self.pick(
            "Lần kiểm tra trước khi lập tệp",
            "Last check before this file",
        )
    }
    pub fn result(self, ok: bool) -> &'static str {
        if ok {
            self.pick("đạt", "passed")
        } else {
            self.pick("không đạt", "failed")
        }
    }
    pub fn compared(self, compared: bool) -> &'static str {
        if compared {
            self.pick(
                "đã so với một bản sao bên ngoài",
                "compared with a copy outside",
            )
        } else {
            self.pick(
                "không so được với bản sao bên ngoài",
                "not compared with a copy outside",
            )
        }
    }
    pub fn stale(self) -> &'static str {
        self.pick(" (đã cũ)", " (old)")
    }
    pub fn never(self) -> &'static str {
        self.pick("chưa từng kiểm tra", "never checked")
    }
    pub fn gaps(self) -> &'static str {
        self.pick(
            "Các đoạn nhật ký bị hỏng hoặc bị thiếu",
            "Damaged or missing parts of the audit log",
        )
    }
    pub fn accepted_in(self, record: u64) -> String {
        format!(
            "{} {record}",
            self.pick(", được chấp nhận tại bản ghi", ", accepted in record")
        )
    }
    pub fn none(self) -> &'static str {
        self.pick("không có", "none")
    }
    pub fn unfiled(self) -> &'static str {
        self.pick(
            "Các bản ghi trong kỳ không nằm trong bảng nào",
            "Records of the period that are in no table",
        )
    }
}

impl Control {
    pub fn does(&self, words: Words) -> &'static str {
        words.pick(self.vi, self.en)
    }
}

macro_rules! control {
    ($id:literal, $area:ident, $files:literal, $en:literal, $vi:literal) => {
        Control {
            id: $id,
            area: Area::$area,
            en: $en,
            vi: $vi,
            files: $files,
        }
    };
}

pub(super) static CONTROLS: &[Control] = &[
    control!(
        "AC-2",
        Access,
        "people_roles.csv, changes.csv, access_reviews.csv",
        "Accounts come from the directory or are local. Creating, changing and deleting them is on record. All grants are reviewed.",
        "Tài khoản lấy từ thư mục hoặc là tài khoản nội bộ. Việc tạo, sửa, xóa đều được ghi lại. Mọi quyền được rà soát."
    ),
    control!(
        "AC-3",
        Access,
        "grant_changes.csv, refusals.csv",
        "Rights are grants on folders and secrets and system roles. The server checks every request.",
        "Quyền là các cấp phép trên thư mục, bí mật và vai trò hệ thống. Máy chủ kiểm tra từng yêu cầu."
    ),
    control!(
        "AC-5",
        Access,
        "separation.csv",
        "The vault lists rights of one person that should not be in one hand.",
        "Kho liệt kê các quyền của một người mà không nên nằm trong một tay."
    ),
    control!(
        "AC-6",
        Access,
        "grant_changes.csv, access_reviews.csv",
        "Rights are given per folder with named capabilities and may expire. Reviews take away what is not needed.",
        "Quyền được cấp theo thư mục với từng khả năng cụ thể và có thể có hạn. Đợt rà soát gỡ những gì không cần."
    ),
    control!(
        "AU-2",
        Operations,
        "changes.csv, refusals.csv",
        "Changes and refusals, among other events, are audit records.",
        "Các thay đổi và các lần bị từ chối, cùng các sự kiện khác, đều là bản ghi kiểm toán."
    ),
    control!(
        "AU-6",
        Operations,
        "access_reviews.csv, chain_checks.csv",
        "Owners and auditors read and export the audit. Access reviews keep each decision.",
        "Chủ sở hữu và kiểm toán viên đọc và xuất nhật ký kiểm toán. Đợt rà soát quyền lưu từng quyết định."
    ),
    control!(
        "AU-9",
        Operations,
        "chain_checks.csv, SHA256SUMS.sig",
        "Audit records are chained and signed. The whole chain is to be checked every day; chain_checks.csv has the checks that were done.",
        "Bản ghi kiểm toán được móc chuỗi và ký. Toàn bộ chuỗi phải được kiểm tra hằng ngày; chain_checks.csv có các lần kiểm tra đã thực hiện."
    ),
    control!(
        "AU-11",
        Operations,
        "chain_checks.csv, index.html",
        "Records stay online. None is removed without a signed export of it before.",
        "Bản ghi được giữ trực tuyến. Không bản ghi nào bị xóa khi chưa được xuất có chữ ký."
    ),
    control!(
        "CM-3",
        Change,
        "changes.csv, upgrades.csv",
        "Changes of settings, secrets and services are on record with what the audit holds about them.",
        "Thay đổi cài đặt, bí mật và dịch vụ được ghi lại cùng những gì nhật ký kiểm toán lưu về chúng."
    ),
    control!(
        "CP-4",
        Operations,
        "drills.csv",
        "A drill opens a backup in a throw-away copy and counts what it holds.",
        "Đợt diễn tập mở một bản sao lưu vào bản tạm và đếm những gì có trong đó."
    ),
    control!(
        "CP-9",
        Operations,
        "backups.csv, drills.csv",
        "Backups are encrypted, on a schedule or by hand, and are on record.",
        "Bản sao lưu được mã hóa, chạy theo lịch hoặc bằng tay, và được ghi lại."
    ),
    control!(
        "IA-2",
        Access,
        "sign_in_rules.csv, people_roles.csv",
        "Every person signs in. An owner sets the rules for the sign-in and the second factor.",
        "Mọi người đều phải đăng nhập. Chủ sở hữu đặt quy tắc đăng nhập và yếu tố thứ hai."
    ),
    control!(
        "IA-5",
        Access,
        "rotations.csv, rotations_overdue.csv, sign_in_rules.csv",
        "The vault changes stored passwords of services on a schedule and keeps what failed.",
        "Kho đổi mật khẩu dịch vụ đã lưu theo lịch và giữ lại những lần thất bại."
    ),
    control!(
        "SC-12",
        Operations,
        "changes.csv, drills.csv",
        "The unseal key is split into shares. Changes of keys and shares are on record.",
        "Khóa mở kho được chia thành nhiều mảnh. Thay đổi khóa và mảnh đều được ghi lại."
    ),
    control!(
        "SC-13",
        Operations,
        "SHA256SUMS.sig",
        "Data is encrypted with AES-256-GCM. Checkpoints and exports of the audit are signed with Ed25519.",
        "Dữ liệu được mã hóa bằng AES-256-GCM. Điểm chốt và bản xuất nhật ký được ký bằng Ed25519."
    ),
];
