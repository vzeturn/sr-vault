//! What the server says about the copies outside and the check of the directory.
pub const SENTENCES: &[(&str, &str)] = &[
    (
        "This is not a host name and a port.",
        "Đây không phải tên máy chủ và cổng.",
    ),
    ("This is not a user name.", "Đây không phải tên tài khoản."),
    (
        "The directory may not hold \"..\".",
        "Thư mục không được chứa \"..\".",
    ),
    (
        "Confirm the host key of the server first.",
        "Hãy xác nhận khóa của máy chủ trước.",
    ),
    (
        "Make the key of the vault first.",
        "Hãy tạo khóa của kho trước.",
    ),
    (
        "Type the password of the account.",
        "Hãy nhập mật khẩu của tài khoản.",
    ),
    (
        "The directory answered about another account.",
        "Thư mục trả lời về một tài khoản khác.",
    ),
    ("The directory cannot be asked.", "Không hỏi được thư mục."),
    (
        "The directory did not answer in time.",
        "Thư mục không trả lời kịp.",
    ),
    (
        "More than half of the accounts would be gone at once.",
        "Hơn một nửa số tài khoản sẽ mất cùng lúc.",
    ),
    (
        "The directory gave no group for anybody.",
        "Thư mục không trả về nhóm nào cho bất cứ ai.",
    ),
    (
        "A run of the checks is under way.",
        "Đang có một lượt kiểm tra chạy.",
    ),
    (
        "A check of the directory runs already.",
        "Đang có một lần hỏi thư mục.",
    ),
    ("There is no directory to ask.", "Không có thư mục để hỏi."),
    (
        "The hours are 1 to 24, or 0 for off.",
        "Số giờ từ 1 đến 24, hoặc 0 để tắt.",
    ),
    (
        "The copy outside the machine failed {times} times. See the audit.",
        "Gửi bản sao ra ngoài máy không được, {times} lần liên tiếp. Xem nhật ký.",
    ),
    ("sign in", "đăng nhập"),
    ("start SFTP", "mở SFTP"),
    ("directory", "thư mục"),
    ("look", "xem tệp"),
    ("read back", "đọc lại"),
    ("name", "tên tệp"),
    ("rename", "đổi tên"),
    ("create the file", "tạo tệp"),
    ("read", "đọc tệp trong kho"),
    ("check", "so lại"),
    ("test", "kiểm tra"),
    ("write", "ghi"),
    ("address", "địa chỉ"),
    ("host key", "khóa máy chủ"),
    ("state", "trạng thái"),
    ("backups", "bản sao lưu"),
    ("archive", "lưu trữ nhật ký"),
    (
        "the directory may not hold \"..\"",
        "thư mục không được chứa \"..\"",
    ),
    (
        "the server did not answer in time",
        "máy chủ không trả lời kịp",
    ),
    ("the file cannot be read", "không đọc được tệp"),
    (
        "there is no key of the vault; make it first",
        "kho chưa có khóa; hãy tạo khóa trước",
    ),
    (
        "the server gives more than was written",
        "máy chủ trả về nhiều hơn phần đã ghi",
    ),
    (
        "the server gives less than was written",
        "máy chủ trả về ít hơn phần đã ghi",
    ),
    ("the file name is not allowed", "tên tệp không được phép"),
    (
        "a file of this name is there with another content; it stays",
        "đã có tệp cùng tên với nội dung khác; tệp đó được giữ nguyên",
    ),
    (
        "the local file cannot be read",
        "không đọc được tệp trong kho",
    ),
    (
        "the local file changed while it was sent",
        "tệp trong kho thay đổi trong lúc gửi",
    ),
    (
        "the file on the server is not the one written",
        "tệp trên máy chủ không phải tệp đã ghi",
    ),
    (
        "the content on the server differs",
        "nội dung trên máy chủ khác",
    ),
    ("no random bytes", "không tạo được số ngẫu nhiên"),
    (
        "no such file or directory on the server",
        "trên máy chủ không có tệp hoặc thư mục này",
    ),
    (
        "the server does not allow this to the account",
        "máy chủ không cho tài khoản làm việc này",
    ),
    (
        "the server cannot do this",
        "máy chủ không làm được việc này",
    ),
    (
        "the server refused it; is the disk full, or the name taken?",
        "máy chủ từ chối; đĩa đầy, hay tên đã có?",
    ),
    (
        "the connection to the server failed",
        "kết nối tới máy chủ bị lỗi",
    ),
    (
        "the server did not take the data; is its disk full?",
        "máy chủ không nhận dữ liệu; đĩa của máy chủ đầy?",
    ),
    (
        "the host name cannot be resolved",
        "không tìm được địa chỉ của tên máy chủ",
    ),
    (
        "the host name leads back to the vault or to no server",
        "tên máy chủ trỏ về chính kho hoặc không trỏ tới máy chủ nào",
    ),
    (
        "the folder of the backups cannot be read",
        "không đọc được thư mục sao lưu",
    ),
    (
        "the vault could not do its part ({code})",
        "kho không làm được phần việc của mình ({code})",
    ),
];
