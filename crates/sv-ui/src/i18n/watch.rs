//! Texts of the watch over secrets.
catalogue! {
    []
    by_rotation: "Đổi mật khẩu của bí mật" | "Rotation of secrets";
    rot_filter: "Cách đổi mật khẩu" | "How it is rotated";
    rot_all: "Mọi cách đổi mật khẩu" | "Any rotation";
    rot_auto: "Tự động" | "Automatic";
    rot_manual: "Chỉ đổi bằng tay" | "By hand only";
    rot_overdue: "Quá hạn đổi" | "Overdue";
    rot_failed: "Lần đổi gần nhất bị lỗi" | "Last change failed";
    notices: "Cần xem lại" | "To look at";
    kind_deleted: "Đọc bí mật đã xoá" | "Read of a deleted secret";
    kind_address: "Đọc từ địa chỉ mới" | "Read from a new address";
    kind_many: "Đọc nhiều bí mật một lúc" | "Many secrets read at once";
    col_what: "Việc gì" | "What";
    col_times: "Số lần" | "Times";
    col_seen: "Đã xem" | "Seen";
    note: "Ghi chú khi đã xem" | "Note on what you saw";
    mark_seen: "Đánh dấu đã xem" | "Mark as seen";
    metrics_tab: "Số liệu giám sát" | "Monitoring";
    metrics_lead: "Cho hệ thống giám sát đọc số liệu tại /api/v1/metrics, theo dạng của Prometheus. Không có tên bí mật, thư mục, người hay máy nào trong đó." | "Lets a monitoring system read numbers at /api/v1/metrics, in the text form of Prometheus. No name of a secret, folder, person or machine is in them.";
    metrics_on: "Cho phép đọc số liệu" | "Numbers may be read";
    metrics_networks: "Địa chỉ hoặc mạng được đọc" | "Addresses or networks that may read";
    metrics_networks_hint: "Mỗi dòng một địa chỉ hoặc mạng, tối đa 8. Sau reverse proxy, máy chủ chỉ thấy địa chỉ của proxy." | "One address or network per line, at most 8. Behind a reverse proxy the server sees only the address of the proxy.";
    token: "Mã truy cập" | "Token";
    token_lead: "Hệ thống giám sát gửi mã trong tiêu đề Authorization. Tạo mã mới thì mã cũ hết hiệu lực. Không xóa được mã: chỉ thay mã khác hoặc tắt hẳn số liệu." | "The monitoring system sends the token in the Authorization header. A new token ends the old one. A token cannot be removed, only replaced, or the numbers switched off.";
    token_once: "Mã chỉ hiện một lần. Hãy chép lại ngay." | "The token is shown only once. Copy it now.";
    token_new: "Tạo mã mới" | "Make a new token";
}
