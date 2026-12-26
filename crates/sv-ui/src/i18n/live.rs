//! Texts for what the server does in its own way: links, requests for less protection, pages that are not there.
catalogue! {
    []
    link_password: "Do người dùng tự xác nhận bằng mật khẩu miền" | "Confirmed by the person with the domain password";
    unknown: "Không có số liệu" | "Not available";
    warn_recovery: "Không chứng minh được trạng thái đã lưu. Các bí mật bị đóng cho đến khi chủ sở hữu chấp nhận bằng các mảnh khôi phục." | "The stored state cannot be proven. Secrets stay closed until an owner accepts it with the recovery shares.";
    warn_shares: "Đã tạo mảnh khôi phục mới nhưng chưa ai nhập lại để xác nhận." | "New recovery shares were made and nobody has given them back yet.";
    warn_disk_unknown: "Không đọc được dung lượng trống của ổ đĩa." | "The free space on the disk is not known.";
    warn_syslog_off: "Nhật ký chưa được chuyển sang máy khác, nên không phát hiện được nếu kho bị thay bằng một bản sao cũ." | "The audit is not forwarded to another machine, so an old copy of the whole vault cannot be noticed.";
    warn_sign_in: "Có cảnh báo về mật khẩu hoặc mã sai trong 24 giờ qua. Hãy xem nhật ký." | "There were alerts about wrong passwords or codes in the last 24 hours. See the audit.";
    lowers: "Yêu cầu này không phải để xem giá trị, mà để giảm mức bảo vệ của bí mật." | "This request is not for viewing a value. It lowers the protection of the secret.";
}
