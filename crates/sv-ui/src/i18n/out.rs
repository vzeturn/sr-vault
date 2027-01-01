//! Texts of the copies outside the machine and of the check of the groups in the directory.
catalogue! {
    []
    title: "Bản sao ra ngoài máy" | "Copies outside the machine";
    lead: "Sau mỗi lần sao lưu hằng ngày, kho gửi tệp sang máy chủ SFTP của bạn. Đầu mỗi tháng, kho gửi nhật ký của tháng trước. Kho không bao giờ xóa hay ghi đè ở đó. Muốn không ai xóa được thì phải đặt ở chính máy chủ đó (thư mục chỉ ghi thêm, ảnh chụp, khóa đối tượng)." | "After each daily backup the vault sends the file to your SFTP server. On the first days of a month it sends the audit records of the month before. The vault never deletes or overwrites there. That nobody can delete a copy is a setting of that server (append-only directory, snapshots, object lock).";
    enabled: "Gửi bản sao ra ngoài" | "Send copies outside";
    readable: "Bản sao lưu rời kho ở dạng đã mã hóa. Tệp nhật ký hằng tháng rời kho ở dạng đọc được (có chữ ký, không mã hóa): người quản lý máy chủ đó đọc được ai đã làm gì." | "Backups leave encrypted. The month files of the audit records leave readable (signed, not encrypted): whoever runs that server can read who did what.";
    host: "Máy chủ" | "Host";
    port: "Cổng" | "Port";
    user: "Tài khoản" | "User";
    directory: "Thư mục" | "Directory";
    directory_hint: "Để trống: thư mục đầu tiên của tài khoản." | "Empty: where the account begins.";
    by_key: "Đăng nhập bằng khóa của kho" | "Sign in with the key of the vault";
    password: "Mật khẩu" | "Password";
    password_keep: "Để trống để giữ mật khẩu đã lưu, khi máy chủ, cổng và tài khoản không đổi." | "Leave empty to keep the stored password while host, port and user stay.";
    key_make: "Tạo khóa của kho" | "Make the key of the vault";
    key_line: "Thêm dòng này vào authorized_keys của tài khoản. Khóa riêng không bao giờ rời kho." | "Add this line to authorized_keys of the account. The private key never leaves the vault.";
    host_key: "Khóa của máy chủ" | "Host key of the server";
    host_key_none: "Chưa xác nhận khóa nào." | "No key is confirmed yet.";
    host_key_ask: "Hỏi khóa của máy chủ" | "Ask the server for its key";
    host_key_seen: "Máy chủ đưa ra khóa này. So với khóa ghi trên chính máy chủ rồi mới xác nhận." | "The server shows this key. Compare it with the key written on the server itself before you confirm.";
    host_key_use: "Đúng là máy chủ của tôi: dùng khóa này" | "This is my server: use this key";
    port_bad: "Cổng từ 1 đến 65535." | "The port is 1 to 65535.";
    test: "Kiểm tra" | "Test";
    test_hint: "Ghi một tệp 1 KiB bằng cài đặt đã lưu rồi so lại." | "Writes a file of 1 KiB with the saved settings and compares it.";
    test_good: "Đã ghi và đọc lại đúng nội dung." | "Written, read back and the same.";
    test_size: "Đã ghi. Máy chủ không cho đọc lại nên chỉ so được kích thước." | "Written. The server does not let the file be read back, so only the size was compared.";
    copies: "Bản đã gửi" | "Copies sent";
    copies_none: "Chưa gửi bản nào." | "No copy was sent yet.";
    name: "Bản sao lưu" | "Backup";
    outside: "Ngoài máy" | "Outside";
    sent: "Đã gửi" | "Sent";
    checked: "Đã so nội dung" | "Content compared";
    sized: "Đã so kích thước" | "Size compared";
    archived: "Nhật ký đã gửi đến hết tháng {month}." | "Audit records are sent up to the month {month}.";
    failing: "Lần gửi gần nhất không được. Số lần liên tiếp: {times}." | "The last copy did not work. Failures in a row: {times}.";
    warn: "Xem bản sao ra ngoài máy" | "See the copies outside";
    groups: "Nhóm trong thư mục" | "Groups of the directory";
    groups_lead: "Kho hỏi lại thư mục về các tài khoản đang có phiên hoặc có quyền qua nhóm. Người đã nghỉ hoặc bị khóa mất phiên và quyền ngay. Tài khoản Microsoft và SAML không hỏi được: các phiên đó kết thúc khi hết thời gian phiên dài nhất." | "The vault asks the directory again about the accounts that have a session or a grant through a group. Whoever left or is disabled loses sessions and rights at once. Accounts of Microsoft and SAML cannot be asked: they end with the longest session time.";
    hours: "Mỗi bao nhiêu giờ (1 đến 24, 0 là tắt)" | "Every how many hours (1 to 24, 0 is off)";
    hours_bad: "Nhập số từ 0 đến 24." | "Enter a number from 0 to 24.";
    check_now: "Hỏi thư mục ngay" | "Ask the directory now";
    no_directory: "Chưa cài đặt thư mục LDAP." | "No LDAP directory is set.";
    last: "Lần hỏi gần nhất" | "Last check";
    result: "Đã hỏi {asked} tài khoản. Không còn: {gone}. Đổi nhóm: {changed}." | "Accounts asked: {asked}. Gone: {gone}. Groups changed: {changed}.";
}
