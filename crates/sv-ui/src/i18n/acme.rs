//! Texts of the certificate by ACME.
catalogue! {
    []
    title: "Tự động (ACME)" | "Automatic (ACME)";
    text: "Kho tự xin chứng chỉ từ máy chủ ACME của công ty (step-ca, AD CS có cổng ACME) hoặc Let's Encrypt, rồi tự gia hạn." | "The vault gets its certificate from an ACME server of the company (step-ca, AD CS with an ACME front) or from Let's Encrypt, and renews it by itself.";
    setup: "Thiết lập ACME" | "Set up ACME";
    change: "Sửa thiết lập" | "Change the settings";
    off: "Tắt ACME" | "Turn ACME off";
    off_done: "Đã tắt ACME. Chứng chỉ đang dùng vẫn giữ nguyên." | "ACME is off. The certificate in use stays.";
    directory: "Địa chỉ thư mục ACME (directory)" | "ACME directory address";
    directory_hint: "Bắt đầu bằng https://. Ví dụ: https://ca.example.com/acme/acme/directory" | "Starts with https://. For example: https://ca.example.com/acme/acme/directory";
    email: "E-mail liên hệ (không bắt buộc)" | "Contact e-mail (optional)";
    eab_id: "Mã khóa liên kết (EAB key id, khi máy chủ yêu cầu)" | "External account key id (when the server needs it)";
    eab_key: "Khóa liên kết (EAB HMAC key)" | "External account HMAC key";
    eab_key_kept: "Để trống nếu giữ khóa đã lưu của cùng mã khóa." | "Leave empty to keep the stored key of the same key id.";
    ca: "Chứng chỉ CA của máy chủ ACME (PEM)" | "CA certificate of the ACME server (PEM)";
    ca_hint: "CA đã ký chứng chỉ HTTPS của máy chủ ACME. Với Let's Encrypt, dán chứng chỉ gốc của họ (ISRG Root)." | "The CA that signed the HTTPS certificate of the ACME server. For Let's Encrypt, paste its root certificate (ISRG Root).";
    terms: "Khi lưu, bạn đồng ý với điều khoản sử dụng của máy chủ ACME. Máy chủ phải gọi được đến kho này ở cổng 443." | "Saving accepts the terms of service of the ACME server. The server must be able to reach this vault on port 443.";
    send: "Lưu và xin chứng chỉ" | "Save and get the certificate";
    saved: "Đã lưu. Kho đang xin chứng chỉ." | "Saved. The vault is getting the certificate.";
    waiting: "Đang chờ chứng chỉ đầu tiên. Bấm xem lại sau ít phút." | "Waiting for the first certificate. Look again in a few minutes.";
    in_use: "Đang dùng chứng chỉ từ máy chủ ACME." | "The certificate of the ACME server is in use.";
    off_ask: "Tắt ACME thì kho không tự gia hạn nữa. Chứng chỉ đang dùng vẫn giữ nguyên cho đến khi hết hạn." | "With ACME off the vault no longer renews by itself. The certificate in use stays until it ends.";
    eab_both: "Điền cả mã khóa và khóa, hoặc để trống cả hai." | "Give both the key id and the key, or neither.";
    eab_no_id: "Khóa liên kết cần có mã khóa." | "A binding key needs its key id.";
    eab_no_key: "Nhập khóa liên kết của mã khóa này." | "Type the binding key of this key id.";
    again: "Xem lại" | "Look again";
    next_renewal: "Gia hạn tiếp theo: " | "Next renewal: ";
    next_try: "Thử lại lúc: " | "Next attempt: ";
    failing_since: "Lỗi từ: " | "Failing since: ";
    e_settings: "Không đọc được thiết lập ACME đã lưu. Hãy lưu lại." | "The saved ACME settings cannot be read. Save them again.";
    e_address: "Chưa có địa chỉ của kho. Đặt địa chỉ trước." | "The vault has no address yet. Set the address first.";
    e_files: "Không ghi được tệp trên máy chủ của kho." | "A file cannot be written on the vault.";
    e_audit: "Không ghi được nhật ký nên chứng chỉ mới chưa được dùng." | "The audit record cannot be written, so the new certificate is not used.";
    e_account: "Máy chủ ACME không nhận tài khoản. Kiểm tra mã khóa và khóa liên kết." | "The ACME server does not take the account. Check the key id and the HMAC key.";
    e_refused: "Máy chủ ACME từ chối yêu cầu cho các tên này." | "The ACME server refuses the order for these names.";
    e_challenge: "Máy chủ ACME không kiểm tra được kho. Kiểm tra DNS và đường đến cổng 443." | "The ACME server could not check the vault. Check DNS and the way to port 443.";
    e_no_tls_alpn: "Máy chủ ACME không dùng được cách kiểm tra tls-alpn-01." | "The ACME server does not offer the check tls-alpn-01.";
    e_certificate: "Chứng chỉ nhận về không dùng được (thiếu tên, sai khóa hoặc đã hết hạn)." | "The certificate that came back cannot be used (a name is missing, another key, or ended).";
    e_unreachable: "Không kết nối được máy chủ ACME." | "The ACME server cannot be reached.";
    e_trust: "Chứng chỉ của máy chủ ACME không do CA đã dán ký." | "The certificate of the ACME server is not signed by the pasted CA.";
    e_elsewhere: "Máy chủ ACME trỏ sang một máy khác; kho không kết nối đến đó." | "The ACME server points at another host; the vault does not go there.";
    e_timeout: "Máy chủ ACME trả lời quá lâu." | "The ACME server took too long.";
    e_other: "Không lấy được chứng chỉ." | "The certificate could not be fetched.";
}
