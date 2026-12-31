//! Texts of the limits on the secret of a machine.
catalogue! {
    []
    days: "Số ngày dùng được của mật mã" | "Days the secret works";
    days_hint: "Tính từ ngày cấp mật mã. 0 là không có ngày hết hạn." | "Counted from the day the secret was made. 0 means no end date.";
    days_bad: "Nhập từ 0 đến 3650 ngày." | "Enter 0 to 3650 days.";
    uses: "Số lần đăng nhập tối đa" | "Most sign-ins with the secret";
    uses_hint: "0 là không giới hạn. Mật mã mới được đếm lại từ đầu." | "0 means no limit. A new secret counts from the start.";
    uses_bad: "Nhập một số nguyên từ 0 trở lên." | "Enter a whole number, 0 or more.";
    ends: "Mật mã hết hạn" | "Secret ends";
    no_end: "Không hết hạn" | "No end date";
    ended: "Đã hết hạn" | "Ended";
    used: "Đã đăng nhập" | "Sign-ins";
    old_until: "Mật mã cũ còn dùng đến" | "The old secret works until";
    new_secret: "Cấp mật mã mới" | "New secret";
    new_secret_hint: "Chỉ đổi mật mã đăng nhập. Khóa truy cập giữ nguyên." | "Changes only the sign-in secret. The access key stays.";
    overlap: "Số giờ mật mã cũ còn dùng được" | "Hours the old secret still works";
    overlap_hint: "Từ 0 đến 24. 0 là ngừng ngay, kể cả các thẻ đang dùng." | "0 to 24. 0 stops it at once, with the tokens in use.";
    overlap_bad: "Nhập từ 0 đến 24 giờ." | "Enter 0 to 24 hours.";
    token_lead: "Đăng nhập bằng mã đã ký của Kubernetes, GitHub Actions hoặc GitLab. Để trống tất cả nếu không dùng." | "Sign-in with a signed token of Kubernetes, GitHub Actions or GitLab. Leave all empty if not used.";
    issuer: "Nơi cấp mã (issuer)" | "Issuer";
    audience: "Đối tượng nhận (audience)" | "Audience";
    claims: "Điều kiện trên mã" | "Claim rules";
    claims_hint: "Mỗi dòng: tên = giá trị. Dấu * ở cuối là so phần đầu. Cần ít nhất một điều kiện về sub, kho mã hoặc namespace." | "One per line: name = value. A * at the end compares the start. At least one rule on the subject, repository or namespace.";
    claims_bad: "Mỗi dòng phải có dạng tên = giá trị." | "Every line must be name = value.";
    jwks: "Khóa của nơi cấp mã (JWKS)" | "Keys of the issuer (JWKS)";
    jwks_hint: "Dán vào đây, hoặc điền địa chỉ và CA ở dưới." | "Paste them here, or give the address and the CA below.";
    jwks_url: "Địa chỉ lấy khóa (https)" | "Address of the keys (https)";
    jwks_ca: "CA của máy chủ đó (PEM)" | "CA of that server (PEM)";
}
