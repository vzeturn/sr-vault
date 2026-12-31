//! Texts of the limits on the secret of a machine.
catalogue! {
    []
    days: "Số ngày dùng được của mật mã" | "Days the secret works";
    days_hint: "Tính từ ngày cấp mật mã. 0 là không có ngày hết hạn. Tăng số ngày thì mật mã và khóa đã hết hạn có thể dùng lại được." | "Counted from the day the secret was made. 0 means no end date. More days can make an ended secret and key work again.";
    days_bad: "Nhập từ 0 đến 3650 ngày." | "Enter 0 to 3650 days.";
    uses: "Số lần đăng nhập tối đa" | "Most sign-ins with the secret";
    uses_hint: "0 là không giới hạn. Mật mã mới được đếm lại từ đầu." | "0 means no limit. A new secret counts from the start.";
    uses_bad: "Nhập một số nguyên từ 0 trở lên." | "Enter a whole number, 0 or more.";
    ends: "Mật mã hết hạn" | "Secret ends";
    no_end: "Không hết hạn" | "No end date";
    ended: "Đã hết hạn" | "Ended";
    ends_what: "Sau ngày này mật mã và khóa truy cập đều không dùng được nữa." | "After this day the secret and the access key both stop working.";
    reader_days: "Mật mã và khóa truy cập dùng được 90 ngày. Trang Tổng quan nhắc trước 30 ngày. Muốn đổi thời hạn, vào trang Máy và ứng dụng." | "The secret and the access key work for 90 days. The first page warns 30 days before. To change this, open the page Machines.";
    why_ended: "Mật mã đã hết hạn hoặc đã dùng đủ số lần. Hãy cấp mật mã mới ở trang Máy và ứng dụng." | "The secret has ended or was used as often as allowed. Make a new one on the page Machines.";
    used: "Đã đăng nhập" | "Sign-ins";
    old_until: "Mật mã cũ còn dùng đến" | "The old secret works until";
    new_secret: "Cấp mật mã mới" | "New secret";
    new_secret_hint: "Khóa truy cập giữ nguyên và hết hạn cùng mật mã mới. Khi mật mã cũ còn dùng được, chỉ cấp thêm được mật mã mới với số giờ là 0." | "The access key stays and ends with the new secret. While an old secret still works, another new one is only possible with 0 hours.";
    overlap: "Số giờ mật mã cũ còn dùng được" | "Hours the old secret still works";
    overlap_hint: "Từ 0 đến 24. 0 là ngừng ngay, kể cả các thẻ đang dùng và khóa truy cập. Danh tính đang tắt luôn là 0." | "0 to 24. 0 stops it at once, with the tokens in use and the access key. For an identity that is switched off it is always 0.";
    overlap_bad: "Nhập từ 0 đến 24 giờ." | "Enter 0 to 24 hours.";
    token_lead: "Đăng nhập không cần mật mã: Kubernetes, GitHub Actions, GitLab" | "Sign-in without a secret: Kubernetes, GitHub Actions, GitLab";
    issuer: "Nơi cấp mã (issuer)" | "Issuer";
    audience: "Đối tượng nhận (audience)" | "Audience";
    claims: "Điều kiện trên mã" | "Claim rules";
    claims_hint: "Mỗi dòng: tên = giá trị. Cần ít nhất một điều kiện nêu rõ chủ sở hữu hoặc kho mã. Dấu * ở cuối là so phần đầu, phần đó phải kết thúc bằng / hoặc dấu hai chấm. Với GitHub nên thêm ref hoặc environment." | "One per line: name = value. At least one rule names the owner or the repository. A * at the end compares the start, which must end in / or a colon. For GitHub add ref or environment.";
    claims_bad: "Mỗi dòng phải có dạng tên = giá trị." | "Every line must be name = value.";
    jwks: "Khóa của nơi cấp mã (JWKS)" | "Keys of the issuer (JWKS)";
    jwks_hint: "Dán vào đây, hoặc điền địa chỉ và CA ở dưới." | "Paste them here, or give the address and the CA below.";
    jwks_url: "Địa chỉ lấy khóa (https)" | "Address of the keys (https)";
    jwks_ca: "CA của máy chủ đó (PEM)" | "CA of that server (PEM)";
}
