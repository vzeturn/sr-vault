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
}
