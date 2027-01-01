//! The sentences of the evidence of the controls. Part of the list in [`crate::said`].
/// The whole list.
pub(crate) fn all() -> impl Iterator<Item = &'static (&'static str, &'static str)> {
    crate::said::SENTENCES.iter().chain(MORE)
}

pub const MORE: &[(&str, &str)] = &[
    (
        "The last check of the audit chain found damage.",
        "Lần kiểm tra gần nhất thấy chuỗi nhật ký bị hỏng.",
    ),
    (
        "The audit chain was not checked in the last 48 hours.",
        "Chuỗi nhật ký chưa được kiểm tra trong 48 giờ qua.",
    ),
    (
        "A drill of the restore is overdue.",
        "Đã quá hạn diễn tập khôi phục.",
    ),
    (
        "A backup already waits for its shares.",
        "Đang có một bản sao lưu chờ mảnh khóa.",
    ),
    ("There is no backup yet.", "Chưa có bản sao lưu nào."),
    (
        "A drill every 30, 90 or 180 days, or off.",
        "Diễn tập 30, 90 hoặc 180 ngày một lần, hoặc tắt.",
    ),
    (
        "There is too little room for the drill.",
        "Không đủ chỗ trống để diễn tập.",
    ),
    (
        "The restored copy does not open.",
        "Không mở được bản khôi phục thử.",
    ),
    (
        "Something in the restored copy is damaged or missing.",
        "Bản khôi phục thử có dữ liệu bị hỏng hoặc thiếu.",
    ),
    ("The backup is damaged.", "Bản sao lưu bị hỏng."),
    (
        "The backup cannot be read or there is too little room.",
        "Không đọc được bản sao lưu hoặc không đủ chỗ trống.",
    ),
    ("The vault was sealed.", "Kho đã bị niêm phong."),
];
