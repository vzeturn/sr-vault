//! Sentences about the evidence of the controls: chain check, drills, separation of duties.

/// English, Vietnamese.
pub const SENTENCES: &[(&str, &str)] = &[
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
    (
        "The audit log does not pass its check, so no file is made.",
        "Nhật ký không qua được bước kiểm tra nên không lập tệp.",
    ),
    (
        "What waits now is a drill. A share for a restore is not taken.",
        "Đang chờ một lần diễn tập. Không nhận mảnh dành cho khôi phục.",
    ),
    (
        "What waits now is a restore. A share for a drill is not taken.",
        "Đang chờ khôi phục. Không nhận mảnh dành cho diễn tập.",
    ),
    (
        "No shares came within an hour.",
        "Trong một giờ không có mảnh nào đến.",
    ),
    ("The drill was cancelled.", "Lần diễn tập đã bị hủy."),
    (
        "A restore took its place.",
        "Một lần khôi phục đã thay chỗ.",
    ),
    (
        "The drill was not allowed any more.",
        "Lần diễn tập không còn được phép.",
    ),
    (
        "The files of the drill cannot be removed.",
        "Không xóa được các tệp của lần diễn tập.",
    ),
    (
        "The period ends before it begins.",
        "Kỳ kết thúc trước khi bắt đầu.",
    ),
    ("The period lies in the future.", "Kỳ nằm trong tương lai."),
    ("A period of at most 400 days.", "Một kỳ dài nhất 400 ngày."),
    ("The period begins too early.", "Kỳ bắt đầu quá sớm."),
    (
        "Another evidence file is being made. Try again in a moment.",
        "Đang tạo một tệp bằng chứng khác. Hãy thử lại sau giây lát.",
    ),
    (
        "The evidence for this period is too large. Choose a shorter period.",
        "Bằng chứng của kỳ này quá lớn. Hãy chọn kỳ ngắn hơn.",
    ),
    (
        "The disk will not hold the audit records for as long as they are to be kept online.",
        "Đĩa sẽ không đủ chỗ cho nhật ký trong suốt thời gian cần lưu trực tuyến.",
    ),
    (
        "Audit records are kept online for 400 to 3650 days.",
        "Nhật ký được lưu trực tuyến từ 400 đến 3650 ngày.",
    ),
];
