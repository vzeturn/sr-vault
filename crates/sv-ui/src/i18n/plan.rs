//! Texts of the schedule of a rotation that is written as an expression.
catalogue! {
    []
    by_rule: "Dùng biểu thức lịch (rate, cron) như AWS" | "Use a schedule expression (rate, cron) as AWS does";
    by_rule_hint: "Dành cho lịch như ngày cuối tháng hoặc thứ Hai đầu tiên. Giờ trong biểu thức là giờ UTC." | "For schedules such as the last day of a month or the first Monday. The hours of an expression are UTC.";
    rule: "Biểu thức lịch" | "Schedule expression";
    rule_hours: "Kéo dài (giờ, có thể để trống)" | "Window in hours (may stay empty)";
    rule_hint: "Ví dụ: rate(10 days), cron(0 8 1 * ? *) là 08:00 UTC ngày 1 mỗi tháng. Ngắn nhất 4 giờ một lần." | "Examples: rate(10 days), cron(0 8 1 * ? *) is 08:00 UTC on day 1 of every month. At most once in 4 hours.";
    rule_bad: "Chưa đọc được biểu thức này, hoặc khung giờ dài hơn khoảng cách tới lần sau." | "This expression cannot be read, or the window is longer than the time to the next one.";
    next: "Ba lần tới, theo giờ của máy này:" | "The next three, in the time of this computer:";
    row: "Lịch" | "Schedule";
    row_days: "Mỗi {n} ngày" | "Every {n} days";
    paused: "Đang tạm dừng tự động đổi, do một ứng dụng gửi lệnh CancelRotateSecret. Mở lịch và lưu để chạy lại." | "The automatic change is paused: an application sent CancelRotateSecret. Open the schedule and save it to start again.";
    ev_pause: "Tạm dừng tự động đổi mật khẩu" | "Paused automatic rotation";
}
