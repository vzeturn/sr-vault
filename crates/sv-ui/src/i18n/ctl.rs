//! Texts of the evidence of the controls: chain check, drills of the restore, separation of duties.
catalogue! {
    []
    chain_title: "Kiểm tra định kỳ chuỗi nhật ký" | "Regular check of the audit chain";
    chain_ok: "Không thấy hư hỏng. Số bản ghi đã kiểm tra: {n}." | "No damage found. Records checked: {n}.";
    chain_bad: "Chuỗi bị hỏng từ bản ghi số {n}." | "The chain is damaged from record {n}.";
    chain_never: "Kho chưa kiểm tra chuỗi lần nào." | "The vault has not checked the chain yet.";
    chain_stale: "Đã quá 48 giờ chưa kiểm tra." | "Not checked for more than 48 hours.";
    warn_unchecked: "Chuỗi nhật ký chưa được kiểm tra trong 48 giờ qua." | "The audit chain was not checked in the last 48 hours.";
    warn_drill: "Đã quá hạn diễn tập khôi phục." | "A drill of the restore is overdue.";
    drill_title: "Diễn tập khôi phục" | "Restore drill";
    drill_lead: "Kho mở bản sao lưu mới nhất bằng các mảnh khóa, kiểm tra toàn bộ nội dung ở nơi tạm rồi xóa đi. Kho đang dùng không bị thay đổi." | "The vault opens the newest backup with the key shares, checks the whole content in a temporary place and removes it. The vault in use is not changed.";
    drill_start: "Bắt đầu diễn tập" | "Start a drill";
    drill_share: "Mảnh khóa" | "Key share";
    drill_given: "Số mảnh đã nhận: {n}." | "Shares received: {n}.";
    drill_send: "Gửi mảnh khóa" | "Send share";
    drill_cancel: "Hủy diễn tập" | "Cancel the drill";
    drill_every: "Nhắc diễn tập" | "Ask for a drill";
    every_off: "Tắt" | "Off";
    every_30: "30 ngày một lần" | "Every 30 days";
    every_90: "90 ngày một lần" | "Every 90 days";
    every_180: "180 ngày một lần" | "Every 180 days";
    drill_none: "Chưa có lần diễn tập nào." | "No drill yet.";
    col_time: "Thời gian" | "Time";
    col_who: "Người thực hiện" | "Who";
    col_backup: "Bản sao lưu" | "Backup";
    col_result: "Kết quả" | "Result";
    col_counts: "Bí mật / phiên bản / quyền / tài khoản / nhật ký" | "Secrets / versions / grants / accounts / audit";
    col_seconds: "Số giây" | "Seconds";
    passed: "Đạt" | "Passed";
    failed: "Không đạt" | "Failed";
    sep_tab: "Tách nhiệm vụ" | "Separation";
    sep_lead: "Những quyền không nên nằm trong một tay. Không có gì được tự động thay đổi." | "Rights that should not be in one hand. Nothing is changed by itself.";
    sep_none: "Không có dòng nào." | "Nothing found.";
    col_person: "Người" | "Person";
    col_rule: "Quy tắc và lý do" | "Rule and why";
    col_since: "Từ khi" | "Since";
    col_kept: "Đợt rà soát đã giữ" | "Kept by a review";
    unknown: "Không rõ" | "Unknown";
    not_kept: "Chưa" | "No";
    rule_owner_auditor: "Vừa là chủ sở hữu vừa là kiểm toán viên: người có quyền cao nhất tự kiểm tra việc của mình." | "Owner and auditor: the person with the highest rights checks their own work.";
    rule_admin_reads: "Quản trị viên được đọc giá trị: người quản lý hệ thống cũng xem được bí mật." | "Administrator with the right to read values: who runs the system also sees the secrets.";
    rule_services_approver: "Quản lý dịch vụ đổi mật khẩu và cũng là người duyệt." | "Manages the services of rotation and also approves.";
    rule_own_requests: "Vừa được yêu cầu vừa được duyệt đối với bí mật cần phê duyệt. Kho vẫn từ chối tự duyệt." | "May both ask and decide for a secret that needs approval. The vault still refuses a self-approval.";
    rule_one_owner: "Chỉ có một chủ sở hữu: không ai thay được khi người này vắng mặt." | "Only one owner: nobody can take over when this person is away.";
}
