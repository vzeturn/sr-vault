//! Texts after a recovery of the vault: waiting for the console, ways that are off, and the rows to confirm.
catalogue! {
    []
    wait_title: "Kho đang chờ khôi phục" | "The vault waits for its recovery";
    wait_text: "Kho đang chờ được khôi phục tại máy chủ. Người giữ mảnh khôi phục làm việc này trên màn hình của máy chủ, không nhập mảnh ở trang này." | "The vault waits for its recovery on the console. The holders of recovery shares do this on the screen of the server; no share is entered on this page.";
    wait_after: "Trang này tự chuyển sang đăng nhập khi khôi phục xong." | "This page goes on to the sign-in by itself when the recovery is done.";
    side_title: "Khôi phục" | "Recovery";
    side_text: "Kho không chứng minh được dữ liệu đã lưu nên chưa cho ai đăng nhập." | "The vault cannot prove its stored data, so nobody can sign in yet.";

    off_ways: "Từ khi khôi phục, các cách đăng nhập sau đang tắt: {ways}. Hãy dùng tài khoản khẩn cấp; chủ sở hữu bật lại bằng cách xác nhận cài đặt." | "Since the recovery these ways to sign in are off: {ways}. Use the emergency account; an owner switches them on again by confirming their settings.";
    way_ldap: "tài khoản miền" | "domain account";

    title: "Chờ xác nhận sau khôi phục" | "Waiting to be confirmed after the recovery";
    lead: "Những mục dưới đây đang tắt. Xác nhận mục bạn biết là đúng; gỡ mục còn lại. Muốn mở lại cả một người hay một máy, hãy chọn hết các dòng của họ rồi xác nhận cùng lúc." | "What is listed here is switched off. Confirm what you know is right and remove the rest. To bring back a whole person or machine, select all its rows and confirm them together.";
    all: "Chọn tất cả" | "Select all";
    confirm: "Xác nhận" | "Confirm";
    remove: "Gỡ bỏ" | "Remove";
    confirm_picked: "Xác nhận các dòng đã chọn" | "Confirm the selected rows";
    remove_picked: "Gỡ các dòng đã chọn" | "Remove the selected rows";
    at_most: "Mỗi lần làm được tối đa {n} dòng; phần còn lại làm tiếp sau." | "One step takes at most {n} rows; do the rest afterwards.";
    remove_title: "Gỡ hẳn?" | "Remove for good?";
    remove_text: "Mục đã gỡ không lấy lại được." | "What is removed does not come back.";
    lost: "Bị hỏng hoặc đã mất, không hiện được giá trị. Chỉ có thể gỡ." | "Damaged or gone, the value cannot be shown. It can only be removed.";
    damaged: "Một bản ghi cần cho việc này bị hỏng hoặc đã mất, nên không hiện và không đổi gì. Chủ sở hữu tìm thấy nó trong danh sách khôi phục và có thể gỡ nó ở đó." | "A stored record that this needs is damaged or gone, so nothing is shown or changed. An owner finds it on the list of the recovery and can remove it there.";
    no_name: "(không đọc được tên)" | "(the name cannot be read)";
    conflict: "Tên hoặc chỗ này đã được mục mới dùng. Chỉ còn cách gỡ." | "Something new uses this name or place. Only Remove helps.";
    decided: "Mục này đã được quyết định rồi." | "This was decided already.";
    done_confirm: "Đã xác nhận." | "Confirmed.";
    done_remove: "Đã gỡ." | "Removed.";
    hint_changed: "Nhật ký cho thấy mục này đã đổi sau đó (chỉ là gợi ý, không phải bằng chứng)." | "The log suggests that this was changed later (a hint, no proof).";
    hint_removed: "Nhật ký cho thấy mục này đã bị gỡ sau đó (chỉ là gợi ý, không phải bằng chứng)." | "The log suggests that this was removed later (a hint, no proof).";

    k_grant: "Quyền truy cập" | "Access right";
    k_secret: "Bí mật" | "Secret";
    k_account: "Tài khoản" | "Account";
    k_factor: "Xác thực hai lớp" | "Second factor";
    k_link: "Liên kết người dùng" | "Link of a person";
    k_machine: "Máy" | "Machine";
    k_machine_index: "Tên đăng nhập của máy" | "Sign-in name of a machine";
    k_machine_key: "Khóa của máy" | "Key of a machine";
    k_ms_keys: "Khóa ký của Microsoft" | "Signing keys of Microsoft";
    k_setting: "Cài đặt" | "Setting";
    k_brand: "Bộ nhận diện" | "Brand pack";
    k_other: "Mục khác" | "Other";

    act_confirm: "Xác nhận sau khôi phục" | "Confirmed after a recovery";
    act_remove: "Gỡ bỏ sau khôi phục" | "Removed after a recovery";
    act_may_be_lost: "Có bản ghi đã mất, không rõ là bản ghi nào" | "A record is gone, nobody knows which one";
    act_settings_seen: "Chủ kho đã xem lại các cài đặt" | "The owner looked the settings through";
    act_reviewed: "Đã xem lại sau khi phục hồi" | "Looked through after a restore";
    err_off: "Cách đăng nhập này đang tắt từ khi khôi phục. Chủ sở hữu phải xác nhận cài đặt của nó. Hãy dùng tài khoản khẩn cấp." | "This way to sign in is off since a recovery. An owner must confirm its settings. Use the emergency account.";
    err_restarting: "Đã phục hồi bản sao lưu. Máy chủ đang khởi động lại." | "A backup was restored. The server starts again.";
}
