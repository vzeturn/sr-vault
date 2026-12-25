//! All texts. One line per key: Vietnamese | English. "{name}" marks are filled in by `fill`.

macro_rules! catalogue { ($($k:ident: $vi:literal | $en:literal;)*) => {
    pub struct Texts { $(pub $k: &'static str),* }
    pub static VI: Texts = Texts { $($k: $vi),* };
    pub static EN: Texts = Texts { $($k: $en),* };
    /// Key, Vietnamese, English. For the tests.
    pub static ALL: &[(&str, &str, &str)] = &[$((stringify!($k), $vi, $en)),*];
}; }

catalogue! {
    // Navigation and general words
    nav_label: "Các trang" | "Pages";
    nav_dashboard: "Tổng quan" | "Overview";
    nav_secrets: "Bí mật" | "Secrets";
    nav_approvals: "Phê duyệt" | "Approvals";
    nav_machines: "Máy và ứng dụng" | "Machines";
    nav_rotation: "Đổi mật khẩu" | "Rotation";
    nav_audit: "Nhật ký" | "Audit log";
    nav_access: "Quyền truy cập" | "Access";
    nav_settings: "Cài đặt" | "Settings";
    nav_system: "Hệ thống" | "System";
    skip: "Đến nội dung chính" | "Skip to content";
    menu: "Mở hoặc đóng danh sách trang" | "Open or close the page list";
    version: "Phiên bản {v}" | "Version {v}";
    language: "Ngôn ngữ" | "Language";
    look_system: "Màu theo máy tính" | "Colours of this computer";
    look_light: "Nền sáng" | "Light";
    look_dark: "Nền tối" | "Dark";
    loading: "Đang tải" | "Loading";
    working: "Đang xử lý" | "Working";
    retry: "Thử lại" | "Try again";
    close: "Đóng" | "Close";
    cancel: "Hủy" | "Cancel";
    save: "Lưu" | "Save";
    saved: "Đã lưu." | "Saved.";
    edit: "Sửa" | "Edit";
    remove: "Xóa" | "Remove";
    removed: "Đã xóa." | "Removed.";
    restore: "Khôi phục" | "Restore";
    restored: "Đã khôi phục." | "Restored.";
    show: "Hiện" | "Show";
    hide: "Ẩn" | "Hide";
    copy: "Chép" | "Copy";
    copied: "Đã chép. Bộ nhớ tạm sẽ được xóa sau 30 giây." | "Copied. The clipboard is cleared after 30 seconds.";
    copied_plain: "Đã chép." | "Copied.";
    copy_failed: "Trình duyệt không cho chép. Hãy hiện giá trị rồi chép bằng tay." | "The browser did not allow copying. Show the value and copy it by hand.";
    clip_chip: "Xóa bộ nhớ tạm sau {n} giây" | "Clipboard cleared in {n} s";
    clip_cleared: "Đã xóa bộ nhớ tạm." | "The clipboard is cleared.";
    clip_not_cleared: "Trình duyệt không cho xóa bộ nhớ tạm. Hãy chép một đoạn chữ khác để ghi đè." | "The browser did not allow clearing the clipboard. Copy some other text to replace it.";
    go_on: "Tiếp tục" | "Continue";
    all: "Tất cả" | "All";
    look: "Xem" | "View";
    optional: "không bắt buộc" | "optional";
    enabled: "Đang dùng" | "Enabled";
    disabled: "Đã tắt" | "Disabled";
    never: "Chưa bao giờ" | "Never";
    download: "Tải về" | "Download";
    file: "Tệp" | "File";
    choose_file: "Chọn tệp" | "Choose file";
    file_bad: "Tệp này không đúng loại, quá lớn hoặc không đọc được." | "This file has the wrong type, is too large or cannot be read.";
    save_failed: "Trình duyệt không lưu được tệp." | "The browser could not save the file.";
    one_per_line: "Mỗi dòng một giá trị." | "One per line.";
    page_before: "Trang trước" | "Previous";
    page_next: "Trang sau" | "Next";
    filter_clear: "Bỏ bộ lọc" | "Clear filters";
    none_found: "Không có kết quả" | "Nothing found";
    none_found_text: "Không có bí mật nào khớp với bộ lọc." | "No secret matches the filters.";
    no_permission: "Bạn chưa có quyền xem phần này" | "You do not have access to this part";
    no_permission_text: "Hãy nhờ quản trị viên cấp quyền nếu công việc của bạn cần đến." | "Ask an administrator for access if your work needs it.";
    load_failed: "Chưa tải được dữ liệu" | "The data could not be loaded";
    time_now: "vừa xong" | "just now";
    time_ago: "{n} {unit} trước" | "{n} {unit} ago";
    time_in: "sau {n} {unit}" | "in {n} {unit}";
    unit_minute: "phút" | "minute";
    unit_hour: "giờ" | "hour";
    unit_day: "ngày" | "day";
    valid_until: "Có hiệu lực đến" | "Valid until";

    // Errors
    err_offline: "Không kết nối được với máy chủ." | "The server cannot be reached.";
    err_unauthenticated: "Phiên làm việc đã hết. Hãy đăng nhập lại." | "The session has ended. Sign in again.";
    err_bad_credentials: "Tên đăng nhập hoặc mật khẩu không đúng." | "The user name or the password is wrong.";
    err_bad_code: "Mã không đúng hoặc đã hết hạn. Hãy nhập mã mới." | "The code is wrong or has expired. Enter a new one.";
    err_bad_share: "Mảnh khóa không đúng, hoặc đã được nhập rồi." | "This key share is wrong or was entered before.";
    err_bad_setup_code: "Mã thiết lập không đúng. Hãy xem lại trên màn hình của máy chủ." | "The setup code is wrong. Look at the server console again.";
    err_forbidden: "Bạn không có quyền làm việc này." | "You are not allowed to do this.";
    err_not_found: "Mục này không còn nữa." | "This item no longer exists.";
    err_conflict: "Tên này đã có, hoặc người khác vừa sửa mục này. Hãy tải lại rồi thử lại." | "The name is taken, or someone else has just changed this item. Reload and try again.";
    err_invalid: "Máy chủ không chấp nhận dữ liệu này. Hãy kiểm tra lại các ô." | "The server did not accept this input. Check the fields.";
    err_too_large: "Tệp quá lớn." | "The file is too large.";
    err_rate_limited: "Bạn đã thử quá nhiều lần. Hãy đợi một lát rồi thử lại." | "Too many tries. Wait a moment and try again.";
    err_overloaded: "Máy chủ đang bận. Hãy thử lại sau ít phút." | "The server is busy. Try again in a few minutes.";
    err_sealed: "Kho đang bị niêm phong." | "The vault is sealed.";
    err_reason_required: "Bí mật này cần có lý do khi xem." | "This secret needs a reason.";
    err_approval_required: "Bí mật này cần người thứ hai phê duyệt." | "This secret needs approval by a second person.";
    err_own_request: "Bạn không thể tự duyệt yêu cầu của mình." | "You cannot approve your own request.";
    err_expired: "Yêu cầu này đã hết hạn." | "This request has expired.";
    err_audit: "Máy chủ chưa ghi được nhật ký, vì vậy đã dừng thao tác. Hãy báo quản trị viên." | "The audit log could not be written, so the action was stopped. Tell an administrator.";
    err_disk: "Ổ đĩa của máy chủ gần đầy, vì vậy máy chủ không nhận thay đổi mới." | "The disk of the server is almost full, so it takes no new changes.";
    err_other: "Máy chủ gặp lỗi. Hãy thử lại, hoặc báo quản trị viên." | "The server had an error. Try again, or tell an administrator.";
    err_request: "Mã yêu cầu: {id}" | "Request id: {id}";

    // Start, setup, unseal
    unreachable_title: "Không kết nối được với máy chủ" | "The server cannot be reached";
    unreachable_text: "Hãy kiểm tra mạng và đường truyền VPN. Nếu địa chỉ máy chủ vừa đổi, hãy mở địa chỉ mới." | "Check the network and the VPN. If the address of the server has just changed, open the new one.";
    unseal_title: "Mở niêm phong" | "Unseal the vault";
    unseal_text: "Cần {n} mảnh khóa. Đã nhận {given}, còn thiếu {rest}." | "{n} key shares are needed. {given} received, {rest} to go.";
    unseal_side_title: "Kho đang bị niêm phong" | "The vault is sealed";
    unseal_side_text: "Dữ liệu vẫn an toàn và chưa ai đọc được, kể cả ứng dụng. Kho mở lại khi đủ mảnh khóa. Những người giữ khóa có thể nhập từ các máy khác nhau." | "The data is safe and nobody can read it, not even applications. The vault opens when enough key shares are entered. Key holders can use different computers.";
    unseal_auto_failed: "Máy chủ chưa tự mở được bằng TPM. Có thể phần cứng ảo hoặc phần khởi động đã thay đổi." | "The server could not open itself with the TPM. The virtual hardware or the boot files may have changed.";
    unseal_send: "Gửi mảnh khóa" | "Send share";
    unseal_share_ok: "Đã nhận mảnh khóa." | "Share received.";
    share: "Mảnh khóa" | "Key share";
    share_hint: "Mỗi người giữ khóa nhập mảnh của mình. Mỗi lần nhập một mảnh." | "Each key holder enters their own share, one at a time.";
    setup_title: "Thiết lập lần đầu" | "First setup";
    setup_text: "Bước này chỉ làm một lần. Máy chủ sẽ tạo khóa gốc và chia khóa thành nhiều mảnh." | "This is done once. The server creates the root key and splits it into shares.";
    setup_side_title: "Một khóa, nhiều người giữ" | "One key, several holders";
    setup_side_text: "Khóa gốc được chia thành nhiều mảnh. Không ai mở được kho một mình. Hãy mời đủ người giữ khóa trước khi bắt đầu." | "The root key is split into shares, so nobody can open the vault alone. Have all key holders ready before you start.";
    setup_code: "Mã thiết lập" | "Setup code";
    setup_code_hint: "Mã này hiện trên màn hình của máy chủ, để chỉ người có mặt tại máy mới thiết lập được." | "It is shown on the server console, so only someone at the machine can do the setup.";
    setup_shares: "Tổng số mảnh khóa" | "Number of shares";
    setup_threshold: "Số mảnh cần để mở" | "Shares needed to unseal";
    setup_counts_bad: "Tổng số mảnh từ 2 đến 16. Số mảnh cần để mở từ 2 đến tổng số mảnh." | "Use 2 to 16 shares, and need at least 2 and at most all of them.";
    setup_auto: "Tự mở khi máy chủ khởi động lại (cần TPM)" | "Unseal by itself after a restart (needs a TPM)";
    setup_auto_hint: "Tiện khi máy khởi động lại ban đêm. Bù lại, người lấy được cả máy ảo và TPM có thể mở kho." | "Useful for restarts at night. In return, someone who takes both the virtual machine and its TPM can open the vault.";
    setup_owner: "Tài khoản chủ sở hữu" | "Owner account";
    setup_owner_hint: "Tài khoản này nằm trong kho, dùng cho lần đăng nhập đầu tiên và khi khẩn cấp." | "This account lives in the vault. Use it for the first sign-in and in an emergency.";
    setup_send: "Tạo khóa và mở kho" | "Create the key and open the vault";
    shares_title: "Các mảnh khóa" | "The key shares";
    shares_text: "Trao mỗi mảnh cho một người. Hãy cất trong phong bì dán kín hoặc trình quản lý mật khẩu riêng, không lưu chung một nơi." | "Give each share to one person. Keep them in sealed envelopes or separate password managers, never in one place.";
    shares_once: "Trang này chỉ hiện một lần. Nếu mất quá nhiều mảnh, dữ liệu không thể khôi phục." | "This page is shown once. If too many shares are lost, the data cannot be recovered.";
    shares_kept: "Mọi mảnh khóa đã được trao cho người giữ" | "Every share is with its holder";
    shares_done: "Đến trang đăng nhập" | "Go to sign-in";

    // Sign-in
    signin_title: "Đăng nhập" | "Sign in";
    signin_side_title: "Kho bí mật nội bộ" | "Your secrets, on your own network";
    signin_side_text: "Mật khẩu, khóa và chứng chỉ của các hệ thống nằm trong mạng của bạn. Mọi lần xem đều được ghi vào nhật ký." | "Passwords, keys and certificates of your systems stay inside your network. Every view is written to the audit log.";
    signin_with: "Đăng nhập bằng {name}" | "Sign in with {name}";
    signin_send: "Đăng nhập" | "Sign in";
    or_domain: "hoặc dùng tài khoản miền" | "or use your domain account";
    domain_user: "Tài khoản miền (AD)" | "Domain account (AD)";
    username: "Tên đăng nhập" | "User name";
    password: "Mật khẩu" | "Password";
    sso_failed_ldap: "Đăng nhập một lần chưa thành công: hãy dùng tài khoản và mật khẩu Windows của bạn ở bên dưới, cách này không cần internet." | "Single sign-on did not work: use your Windows account and password below, which needs no internet.";
    sso_failed_no_ldap: "Đăng nhập một lần chưa thành công. Hãy thử lại, hoặc liên hệ quản trị viên." | "Single sign-on did not work. Try again, or contact an administrator.";
    no_methods: "Chưa cài đặt cách đăng nhập nào ngoài truy cập khẩn cấp." | "No sign-in method is set up except emergency access.";
    emergency_link: "Truy cập khẩn cấp" | "Emergency access";
    emergency_title: "Truy cập khẩn cấp" | "Emergency access";
    emergency_text: "Chỉ dùng tài khoản nội bộ khi các cách khác đều hỏng. Mỗi lần dùng đều gửi cảnh báo cho quản trị viên." | "Use a local account only when the other ways do not work. Every use alerts the administrators.";
    back_to_signin: "Quay lại các cách đăng nhập" | "Back to the sign-in options";
    totp_title: "Xác nhận bằng mã" | "Confirm with a code";
    totp_text: "Mở ứng dụng xác thực trên điện thoại và nhập mã 6 số." | "Open the authenticator app on your phone and enter the 6 digits.";
    totp_code: "Mã 6 số" | "6-digit code";
    enrol_title: "Đăng ký ứng dụng xác thực" | "Set up your authenticator app";
    enrol_text: "Tài khoản này chưa có ứng dụng xác thực. Hãy nhập mã dùng một lần do quản trị viên cấp." | "This account has no authenticator app yet. Enter the one-time code from an administrator.";
    enrol_code: "Mã dùng một lần" | "One-time code";
    enrol_code_hint: "Nhờ mã này, người lấy được mật khẩu của bạn cũng không thể đăng ký thay bạn." | "With this code, someone who has only your password cannot register in your place.";
    enrol_scan: "Quét mã này" | "Scan this code";
    enrol_scan_text: "Dùng ứng dụng xác thực trên điện thoại để quét." | "Use the authenticator app on your phone.";
    enrol_qr: "Mã QR cho ứng dụng xác thực" | "QR code for the authenticator app";
    enrol_by_hand: "Không quét được? Nhập khóa bằng tay" | "Cannot scan? Type the key";
    enrol_check: "Nhập mã đang hiện trong ứng dụng" | "Enter the code the app shows now";
    signed_out: "Bạn đã đăng xuất." | "You have signed out.";
    signed_out_idle: "Phiên đã đóng vì hết thời gian làm việc." | "The session was closed because its time ran out.";
    signed_out_ended: "Phiên làm việc đã hết. Hãy đăng nhập lại." | "The session has ended. Sign in again.";
    sign_out: "Đăng xuất" | "Sign out";
    sign_out_offline: "Không báo được cho máy chủ. Phiên sẽ tự hết hạn trên máy chủ." | "The server could not be told. The session ends there by itself.";
    idle_title: "Bạn còn làm việc không?" | "Are you still there?";
    idle_text: "Phiên làm việc sẽ đóng sau {n} giây." | "The session closes in {n} seconds.";
    idle_stay: "Tiếp tục làm việc" | "Stay signed in";
    step_up_title: "Xác nhận lại danh tính" | "Confirm it is you";
    step_up_text: "Việc này cần xác nhận mới. Hãy nhập mã từ ứng dụng xác thực." | "This action needs a fresh confirmation. Enter the code from your authenticator app.";
    step_up_sso: "Bạn chưa có ứng dụng xác thực?" | "No authenticator app?";
    step_up_sso_link: "Đăng nhập lại một lần" | "Sign in again";

    // Search
    search_open: "Tìm bí mật hoặc trang" | "Find a secret or a page";
    search_title: "Tìm nhanh" | "Quick search";
    search_hint: "Nhập tên bí mật hoặc tên trang" | "Type the name of a secret or a page";
    search_none: "Không có kết quả." | "Nothing found.";

    // Overview
    dash_lead: "Những việc cần xử lý và hoạt động trong 24 giờ qua." | "What needs attention, and the activity of the last 24 hours.";
    dash_attention: "Cần chú ý" | "Needs attention";
    dash_all_good: "Không có cảnh báo nào." | "There are no warnings.";
    dash_approvals: "Yêu cầu chờ duyệt" | "Waiting for approval";
    dash_rot_failed: "Lần đổi bị lỗi" | "Failed rotations";
    dash_rot_due: "Đến hạn đổi" | "Due for rotation";
    dash_expiring: "Sắp hết hạn" | "Expiring soon";
    dash_denied: "Lượt bị từ chối, 24 giờ" | "Denied, 24 hours";
    dash_reveals: "Lượt xem, 24 giờ" | "Views, 24 hours";
    dash_secrets: "Bí mật" | "Secrets";
    dash_machines: "Máy và ứng dụng" | "Machines";
    dash_recent: "Hoạt động gần đây" | "Recent activity";
    dash_all_audit: "Xem toàn bộ nhật ký" | "Open the audit log";
    sev_critical: "Nghiêm trọng" | "Critical";
    sev_warning: "Cảnh báo" | "Warning";
    sev_info: "Thông tin" | "Info";
    warn_tls: "Chứng chỉ của máy chủ sắp hết hạn." | "The certificate of this server expires soon.";
    warn_saml: "Chứng chỉ của nhà cung cấp đăng nhập một lần sắp hết hạn." | "A certificate of the single sign-on provider expires soon.";
    warn_disk: "Ổ đĩa đã dùng hơn 80%." | "The disk is more than 80% full.";
    warn_backup: "Đã lâu chưa có bản sao lưu mới." | "There has been no backup for a while.";
    warn_rotation: "Có mật khẩu chưa đổi được. Giá trị cũ vẫn dùng được." | "A password could not be changed. The old value still works.";
    warn_syslog: "Không gửi được nhật ký đến máy chủ syslog." | "The audit log cannot be sent to the syslog server.";
    warn_clock: "Đồng hồ của máy chủ bị lệch. Mã 6 số và đăng nhập một lần có thể không hoạt động." | "The clock of the server is off. 6-digit codes and single sign-on may fail.";
    warn_chain: "Chuỗi nhật ký không khớp. Có thể ai đó đã sửa nhật ký." | "The audit chain does not match. Someone may have changed the log.";

    // Columns
    col_name: "Tên" | "Name";
    col_kind: "Loại" | "Type";
    col_sensitivity: "Mức độ" | "Level";
    col_changed: "Thay đổi" | "Changed";
    col_created: "Tạo lúc" | "Created";
    col_time: "Thời gian" | "Time";
    col_who: "Người thực hiện" | "Who";
    col_action: "Việc" | "Action";
    col_target: "Đối tượng" | "Target";
    col_outcome: "Kết quả" | "Outcome";
    col_source: "Địa chỉ IP" | "IP address";
    col_state: "Trạng thái" | "State";
    col_system: "Hệ thống" | "System";
    col_addresses: "Địa chỉ được phép" | "Allowed addresses";
    col_signin: "Cách đăng nhập" | "Sign-in";
    col_last_used: "Dùng gần nhất" | "Last used";
    col_rights: "Quyền" | "Rights";
    col_display: "Tên hiển thị" | "Display name";
    col_seq: "Số thứ tự" | "Number";
    col_size: "Kích thước" | "Size";

    // Secrets
    secrets_lead: "Mật khẩu, khóa và chứng chỉ, sắp xếp theo thư mục." | "Passwords, keys and certificates, sorted in folders.";
    secret_add: "Thêm bí mật" | "Add secret";
    secret_edit: "Sửa bí mật" | "Edit secret";
    secret_details: "Chi tiết bí mật" | "Secret details";
    secrets_none: "Thư mục này chưa có bí mật" | "No secrets here yet";
    secrets_none_text: "Thêm bí mật đầu tiên, rồi cấp quyền cho nhóm cần dùng." | "Add the first one, then give access to the group that needs it.";
    folders: "Thư mục" | "Folders";
    folder: "Thư mục" | "Folder";
    all_folders: "Tất cả thư mục" | "All folders";
    all_kinds: "Mọi loại" | "All types";
    filter_text: "Lọc theo tên hoặc mô tả" | "Filter by name or description";
    needs_approval: "Cần phê duyệt" | "Needs approval";
    kind_login: "Tài khoản" | "Login";
    kind_service: "Tài khoản dịch vụ" | "Service account";
    kind_connection: "Chuỗi kết nối" | "Connection string";
    kind_api: "Khóa API" | "API key";
    kind_cert: "Chứng chỉ" | "Certificate";
    kind_ssh: "Khóa SSH" | "SSH key";
    kind_kv: "Khóa và giá trị" | "Key and value";
    kind_note: "Ghi chú" | "Note";
    sens_normal: "Thường" | "Normal";
    sens_high: "Cao" | "High";
    sens_critical: "Tối mật" | "Critical";
    secret_name_hint: "Ví dụ: erp/prod/sql-app. Dấu gạch chéo tạo thư mục." | "For example erp/prod/sql-app. Slashes make folders.";
    secret_name_bad: "Dùng chữ không dấu, số và các ký tự - _ . @ + =. Không để trống phần nào giữa các dấu gạch chéo." | "Use letters, digits and - _ . @ + =. No part between slashes may be empty.";
    value: "Giá trị" | "Value";
    values: "Giá trị" | "Values";
    value_name: "Tên ô" | "Field name";
    value_add: "Thêm ô" | "Add field";
    value_remove: "Bỏ ô này" | "Remove this field";
    value_generate: "Tạo mật khẩu 24 ký tự" | "Make a 24-character password";
    values_bad: "Mỗi ô cần một tên riêng và một giá trị." | "Every field needs its own name and a value.";
    values_replace: "Nhập giá trị mới" | "Enter new values";
    values_replace_hint: "Tạo một phiên bản mới. Nếu không chọn, giá trị đang lưu được giữ nguyên." | "This makes a new version. Without it the stored values stay.";
    random_failed: "Trình duyệt không tạo được số ngẫu nhiên." | "The browser could not make random numbers.";
    show_typed: "Hiện chữ đang nhập" | "Show what is typed";
    description: "Mô tả" | "Description";
    tags: "Nhãn" | "Tags";
    tags_hint: "Mỗi dòng một nhãn, ví dụ team=erp." | "One per line, for example team=erp.";
    expires: "Hết hạn" | "Expires";
    expires_hint: "Tính đến hết ngày này, theo giờ UTC." | "Until the end of this day, in UTC.";
    no_expiry: "Không hết hạn" | "No expiry";
    need_reason: "Phải ghi lý do khi xem" | "A reason is needed to view it";
    need_approval: "Phải có người thứ hai phê duyệt" | "A second person must approve";
    need_approval_hint: "Người yêu cầu không thể tự duyệt." | "Nobody can approve their own request.";
    critical_note: "Mỗi lần xem bí mật tối mật đều cần xác nhận lại danh tính." | "Viewing a critical secret always needs a fresh confirmation of identity.";
    facts: "Thông tin" | "Facts";
    versions: "Phiên bản" | "Versions";
    version_n: "Phiên bản {n}" | "Version {n}";
    value_masked: "Giá trị đang được ẩn" | "The value is hidden";
    value_shown: "Giá trị đang hiện" | "The value";
    hides_in: "Tự ẩn sau {n} giây" | "Hides in {n} s";
    reveal_not_allowed: "Bạn được xem thông tin nhưng không được xem giá trị." | "You may see the facts but not the values.";
    reason: "Lý do" | "Reason";
    reason_title: "Vì sao bạn cần xem?" | "Why do you need it?";
    reason_copy_title: "Vì sao bạn cần chép?" | "Why do you need a copy?";
    reason_text: "Lý do được ghi vào nhật ký cùng tên của bạn." | "The reason is written to the audit log with your name.";
    reason_hint: "Ví dụ: xử lý sự cố INC-1042 trên máy chủ kế toán." | "For example: working on incident INC-1042 on the accounting server.";
    reason_short: "Hãy ghi ít nhất 5 ký tự." | "Write at least 5 characters.";
    approval_needed: "Cần người thứ hai phê duyệt" | "A second person must approve";
    approval_needed_text: "Gửi yêu cầu kèm lý do. Khi được duyệt, bạn xem được trong thời gian giới hạn." | "Send a request with a reason. After approval you can view it for a limited time.";
    approval_send: "Gửi yêu cầu" | "Send request";
    approval_sent: "Đã gửi yêu cầu. Hãy mở lại bí mật này khi được duyệt." | "The request is sent. Open this secret again after the approval.";
    secret_remove_title: "Xóa bí mật này?" | "Remove this secret?";
    secret_remove_text: "Ứng dụng sẽ không đọc được nữa. Quản trị viên vẫn khôi phục được." | "Applications can no longer read it. An administrator can restore it.";
    secret_removed: "Đã xóa bí mật." | "The secret is removed.";
    secret_is_removed: "Bí mật này đã bị xóa." | "This secret has been removed.";

    // Approvals
    approvals_lead: "Yêu cầu xem những bí mật cần hai người." | "Requests to view secrets that need two people.";
    approvals_done: "Đã xử lý" | "Decided";
    approvals_none: "Không có yêu cầu nào" | "No requests";
    approvals_none_text: "Khi có người xin xem bí mật cần phê duyệt, yêu cầu sẽ hiện ở đây." | "When someone asks to view a secret that needs approval, the request appears here.";
    asked_by: "{name} yêu cầu lúc" | "Asked by {name},";
    decided_by: "{name} đã quyết định" | "Decided by {name}";
    open_until: "xem được đến" | "open until";
    own_request: "Yêu cầu của bạn. Người khác sẽ duyệt." | "Your own request. Someone else decides.";
    approve: "Duyệt" | "Approve";
    refuse: "Từ chối" | "Refuse";
    approve_title: "Duyệt yêu cầu này?" | "Approve this request?";
    refuse_title: "Từ chối yêu cầu này?" | "Refuse this request?";
    approved_ok: "Đã duyệt yêu cầu." | "The request is approved.";
    refused_ok: "Đã từ chối yêu cầu." | "The request is refused.";
    release_for: "Cho xem trong" | "Open for";
    min_15: "15 phút" | "15 minutes";
    min_30: "30 phút" | "30 minutes";
    min_60: "1 giờ" | "1 hour";
    min_240: "4 giờ" | "4 hours";
    note: "Lời nhắn" | "Note";
    app_waiting: "Đang chờ" | "Waiting";
    app_approved: "Đã duyệt" | "Approved";
    app_refused: "Đã từ chối" | "Refused";
    app_expired: "Hết hạn" | "Expired";

    // Machines
    machines_lead: "Danh tính của máy chủ và ứng dụng được đọc bí mật." | "Identities of servers and applications that read secrets.";
    machine_add: "Thêm máy" | "Add machine";
    machine_edit: "Sửa máy" | "Edit machine";
    machines_none: "Chưa có máy nào" | "No machines yet";
    machines_none_text: "Thêm một danh tính cho mỗi ứng dụng, rồi cấp quyền đọc cho danh tính đó." | "Add one identity per application, then give it access.";
    machine_name_hint: "Ví dụ: erp-web-01. Mỗi ứng dụng nên có danh tính riêng." | "For example erp-web-01. Give each application its own identity.";
    machine_cidr_hint: "Mỗi dòng một dải mạng hoặc một địa chỉ. Để trống nghĩa là mọi địa chỉ." | "One subnet or address per line. Empty means any address.";
    machine_certs: "Dấu vân tay chứng chỉ (SHA-256)" | "Certificate fingerprints (SHA-256)";
    machine_certs_hint: "Dùng khi máy đăng nhập bằng chứng chỉ thay cho mật mã." | "For machines that sign in with a client certificate instead of a secret.";
    machine_ttl: "Thời hạn của thẻ, tính bằng giây" | "Token lifetime in seconds";
    machine_ttl_hint: "Hết hạn này, máy phải đăng nhập lại. 900 giây là 15 phút." | "After this the machine signs in again. 900 seconds is 15 minutes.";
    machine_ttl_bad: "Nhập từ 60 đến 86400 giây." | "Enter 60 to 86400 seconds.";
    machine_on_hint: "Khi tắt, máy này bị từ chối ngay." | "When off, this machine is refused at once.";
    machine_renew: "Cấp khóa mới" | "New credentials";
    machine_renew_hint: "Khóa cũ ngừng hoạt động ngay khi có khóa mới." | "The old credentials stop working at once.";
    machine_remove_title: "Xóa máy này?" | "Remove this machine?";
    machine_remove_text: "Ứng dụng dùng danh tính này sẽ không đọc được bí mật nữa." | "Applications that use this identity can no longer read secrets.";
    any_address: "Mọi địa chỉ" | "Any address";
    with_cert: "Chứng chỉ" | "Certificate";
    with_secret: "Mật mã" | "Secret";
    access_key: "Khóa truy cập (AWS)" | "Access key (AWS)";
    cred_role: "Mã vai trò (role_id)" | "Role id (role_id)";
    cred_secret: "Mật mã (secret_id)" | "Secret id (secret_id)";
    cred_aws_secret: "Khóa truy cập bí mật (AWS)" | "Secret access key (AWS)";
    once_title: "Khóa của máy này" | "Credentials of this machine";
    once_text: "Các giá trị này chỉ hiện một lần. Hãy đưa vào cấu hình của ứng dụng ngay bây giờ." | "These values are shown once. Put them into the configuration of the application now.";
    once_kept: "Tôi đã cất các giá trị này" | "I have stored these values";
    samples_title: "Mã mẫu" | "Code samples";
    samples_text: "Mã đã có sẵn địa chỉ của máy chủ này. Khóa luôn được đọc từ biến môi trường, không ghi trong mã." | "The address of this server is filled in. Credentials are always read from environment variables, never written in the code.";
    samples_way: "Cách gọi" | "Way";
    samples_lang: "Ngôn ngữ lập trình" | "Programming language";
    sample_secret: "Tên bí mật" | "Name of the secret";
    way_rest: "REST" | "REST";
    way_aws: "AWS SDK" | "AWS SDK";
    way_rest_text: "Đăng nhập lấy thẻ ngắn hạn, rồi đọc giá trị hiện tại." | "Sign in for a short token, then read the current value.";
    way_aws_text: "Mã đang dùng AWS Secrets Manager chỉ cần đổi địa chỉ máy chủ. Vùng (region) dùng để ký và không đổi kết quả." | "Code that uses AWS Secrets Manager only needs another endpoint address. The region is used for signing and does not change the result.";
    trust_windows: "Nhập chứng chỉ CA của kho vào mục Trusted Root của Windows, hoặc kho chứng chỉ của Linux." | "Import the CA certificate of the vault into the Trusted Root store of Windows, or the certificate store of Linux.";
    trust_java: "Nhập chứng chỉ CA của kho vào truststore của Java bằng keytool." | "Import the CA certificate of the vault into the Java truststore with keytool.";
    trust_python: "Đặt biến SRV_CA_FILE là đường dẫn đến tệp chứng chỉ CA của kho." | "Set SRV_CA_FILE to the path of the CA certificate of the vault.";
    trust_node: "Đặt biến NODE_EXTRA_CA_CERTS là đường dẫn đến tệp chứng chỉ CA của kho." | "Set NODE_EXTRA_CA_CERTS to the path of the CA certificate of the vault.";
    trust_curl: "Đặt biến SRV_CA_FILE là đường dẫn đến chứng chỉ CA của kho. Cần curl 8.3 trở lên và jq." | "Set SRV_CA_FILE to the path of the CA certificate of the vault. Needs curl 8.3 or newer, and jq.";

    // Rotation
    rotation_lead: "Kho tự đổi mật khẩu trên hệ thống đích và thử lại trước khi dùng." | "The vault changes passwords on the target system and tests them before use.";
    rotations_none: "Chưa có bí mật nào tự đổi" | "No secret is rotated yet";
    rotations_none_text: "Mở một bí mật và chọn Lịch đổi để bắt đầu." | "Open a secret and choose Plan to start.";
    rotation_open: "Lịch đổi" | "Plan";
    rotation_plan: "Lịch đổi mật khẩu" | "Rotation plan";
    rotation_none: "Bí mật này chưa được tự đổi." | "This secret is not rotated.";
    rotation_strategy: "Cách đổi" | "Method";
    rotation_days: "Đổi sau mỗi (ngày)" | "Change every (days)";
    password_length: "Độ dài mật khẩu" | "Password length";
    rotation_window: "Chỉ đổi trong khung giờ" | "Change only in a time window";
    window_from: "Bắt đầu lúc (giờ)" | "Start hour";
    window_hours: "Kéo dài (giờ)" | "Length in hours";
    window_text: "Từ {from} đến {to}, theo giờ của máy chủ." | "From {from} to {to}, in the time zone of the server.";
    rotation_after: "Đổi sau khi có người xem" | "Change after someone has viewed it";
    rotation_after_hint: "Mật khẩu người đã thấy sẽ hết tác dụng." | "A password a person has seen stops working.";
    rotation_bad: "Ngày: 1 đến 3650. Độ dài: 16 đến 128. Giờ bắt đầu: 0 đến 23. Kéo dài: 1 đến 24 giờ." | "Days: 1 to 3650. Length: 16 to 128. Start: 0 to 23. Window: 1 to 24 hours.";
    rotate_now: "Đổi ngay" | "Change now";
    rotate_now_text: "Đổi mật khẩu này ngay bây giờ, ngoài lịch." | "Change this password now, outside the plan.";
    rotation_started: "Đã bắt đầu đổi mật khẩu." | "The change has started.";
    strat_single: "Một tài khoản" | "One account";
    strat_two: "Hai tài khoản luân phiên" | "Two accounts in turn";
    strat_single_hint: "Đơn giản nhất. Kết nối mới có thể lỗi trong vài giây khi đang đổi." | "The simplest way. New connections may fail for a few seconds during the change.";
    strat_two_hint: "Không gián đoạn. Cần hai tài khoản có quyền như nhau trên hệ thống đích." | "No interruption. Needs two accounts with the same rights on the target.";
    last_success: "Lần đổi gần nhất" | "Last change";
    next_run: "Lần tới" | "Next change";
    rot_idle: "Theo lịch" | "Planned";
    rot_pending: "Đang chuẩn bị" | "Preparing";
    rot_set: "Đã đặt, đang thử" | "Set, testing";
    rot_tested: "Đã thử xong" | "Tested";
    rot_finished: "Đã đổi" | "Done";
    rot_failed: "Bị lỗi" | "Failed";
    targets: "Hệ thống đích" | "Target systems";
    target: "Hệ thống đích" | "Target system";
    targets_text: "Những hệ thống mà kho có thể đổi mật khẩu." | "Systems on which the vault can change passwords.";
    targets_none: "Chưa có hệ thống đích" | "No target systems yet";
    targets_none_text: "Thêm máy chủ cơ sở dữ liệu, máy Linux hoặc Active Directory." | "Add a database server, a Linux machine or Active Directory.";
    targets_needed: "Trước tiên hãy thêm một hệ thống đích." | "Add a target system first.";
    target_add: "Thêm hệ thống" | "Add system";
    target_edit: "Sửa hệ thống" | "Edit system";
    target_admin: "Tài khoản dùng để đổi" | "Account that makes the change";
    target_admin_none: "Chính tài khoản đó tự đổi" | "Each account changes its own password";
    target_admin_hint: "Chọn một bí mật có quyền đổi mật khẩu của tài khoản khác." | "Choose a secret that may change the passwords of other accounts.";
    target_options: "Tùy chọn" | "Options";
    target_options_hint: "Mỗi dòng một mục, ví dụ instance=PROD." | "One per line, for example instance=PROD.";
    target_remove_title: "Xóa hệ thống này?" | "Remove this system?";
    target_remove_text: "Các mật khẩu trên hệ thống này sẽ không được tự đổi nữa." | "Passwords on this system are no longer changed.";
    host: "Tên máy hoặc địa chỉ" | "Host name or address";
    port: "Cổng" | "Port";
    host_bad: "Nhập tên máy hoặc địa chỉ IP, và cổng từ 1 đến 65535." | "Enter a host name or IP address, and a port from 1 to 65535.";
    drv_mssql: "SQL Server" | "SQL Server";
    drv_postgres: "PostgreSQL" | "PostgreSQL";
    drv_mysql: "MySQL" | "MySQL";
    drv_ad: "Active Directory" | "Active Directory";
    drv_linux: "Linux (SSH)" | "Linux (SSH)";
    drv_webhook: "Webhook" | "Webhook";

    // Audit
    audit_lead: "Ai đã làm gì, lúc nào, từ đâu. Không ai sửa được nhật ký mà không để lại dấu vết." | "Who did what, when and from where. The log cannot be changed without leaving a trace.";
    audit_none: "Không có bản ghi nào" | "No records";
    audit_none_text: "Không có hoạt động nào khớp với bộ lọc." | "No activity matches the filters.";
    audit_record: "Bản ghi" | "Audit record";
    export: "Xuất tệp" | "Export";
    exported: "Đã xuất nhật ký." | "The log is exported.";
    from_day: "Từ ngày" | "From";
    to_day: "Đến ngày" | "To";
    chain_ok: "Chuỗi nhật ký còn nguyên. Đã kiểm tra {n} bản ghi." | "The audit chain is intact. {n} records checked.";
    chain_bad: "Chuỗi nhật ký bị đứt từ bản ghi số {n}. Hãy giữ nguyên hệ thống và báo người phụ trách an ninh." | "The audit chain is broken from record {n}. Leave the system as it is and tell the security team.";
    chain_check: "Kiểm tra lại" | "Check again";
    last_checkpoint: "Điểm ký gần nhất" | "Last signed point";
    request_id: "Mã yêu cầu" | "Request id";
    hash: "Mã băm" | "Hash";
    prev_hash: "Mã băm trước đó" | "Previous hash";
    out_success: "Thành công" | "Success";
    out_denied: "Bị từ chối" | "Denied";
    out_failure: "Bị lỗi" | "Failed";
    act_reveal: "Xem giá trị" | "Viewed a value";
    act_create: "Tạo bí mật" | "Created a secret";
    act_update: "Sửa bí mật" | "Changed a secret";
    act_delete: "Xóa bí mật" | "Removed a secret";
    act_restore: "Khôi phục bí mật" | "Restored a secret";
    act_app_read: "Ứng dụng đọc" | "Read by an application";
    act_sign_in: "Đăng nhập" | "Signed in";
    act_sign_out: "Đăng xuất" | "Signed out";
    act_step_up: "Xác nhận danh tính" | "Confirmed identity";
    act_ask: "Xin phê duyệt" | "Asked for approval";
    act_decide: "Quyết định yêu cầu" | "Decided a request";
    act_rotate: "Đổi mật khẩu" | "Changed a password";
    act_policy: "Đổi quyền" | "Changed access";
    act_network: "Đổi mạng" | "Changed the network";
    act_settings: "Đổi cài đặt" | "Changed settings";
    act_backup: "Sao lưu" | "Made a backup";
    act_seal: "Niêm phong" | "Sealed";
    act_unseal: "Mở niêm phong" | "Unsealed";
    act_export: "Xuất nhật ký" | "Exported the log";
    auth_saml: "Đăng nhập một lần" | "Single sign-on";
    auth_ldap: "Tài khoản miền" | "Domain account";
    auth_break_glass: "Truy cập khẩn cấp" | "Emergency access";
    auth_machine_secret: "Mật mã của máy" | "Machine secret";
    auth_machine_cert: "Chứng chỉ của máy" | "Machine certificate";
    auth_sigv4: "Chữ ký AWS" | "AWS signature";
    auth_console: "Màn hình máy chủ" | "Server console";

    // Access
    access_lead: "Mặc định không ai có quyền. Mỗi dòng cấp quyền cho một nhóm, một người hoặc một máy." | "Nobody has access by default. Each line gives rights to a group, a person or a machine.";
    grants: "Quyền theo thư mục" | "Grants";
    grants_text: "Quyền trên một thư mục có hiệu lực với mọi thư mục con." | "Rights on a folder also count for the folders below it.";
    grants_none: "Chưa cấp quyền cho ai" | "No access has been given";
    grants_none_text: "Hãy cấp quyền cho nhóm đầu tiên." | "Give the first group its rights.";
    grant_add: "Cấp quyền" | "Give access";
    grant_edit: "Sửa quyền" | "Edit access";
    grant_subject: "Mã nhóm, tài khoản hoặc tên máy" | "Group id, account or machine name";
    grant_subject_hint: "Nhóm SAML: mã nhóm hoặc vai trò. Nhóm LDAP: DN đầy đủ." | "SAML group: its id or role. LDAP group: the full DN.";
    grant_shown: "Tên dễ đọc" | "Readable name";
    grant_scope: "Phạm vi" | "Scope";
    grant_folder_hint: "Ví dụ: erp/prod. Để trống nghĩa là tất cả thư mục." | "For example erp/prod. Empty means all folders.";
    grant_caps_bad: "Chọn ít nhất một quyền." | "Choose at least one right.";
    grant_remove_title: "Thu hồi quyền này?" | "Take this access away?";
    grant_remove_text: "Thay đổi có hiệu lực ngay, kể cả với phiên đang mở." | "This takes effect at once, also for open sessions.";
    on_folder: "Thư mục" | "Folder";
    system_role: "Vai trò hệ thống" | "System role";
    whole_system: "Toàn hệ thống" | "Whole system";
    cap_list: "Thấy tên" | "See names";
    cap_reveal: "Xem giá trị" | "View values";
    cap_use: "Ứng dụng đọc" | "Read by applications";
    cap_write: "Tạo và sửa" | "Create and edit";
    cap_rotate: "Đổi mật khẩu" | "Rotate";
    cap_manage: "Quản lý" | "Manage";
    role_owner: "Chủ sở hữu" | "Owner";
    role_admin: "Quản trị viên" | "Administrator";
    role_operator: "Vận hành" | "Operator";
    role_auditor: "Kiểm toán" | "Auditor";
    role_owner_text: "Làm được mọi việc, gồm cả truy cập khẩn cấp và khôi phục." | "Can do everything, including emergency access and restore.";
    role_admin_text: "Cài đặt hệ thống và cấp quyền. Không xem được giá trị nếu chưa được cấp quyền." | "Sets up the system and gives access. Cannot view values without a grant.";
    role_operator_text: "Theo dõi, sao lưu và đổi mật khẩu." | "Watches the system, makes backups and rotates passwords.";
    role_auditor_text: "Chỉ đọc nhật ký." | "Reads the audit log only.";
    sub_saml: "Nhóm SAML" | "SAML group";
    sub_ldap: "Nhóm LDAP" | "LDAP group";
    sub_user: "Người dùng" | "User";
    sub_machine: "Máy" | "Machine";
    local_accounts: "Tài khoản nội bộ" | "Local accounts";
    accounts_text: "Chỉ dùng khi khẩn cấp. Hãy giữ ít nhất hai tài khoản và cất mật khẩu ngoài kho này." | "For emergencies only. Keep at least two, and store their passwords outside this vault.";
    accounts_none: "Chưa có tài khoản nội bộ" | "No local accounts";
    accounts_none_text: "Thêm một tài khoản để vẫn vào được khi các cách đăng nhập khác hỏng." | "Add one, so you can still get in when the other sign-in ways fail.";
    account_add: "Thêm tài khoản" | "Add account";
    account_edit: "Sửa tài khoản" | "Edit account";
    account_remove_title: "Xóa tài khoản này?" | "Remove this account?";
    account_remove_text: "Tài khoản này không đăng nhập được nữa." | "This account can no longer sign in.";
    second_factor: "Ứng dụng xác thực" | "Authenticator app";
    totp_ready: "Đã đăng ký" | "Set up";
    totp_missing: "Chưa đăng ký" | "Not set up";
    password_again: "Nhập lại mật khẩu" | "Password again";
    password_new: "Mật khẩu mới" | "New password";
    password_keep: "Để trống để giữ mật khẩu cũ. Mật khẩu mới cần ít nhất 14 ký tự." | "Leave empty to keep the old one. A new one needs at least 14 characters.";
    password_rule: "Ít nhất 14 ký tự. Một câu dài dễ nhớ hơn ký tự lạ." | "At least 14 characters. A long phrase is easier than odd characters.";
    password_short: "Mật khẩu cần ít nhất 14 ký tự." | "The password needs at least 14 characters.";
    password_differs: "Hai mật khẩu không giống nhau." | "The two passwords differ.";
    enrol_make: "Cấp mã đăng ký" | "Enrolment code";
    enrol_make_text: "Mã dùng một lần để một người đăng ký ứng dụng xác thực." | "A one-time code that lets a person set up an authenticator app.";
    enrol_make_send: "Tạo mã" | "Create code";
    enrol_made_text: "Hãy trao mã này trực tiếp hoặc qua điện thoại, không gửi cùng nơi với mật khẩu." | "Hand this over in person or by phone, not over the same channel as the password.";

    // Settings
    settings_lead: "Cách đăng nhập, mạng, chứng chỉ, chuyển nhật ký và nhận diện." | "Sign-in, network, certificate, log forwarding and branding.";
    set_saml: "Đăng nhập một lần (SAML)" | "Single sign-on (SAML)";
    set_ldap: "Tài khoản miền (LDAP)" | "Domain accounts (LDAP)";
    set_session: "Phiên làm việc" | "Sessions";
    set_network: "Mạng" | "Network";
    set_ntp: "Giờ hệ thống" | "Time";
    set_firewall: "Tường lửa" | "Firewall";
    set_tls: "Chứng chỉ máy chủ" | "Server certificate";
    set_syslog: "Chuyển nhật ký" | "Log forwarding";
    set_branding: "Nhận diện" | "Branding";
    test: "Thử kết nối" | "Test";
    test_ok: "Hoạt động tốt." | "It works.";
    test_bad: "Chưa hoạt động." | "It does not work.";
    keep_empty: "Để trống để giữ giá trị đang lưu." | "Leave empty to keep the stored value.";
    ca_pem: "Chứng chỉ CA (PEM)" | "CA certificate (PEM)";
    ca_hint: "Kho chỉ kết nối khi chứng chỉ của máy đích do CA này cấp." | "The vault connects only if the certificate of the other side was issued by this CA.";
    saml_lead: "Người dùng đăng nhập bằng Microsoft Entra ID hoặc nhà cung cấp SAML 2.0 khác. Máy chủ này không cần internet." | "People sign in with Microsoft Entra ID or another SAML 2.0 provider. This server needs no internet.";
    saml_on: "Cho phép đăng nhập một lần" | "Allow single sign-on";
    saml_label: "Tên trên nút đăng nhập" | "Name on the sign-in button";
    saml_label_hint: "Ví dụ: Microsoft." | "For example Microsoft.";
    saml_entity: "Mã thực thể (Entity ID)" | "Entity ID";
    saml_entity_hint: "Nhập giống hệt ở phía nhà cung cấp." | "Enter the same value at the provider.";
    saml_acs: "Địa chỉ nhận kết quả (ACS URL)" | "Answer address (ACS URL)";
    saml_acs_hint: "Phải dùng tên máy chủ mà trình duyệt của người dùng mở được." | "It must use a host name that the browsers of your users can open.";
    saml_xml: "Tệp metadata của nhà cung cấp (XML)" | "Provider metadata (XML)";
    saml_xml_hint: "Dán nội dung tệp Federation Metadata XML." | "Paste the content of the Federation Metadata XML file.";
    saml_own_xml: "Tải metadata của máy chủ này" | "Download the metadata of this server";
    saml_certs: "Chứng chỉ ký của nhà cung cấp hết hạn" | "Provider certificates expire";
    saml_group: "Thuộc tính chứa nhóm" | "Attribute with the groups";
    saml_group_hint: "Với Entra ID, hãy dùng vai trò ứng dụng, hoặc các nhóm được gán cho ứng dụng. Entra không gửi danh sách khi người dùng có hơn 150 nhóm." | "With Entra ID use app roles, or groups assigned to the application. Entra sends no list for people with more than 150 groups.";
    ldap_lead: "Dùng khi không đăng nhập một lần được. Người dùng nhập mật khẩu Windows và mã 6 số." | "For when single sign-on is not available. People use their Windows password and a 6-digit code.";
    ldap_mode: "Khi nào cho dùng" | "When it is offered";
    ldap_always: "Luôn cho phép" | "Always";
    ldap_admin: "Khi quản trị viên bật" | "When an administrator turns it on";
    ldap_off: "Tắt" | "Off";
    ldap_urls: "Máy chủ LDAP" | "LDAP servers";
    ldap_urls_hint: "Mỗi dòng một máy, ví dụ ldaps://dc01.corp.example:636. Kho thử lần lượt từ trên xuống." | "One per line, for example ldaps://dc01.corp.example:636. They are tried from top to bottom.";
    ldap_start_tls: "Dùng StartTLS với địa chỉ ldap://" | "Use StartTLS with ldap:// addresses";
    ldap_urls_bad: "Cần ít nhất một địa chỉ bắt đầu bằng ldaps://. Chỉ dùng ldap:// khi bật StartTLS." | "Enter at least one address that starts with ldaps://. Use ldap:// only with StartTLS.";
    ldap_bind: "Tài khoản tra cứu (DN)" | "Lookup account (DN)";
    ldap_password: "Mật khẩu của tài khoản tra cứu" | "Password of the lookup account";
    ldap_base: "Nơi tìm người dùng (DN)" | "Where to look for people (DN)";
    ldap_filter: "Bộ lọc người dùng" | "User filter";
    ldap_filter_hint: "{user} là tên người dùng nhập vào, ví dụ (sAMAccountName={user})." | "{user} stands for the typed name, for example (sAMAccountName={user}).";
    ldap_filter_bad: "Bộ lọc phải có {user}." | "The filter must contain {user}.";
    ldap_groups: "Nơi tìm nhóm (DN)" | "Where to look for groups (DN)";
    session_lead: "Khi nào người dùng phải đăng nhập lại." | "When people have to sign in again.";
    session_idle: "Đóng khi không dùng (phút)" | "Close when unused (minutes)";
    session_hours: "Dài nhất (giờ)" | "Longest session (hours)";
    session_step: "Xác nhận danh tính có hiệu lực (phút)" | "A fresh confirmation counts for (minutes)";
    session_bad: "Không dùng: 3 đến 60 phút. Dài nhất: 1 đến 24 giờ. Xác nhận: 1 đến 15 phút." | "Unused: 3 to 60 minutes. Longest: 1 to 24 hours. Confirmation: 1 to 15 minutes.";
    ntp_lead: "Giờ đúng cần cho mã 6 số, đăng nhập một lần và nhật ký." | "The right time matters for 6-digit codes, single sign-on and the audit log.";
    ntp_servers: "Máy chủ giờ (NTP)" | "Time servers (NTP)";
    firewall_lead: "Những mạng được phép kết nối đến máy chủ này." | "Networks that may connect to this server.";
    firewall_warn: "Hãy chắc chắn máy tính của bạn nằm trong các mạng này. Nếu không, bạn chỉ sửa được trên màn hình của máy chủ." | "Make sure your own computer is in one of these networks. Otherwise only the server console can undo it.";
    firewall_ui: "Mạng của người dùng" | "Networks of people";
    firewall_apps: "Mạng của ứng dụng" | "Networks of applications";
    firewall_admins: "Mạng của quản trị viên" | "Networks of administrators";
    subnets_hint: "Mỗi dòng một dải mạng, ví dụ 10.0.0.0/8. Để trống nghĩa là mọi địa chỉ." | "One subnet per line, for example 10.0.0.0/8. Empty means any address.";
    subnet_bad: "Có dòng không phải là dải mạng hoặc địa chỉ IP." | "A line is not a subnet or an IP address.";
    syslog_lead: "Gửi bản sao nhật ký đến hệ thống giám sát, qua TLS." | "Send a copy of the audit log to your monitoring system, over TLS.";
    syslog_on: "Gửi nhật ký" | "Forward the log";

    // Network
    net_lead: "Thay đổi chỉ được giữ khi bạn xác nhận từ địa chỉ mới trong 120 giây." | "A change is kept only if you confirm it from the new address within 120 seconds.";
    net_host: "Tên máy chủ" | "Host name";
    net_dhcp: "Nhận địa chỉ tự động (DHCP)" | "Get the address automatically (DHCP)";
    net_dhcp_hint: "Máy chủ nên có địa chỉ cố định, vì ứng dụng tìm đến địa chỉ này." | "A fixed address is better, because applications depend on it.";
    net_address: "Địa chỉ IPv4 và mặt nạ" | "IPv4 address and mask";
    net_address_hint: "Ví dụ: 10.0.0.20/24." | "For example 10.0.0.20/24.";
    net_gateway: "Cổng mặc định (gateway)" | "Gateway";
    net_dns: "Máy chủ DNS" | "DNS servers";
    net_search: "Tên miền tìm kiếm" | "Search domains";
    net_vlan: "VLAN" | "VLAN";
    net_vlan_hint: "Từ 1 đến 4094. Để trống nếu không dùng." | "1 to 4094. Leave empty if not used.";
    net_check: "Xem lại thay đổi" | "Review the change";
    net_apply_title: "Áp dụng thay đổi mạng?" | "Apply the network change?";
    net_apply_text: "Kết nối này có thể bị ngắt. Hãy mở địa chỉ mới và xác nhận trong 120 giây, nếu không máy chủ sẽ quay về cài đặt cũ." | "This connection may be cut. Open the new address and confirm within 120 seconds, or the server goes back to the old settings.";
    net_apply: "Áp dụng" | "Apply";
    net_pending_elsewhere: "Có một thay đổi mạng đang chờ xác nhận." | "A network change is waiting for its confirmation.";
    net_wait_title: "Xác nhận từ địa chỉ mới" | "Confirm from the new address";
    net_wait_left: "Còn {n} giây trước khi quay về cài đặt cũ." | "{n} seconds until the old settings return.";
    net_wait_text: "Mở địa chỉ mới rồi chọn Giữ cài đặt mới." | "Open the new address and choose Keep the new settings.";
    net_wait_open: "Mở địa chỉ mới" | "Open the new address";
    net_wait_cert: "Trình duyệt có thể cảnh báo về chứng chỉ, vì chứng chỉ vừa được cấp lại cho địa chỉ mới." | "The browser may warn about the certificate, because it has just been reissued for the new address.";
    net_wait_dhcp: "Địa chỉ mới do DHCP cấp và chưa biết ở đây. Hãy xem địa chỉ và xác nhận trên màn hình của máy chủ." | "DHCP gives the new address, so it is not known here. Read it and confirm on the server console.";
    net_over_title: "Đã hết thời gian" | "The time is over";
    net_over_text: "Nếu chưa ai xác nhận, máy chủ đã quay về cài đặt cũ. Nếu bạn đã xác nhận, hãy tiếp tục ở địa chỉ mới." | "If nobody confirmed, the server is back on the old settings. If you did confirm, continue at the new address.";
    net_over_back: "Quay lại cài đặt mạng" | "Back to the network settings";
    net_confirm_title: "Giữ cài đặt mạng mới?" | "Keep the new network settings?";
    net_confirm_text: "Bạn đã mở được máy chủ tại địa chỉ mới. Hãy xác nhận để giữ địa chỉ này." | "You have reached the server at its new address. Confirm to keep it.";
    net_confirm_send: "Giữ cài đặt mới" | "Keep the new settings";
    net_confirm_side: "Địa chỉ mới hoạt động" | "The new address works";
    net_confirm_side_text: "Nếu không xác nhận trong 120 giây, máy chủ tự quay về địa chỉ cũ." | "Without a confirmation within 120 seconds the server returns to the old address by itself.";
    net_confirmed_title: "Đã giữ cài đặt mới" | "The new settings are kept";
    net_confirmed_text: "Hãy cập nhật dấu trang, DNS và cấu hình của các ứng dụng sang địa chỉ này." | "Update bookmarks, DNS and the configuration of your applications to this address.";
    go_to_sign_in: "Đến trang đăng nhập" | "Go to sign-in";
    net_bad_host: "Tên máy chủ chỉ dùng chữ không dấu, số, dấu gạch ngang và dấu chấm." | "The host name may only have letters, digits, dashes and dots.";
    net_bad_address: "Nhập địa chỉ kèm mặt nạ, ví dụ 10.0.0.20/24." | "Enter the address with its mask, for example 10.0.0.20/24.";
    net_bad_bits: "Đây là địa chỉ mạng hoặc địa chỉ quảng bá, không dùng cho máy chủ được." | "This is the network or broadcast address, which a server cannot use.";
    net_bad_gateway: "Gateway phải là một địa chỉ khác trong cùng mạng." | "The gateway must be another address in the same network.";
    net_bad_dns: "Máy chủ DNS phải là địa chỉ IP." | "DNS servers must be IP addresses.";
    net_bad_ntp: "Máy chủ giờ phải là địa chỉ IP hoặc tên máy." | "Time servers must be IP addresses or host names.";
    net_bad_vlan: "VLAN phải là số từ 1 đến 4094." | "The VLAN must be a number from 1 to 4094.";

    // Certificate
    tls_lead: "Chứng chỉ mà trình duyệt và ứng dụng thấy khi kết nối." | "The certificate that browsers and applications see.";
    tls_subject: "Tên chính" | "Subject";
    tls_issuer: "Nơi cấp" | "Issuer";
    tls_internal: "CA nội bộ của kho" | "Internal CA of the vault";
    tls_names: "Các tên và địa chỉ" | "Names and addresses";
    tls_until: "Có hiệu lực đến" | "Valid until";
    tls_fingerprint: "Dấu vân tay SHA-256" | "SHA-256 fingerprint";
    tls_fine: "Còn hạn" | "Valid";
    tls_soon: "Sắp hết hạn" | "Expires soon";
    tls_csr: "Tạo yêu cầu cấp chứng chỉ" | "Make a request";
    tls_csr_text: "Gửi yêu cầu này cho CA của công ty, ví dụ AD CS. Khóa riêng không rời khỏi máy chủ." | "Give this request to your company CA, for example AD CS. The private key never leaves the server.";
    tls_csr_make: "Tạo yêu cầu" | "Create request";
    tls_csr_done: "Chép yêu cầu này gửi cho CA, rồi nhập chứng chỉ nhận được." | "Copy this request to the CA, then import the certificate you get back.";
    tls_import: "Nhập chứng chỉ" | "Import certificate";
    tls_import_text: "Chứng chỉ mới được dùng ngay, không cần khởi động lại." | "The new certificate is used at once, without a restart.";
    tls_imported: "Đã đổi chứng chỉ." | "The certificate is changed.";
    tls_form: "Dạng tệp" | "Format";
    tls_cert: "Chứng chỉ và chuỗi cấp" | "Certificate and chain";
    tls_cert_hint: "Chứng chỉ của máy chủ trước, sau đó là các CA trung gian." | "The server certificate first, then the intermediate CAs.";
    tls_key: "Khóa riêng" | "Private key";
    tls_key_hint: "Để trống nếu chứng chỉ được cấp từ yêu cầu tạo tại đây." | "Leave empty if the certificate was issued for a request made here.";
    tls_pfx: "Tệp PFX" | "PFX file";
    tls_cert_bad: "Chưa có chứng chỉ hợp lệ. Dạng PEM bắt đầu bằng -----BEGIN CERTIFICATE-----." | "There is no valid certificate yet. PEM starts with -----BEGIN CERTIFICATE-----.";

    // Branding
    brand_lead: "Tên, màu, logo và phông chữ của tổ chức. Các tông màu khác được tính từ ba màu này để chữ luôn dễ đọc." | "Name, colours, logo and fonts of your organisation. All other tones are derived from these three colours, so text stays readable.";
    brand_name: "Tên sản phẩm" | "Product name";
    brand_org: "Tên tổ chức" | "Organisation";
    brand_colours: "Màu cơ bản" | "Base colours";
    brand_accent: "Màu nhấn" | "Accent";
    brand_accent_hint: "Nút chính và vạch đánh dấu." | "Main buttons and markers.";
    brand_ink: "Màu nền tối" | "Dark ground";
    brand_ink_hint: "Thanh điều hướng và màu chữ." | "Navigation and text.";
    brand_action: "Màu liên kết" | "Links";
    brand_action_hint: "Liên kết và viền chọn." | "Links and focus frames.";
    brand_fine: "Đạt" | "Fine";
    brand_changed: "Đã chỉnh" | "Adjusted";
    brand_refused: "Không dùng được" | "Not usable";
    brand_ratio: "Độ tương phản {n}:1, đủ để đọc." | "Contrast {n}:1, good to read.";
    brand_changed_text: "Màu này quá nhạt cho chữ nhỏ. Liên kết sẽ dùng {colour}." | "This colour is too light for small text. Links use {colour}.";
    brand_refused_text: "Hãy nhập màu dạng #rrggbb. Màu nền tối cần tương phản ít nhất 7:1 với nền trắng." | "Enter a colour as #rrggbb. The dark ground needs a contrast of at least 7:1 with white.";
    brand_reset: "Về mặc định" | "Back to default";
    brand_reset_text: "Tên, màu, logo và phông chữ đã tải lên sẽ bị xóa." | "The name, colours, logos and fonts you uploaded are removed.";
    brand_reset_done: "Đã quay về nhận diện mặc định." | "The default look is back.";
    brand_files: "Logo và phông chữ" | "Logo and fonts";
    brand_files_text: "Logo luôn có khoảng trống xung quanh bằng ít nhất nửa chiều cao, và không bị kéo giãn." | "The logo always keeps free space of at least half its height, and is never stretched.";
    brand_logo_dark: "Logo trên nền tối" | "Logo for dark grounds";
    brand_logo_dark_hint: "SVG, bản trắng hoặc bản màu sáng. Dùng ở thanh điều hướng và trang đăng nhập." | "SVG, a white or light version. Used in the navigation and on the sign-in page.";
    brand_logo_light: "Logo trên nền sáng" | "Logo for light grounds";
    brand_logo_light_hint: "SVG, bản tối. Dùng ở thanh trên cùng của điện thoại." | "SVG, a dark version. Used in the top bar on phones.";
    brand_favicon: "Biểu tượng trên thẻ trình duyệt" | "Browser tab icon";
    brand_favicon_hint: "SVG, PNG hoặc ICO." | "SVG, PNG or ICO.";
    brand_font_head: "Phông chữ tiêu đề" | "Headline font";
    brand_font_sub: "Phông chữ tiêu đề phụ" | "Subhead font";
    brand_font_body: "Phông chữ nội dung" | "Body font";
    brand_font_hint: "WOFF2. Chữ nào phông này không có sẽ dùng phông có sẵn." | "WOFF2. Letters the font does not have use the bundled font.";
    brand_in_use: "Đang dùng" | "In use";
    brand_not_set: "Mặc định" | "Default";
    brand_rights: "Chỉ tải lên logo và phông chữ mà tổ chức của bạn có quyền sử dụng." | "Upload only logos and fonts that your organisation is allowed to use.";

    // System
    system_lead: "Cập nhật, sao lưu và niêm phong." | "Update, backup and seal.";
    update: "Cập nhật" | "Update";
    update_text: "Tải tệp cập nhật đã ký lên. Nếu phiên bản mới không khởi động tốt, máy chủ tự quay về phiên bản cũ." | "Upload a signed update file. If the new version does not start well, the server returns to the old one by itself.";
    update_current: "Đang chạy" | "Running";
    update_previous: "Phiên bản trước" | "Previous version";
    update_staged: "Phiên bản {v} đã sẵn sàng và sẽ được dùng khi máy chủ khởi động lại." | "Version {v} is ready and is used after the next restart.";
    update_file: "Tệp cập nhật (.svup)" | "Update file (.svup)";
    update_send: "Kiểm tra và tải lên" | "Check and upload";
    update_ok: "Đã nhận bản cập nhật." | "The update is accepted.";
    backup: "Sao lưu" | "Backup";
    backup_text: "Bản sao lưu được mã hóa. Khi khôi phục cần đủ mảnh khóa." | "Backups are encrypted. A restore needs enough key shares.";
    backup_now: "Sao lưu ngay" | "Back up now";
    backup_ok: "Đã tạo bản sao lưu." | "The backup is made.";
    backups_none: "Chưa có bản sao lưu" | "No backups yet";
    backups_none_text: "Hãy tạo bản đầu tiên và cất ở một máy khác." | "Make the first one and keep it on another machine.";
    sha256: "SHA-256" | "SHA-256";
    restore_title: "Khôi phục từ bản sao lưu" | "Restore from a backup";
    restore_text: "Toàn bộ dữ liệu hiện tại sẽ được thay bằng dữ liệu trong bản sao lưu." | "All current data is replaced by the data of the backup.";
    restore_type: "Gõ KHÔI PHỤC để tiếp tục" | "Type RESTORE to continue";
    restore_word: "KHÔI PHỤC" | "RESTORE";
    restore_word_bad: "Hãy gõ đúng chữ này, viết hoa." | "Type exactly this word, in capitals.";
    restore_file: "Tệp sao lưu (.svbak)" | "Backup file (.svbak)";
    restore_send: "Khôi phục" | "Restore";
    seal: "Niêm phong" | "Seal";
    seal_text: "Dùng khi nghi có xâm nhập. Khóa bị xóa khỏi bộ nhớ và không ai đọc được dữ liệu. Cần {n} mảnh khóa để mở lại." | "Use this when you suspect an intrusion. The key is wiped from memory and nobody can read the data. {n} key shares open it again.";
    seal_now: "Niêm phong ngay" | "Seal now";
    seal_title: "Niêm phong kho?" | "Seal the vault?";
    seal_confirm: "Mọi ứng dụng sẽ ngừng đọc được bí mật ngay lập tức." | "All applications stop reading secrets at once.";
}

#[cfg(test)]
mod tests {
    use super::ALL;

    /// Names that are the same in both languages.
    const SAME: &[&str] = &[
        "way_rest",
        "way_aws",
        "drv_mssql",
        "drv_postgres",
        "drv_mysql",
        "drv_ad",
        "drv_linux",
        "drv_webhook",
        "net_vlan",
        "sha256",
    ];

    fn marks(text: &str) -> Vec<&str> {
        let mut m: Vec<&str> = text
            .split('{')
            .skip(1)
            .filter_map(|p| p.split_once('}'))
            .map(|(n, _)| n)
            .collect();
        m.sort_unstable();
        m.dedup();
        m
    }

    #[test]
    fn both_languages_are_complete() {
        assert!(ALL.len() > 500);
        for (key, vi, en) in ALL {
            assert!(
                !vi.trim().is_empty() && !en.trim().is_empty(),
                "{key} is blank"
            );
            assert_eq!(vi.trim(), *vi, "{key} has blanks around it");
            assert_eq!(en.trim(), *en, "{key} has blanks around it");
            assert_eq!(marks(vi), marks(en), "{key} has different marks");
            assert_eq!(
                vi == en,
                SAME.contains(key),
                "{key} is not translated, or is translated and listed as the same"
            );
            assert!(
                en.is_ascii(),
                "{key}: the English text has special characters"
            );
        }
    }

    #[test]
    fn vietnamese_has_diacritics() {
        // Words that are written without any. A new text without diacritics has to be looked at and added here.
        const NONE: &[&str] = &["look", "page_next", "time_in", "sens_high", "release_for"];
        let plain: Vec<&str> = ALL
            .iter()
            .filter(|(_, vi, _)| vi.is_ascii())
            .map(|(k, ..)| *k)
            .filter(|k| !SAME.contains(k))
            .collect();
        assert_eq!(plain, NONE);
    }
}
