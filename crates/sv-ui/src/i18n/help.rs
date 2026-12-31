//! What a person reads who cannot get in, and what an administrator hands to a new person.
catalogue! {
    []
    enrol_who: "Quản trị viên tạo mã tại Quyền truy cập, mục Người dùng, nút Tạo mã đăng ký. Mã dùng được trong 24 giờ." | "An administrator makes it under Access, People, button Create enrolment code. It works for 24 hours.";
    enrol_without: "Chưa có mã, hoặc mã đã hết hạn: nhờ quản trị viên tạo mã mới." | "No code, or an old one: ask an administrator for a new one.";

    lost_phone: "Mất điện thoại?" | "Lost your phone?";
    lost_password: "Quên mật khẩu?" | "Forgot your password?";
    phone_all: "Nhờ quản trị viên tạo Mã đăng ký mới cho bạn. Mã 6 số trên điện thoại cũ hết hiệu lực; bạn đăng nhập lại và cài trên điện thoại mới." | "Ask an administrator for a new enrolment code. The code on the old phone stops working; sign in again and set it up on the new phone.";
    phone_provider: "Đăng nhập bằng {name}: nếu {name} hỏi xác nhận trên điện thoại, hãy liên hệ bộ phận công nghệ thông tin của công ty." | "Signing in with {name}: if {name} asks you to confirm on the phone, contact the IT staff of your company.";
    kind_local: "Tài khoản nội bộ" | "Local account";
    kind_directory: "Tài khoản miền (tài khoản máy tính ở công ty)" | "Domain account (your work computer account)";
    kind_provider: "Tài khoản {name}" | "{name} account";
    password_local: "Nhờ quản trị viên đặt mật khẩu mới cho bạn tại Quyền truy cập, mục Tài khoản nội bộ." | "Ask an administrator to set a new password under Access, Local accounts.";
    password_directory: "Đổi mật khẩu ở công ty như mật khẩu máy tính, hoặc nhờ bộ phận công nghệ thông tin. Kho không giữ mật khẩu này." | "Change it at work like your computer password, or ask your IT staff. The vault does not keep this password.";
    password_provider: "Lấy lại mật khẩu ở trang đăng nhập của {name}, hoặc nhờ bộ phận công nghệ thông tin. Kho không giữ mật khẩu này." | "Reset it on the sign-in page of {name}, or ask your IT staff. The vault does not keep this password.";

    made_title: "Đã tạo tài khoản. Hãy gửi Mã đăng ký" | "Account created. Now hand over the enrolment code";
    made_until: "Mã dùng được đến {time}." | "The code works until {time}.";
    new_code: "Tạo mã mới" | "Create a new code";
    new_code_note: "Mã mới làm mã trước hết hiệu lực." | "A new code ends the one before.";
    send_label: "Lời nhắn gửi cho người dùng" | "Text to send to the person";
    send_copy: "Chép lời nhắn" | "Copy the text";
    send_text: "Bạn đã có tài khoản trên Kho.\n1. Mở {address}\n2. Đăng nhập bằng tên {name} và mật khẩu (được đưa riêng cho bạn). Nếu trang có nhiều cách đăng nhập, chọn \"Đăng nhập bằng tài khoản nội bộ\".\n3. Nhập Mã đăng ký: {code} (dùng một lần, đến {time}).\n4. Cài Mã 6 số trên điện thoại theo hướng dẫn trên trang.\nNếu trình duyệt cảnh báo về chứng chỉ, hãy hỏi người gửi tin này trước khi đi tiếp." | "You now have an account on the vault.\n1. Open {address}\n2. Sign in with the name {name} and your password (given to you separately). If the page offers several ways, choose \"Sign in with a local account\".\n3. Type the enrolment code: {code} (used once, until {time}).\n4. Set up the 6-digit code on your phone as the page says.\nIf the browser warns about the certificate, ask the sender of this message before you go on.";
    send_text_domain: "Hãy cài Mã 6 số để vào Kho.\n1. Mở {address}\n2. Đăng nhập bằng tài khoản công ty {name} và mật khẩu công ty của bạn.\n3. Nhập Mã đăng ký: {code} (dùng một lần, đến {time}).\n4. Cài Mã 6 số trên điện thoại theo hướng dẫn trên trang.\nNếu trình duyệt cảnh báo về chứng chỉ, hãy hỏi người gửi tin này trước khi đi tiếp." | "Please set up the 6-digit code to use the vault.\n1. Open {address}\n2. Sign in with your company account {name} and your company password.\n3. Type the enrolment code: {code} (used once, until {time}).\n4. Set up the 6-digit code on your phone as the page says.\nIf the browser warns about the certificate, ask the sender of this message before you go on.";
    enrol_account: "Tài khoản" | "Account";
    two_ways: "Đưa mật khẩu và Mã đăng ký bằng hai đường khác nhau, ví dụ nói trực tiếp và nhắn tin." | "Give the password and the code by two different ways, for example one in person and one by message.";
    replaces: "Nếu người này đã cài Mã 6 số, mã mới làm Mã 6 số cũ hết hiệu lực ngay và họ phải cài lại." | "If this person has already set up the 6-digit code, a new enrolment code ends it at once and they set it up again.";
    local_only: "Đăng nhập bằng tài khoản nội bộ của Kho." | "Sign in with your local account of the vault.";
    unseal_holders: "Mảnh khóa được trao cho từng người khi thiết lập Kho. Không đủ số mảnh thì Kho không mở được: hãy tìm cho đủ người giữ mảnh." | "The key shares were handed to people when the vault was set up. Without enough of them the vault cannot be opened: find enough of the holders.";
    directory_first: "Người dùng tài khoản miền phải thử đăng nhập một lần trước, rồi mới tạo mã được." | "A person with a domain account has to try to sign in once before a code can be made.";
    unknown_person: "Kho chưa biết tên này. Kiểm tra lại tên; với tài khoản miền, người đó cần thử đăng nhập một lần trước." | "The vault does not know this name yet. Check it; with a domain account the person has to try to sign in once first.";
}
