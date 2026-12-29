//! Where the setup code and the recovery are found, and what is done at the machine itself. Another form of the
//! product (no console screen) gives these keys its own words.
catalogue! {
    []
    code_where: "Mã thiết lập hiện trên màn hình của máy chủ, ở dòng \"Mã thiết lập\"." | "The setup code is on the screen of the server, on the line \"Setup code\".";
    code_missing: "Mở màn hình của máy chủ (màn hình máy ảo hoặc màn hình gắn vào máy) và tìm dòng \"Mã thiết lập\". Nếu chưa thấy, chọn \"Xem lại trạng thái\". Mã chỉ còn hiện đến khi cài đặt xong." | "Open the screen of the server (the virtual machine console or the monitor on the machine) and look for the line \"Setup code\". If it is not there, choose \"Show the state again\". The code is shown only until the setup is finished.";
    restart_by_hand: "Trang này không khởi động lại được máy chủ. Hãy khởi động lại ngay tại máy chủ, rồi đợi ở đây." | "This page cannot restart the server. Restart it at the machine itself, then wait here.";
    clock_by_hand: "Trang này không đặt được giờ của máy chủ. Hãy chỉnh giờ ngay tại máy chủ, rồi tải lại trang." | "This page cannot set the clock of the server. Set it at the machine itself, then load the page again.";
    clock_ask: "Hãy xem giờ trên máy của bạn. Nếu máy bạn đúng giờ thì giờ máy chủ sai: tại màn hình của máy chủ, chọn \"Đổi mạng\" và điền \"Máy chủ giờ (NTP)\", hoặc nhờ người quản lý máy ảo chỉnh giờ." | "Check the time of your computer. If it is right, the server clock is wrong: on the screen of the server, choose \"Change network\" and fill in \"Time servers (NTP)\", or ask whoever runs the virtual machine to set its clock.";
    rule_way_back: "Quên mật khẩu hoặc mất điện thoại: người giữ mảnh khóa làm lại tại màn hình của máy chủ." | "Forgotten password or lost phone: the holders of the key shares set it anew on the screen of the server.";
    err_bad_setup_code: "Mã thiết lập không đúng. Hãy xem lại trên màn hình của máy chủ." | "The setup code is wrong. Look at the screen of the server again.";
    only_owner: "Bạn là chủ sở hữu duy nhất? Tại màn hình của máy chủ, chọn \"Chủ sở hữu mất điện thoại hoặc quên mật khẩu\" và chuẩn bị đủ mảnh khóa." | "Are you the only owner? On the screen of the server, choose \"Owner lost the phone or the password\" and have enough key shares at hand.";
    recovery_wait: "Kho đang chờ được khôi phục tại máy chủ. Người giữ mảnh khôi phục làm việc này trên màn hình của máy chủ, không nhập mảnh ở trang này." | "The vault waits for its recovery on the console. The holders of recovery shares do this on the screen of the server; no share is entered on this page.";
    err_recovery: "Không chứng minh được dữ liệu đã lưu. Chủ sở hữu phải xác nhận bằng các mảnh khôi phục trên màn hình của máy chủ." | "The stored data cannot be proven. An owner must confirm it with the recovery shares on the server console.";
}
