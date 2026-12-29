//! The guide "Setting up" (docs/adr/0006).
catalogue! {
    []
    title: "Cài đặt" | "Setting up";
    side_text: "Làm lần lượt từng bước. Đóng trình duyệt cũng không sao: mở lại địa chỉ này là làm tiếp." | "One step after the other. Closing the browser is fine: open this address again and go on.";
    side_once: "Khoan đóng hoặc tải lại trang này. Các mảnh khóa chỉ hiện một lần, hãy cất xong rồi mới đi tiếp." | "Do not close or reload this page yet. The key shares are shown only once: put them away first.";
    shares_lost: "Chưa kịp cất các mảnh khóa? Chúng không hiện lại được. Hãy chọn \"Làm lại từ đầu\" ở dưới để nhận mảnh mới. Kho chưa có gì nên bạn không mất gì." | "Did not keep the key shares? They cannot be shown again. Choose \"Start again\" below to get new ones. The vault is still empty, so nothing is lost.";
    step_of: "Bước {n} trên {all}" | "Step {n} of {all}";
    step_keys: "Tạo kho" | "Create the vault";
    step_shares: "Nhập lại mảnh khóa" | "Type the shares back";
    step_factor: "Cài Mã 6 số" | "Set up the 6-digit code";
    step_restart: "Khởi động lại" | "Restart";
    step_again: "Đăng nhập lại" | "Sign in again";
    step_finish: "Hoàn tất" | "Finish";
    steps_label: "Các bước cài đặt" | "Steps of the setup";
    waiting: "Đang xem đã làm đến bước nào." | "Looking up how far the setup is.";
    code: "Mã thiết lập" | "Setup code";

    owner_signin: "Đăng nhập tài khoản chủ sở hữu" | "Sign in as the owner";
    owner_signin_text: "Hãy nhập tên và mật khẩu của tài khoản chủ sở hữu." | "Type the name and password of the owner account.";
    finish_signin: "Đăng nhập lại để hoàn tất" | "Sign in again to finish";
    factor_title: "Cài Mã 6 số" | "Set up the 6-digit code";
    factor_text: "Mã 6 số lấy từ ứng dụng xác thực trên điện thoại, ví dụ Google Authenticator hoặc Microsoft Authenticator." | "The 6-digit code comes from an authenticator app on your phone, for example Google Authenticator or Microsoft Authenticator.";
    factor_start: "Hiện mã QR" | "Show the QR code";

    restart_title: "Khởi động lại một lần" | "One restart";
    restart_text: "Bước này kiểm tra rằng kho mở lại được sau khi máy chủ khởi động. Sau đó bạn đăng nhập lại." | "This checks that the vault opens again after the server starts. Then you sign in again.";
    restart_shares: "Trước khi bấm, hãy có sẵn các mảnh khóa. Kho sẽ hỏi lại chúng." | "Before you press the button, have the key shares at hand. The vault asks for them again.";
    restart_unseal: "Máy chủ đã khởi động lại. Nhập các mảnh khóa để mở kho." | "The server has restarted. Enter the key shares to open the vault.";
    back_to_password: "Quay lại nhập mật khẩu" | "Back to the password";
    confirm_code: "Xác nhận mã" | "Confirm the code";
    restart_auto: "Kho tự mở lại sau khi khởi động." | "The vault opens by itself after the restart.";
    restart_send: "Khởi động lại máy chủ" | "Restart the server";
    restart_waiting: "Máy chủ đang khởi động lại. Trang này tự đi tiếp khi máy chủ trở lại." | "The server is restarting. This page goes on by itself when it is back.";
    again_wait_title: "Đang tạo kho mới" | "Making a new vault";

    again_title: "Đăng nhập lại" | "Sign in again";
    again_text: "Đăng nhập thêm một lần để chắc rằng bạn vào được kho sau khi khởi động lại." | "Sign in once more, to be sure that you get into the vault after a restart.";

    finish_title: "Hoàn tất cài đặt" | "Finish the setup";
    checked: "Đã kiểm tra xong:" | "Checked:";
    checked_shares: "Các mảnh khóa đã được nhập lại đúng." | "The key shares were typed back.";
    checked_factor: "Bạn đăng nhập được bằng mật khẩu và Mã 6 số." | "You can sign in with password and 6-digit code.";
    checked_restart: "Kho mở lại được sau khi khởi động." | "The vault opens again after a restart.";
    checked_again: "Bạn đăng nhập được sau khi khởi động lại." | "You can sign in after the restart.";
    rules: "Từ lúc bạn bấm hoàn tất:" | "From the moment you finish:";
    rule_secrets: "Bạn lưu được bí mật trong kho." | "Secrets can be stored.";
    rule_code: "Mã thiết lập hết hiệu lực." | "The setup code stops working.";
    rule_people: "Người khác muốn vào phải có Mã đăng ký do quản trị viên tạo." | "Other people need an enrolment code made by an administrator.";
    rule_owner: "Không gỡ được chủ sở hữu cuối cùng." | "The last owner cannot be removed.";
    finish_send: "Hoàn tất cài đặt" | "Finish the setup";
    finished: "Đã cài đặt xong. Dưới đây là những việc nên làm tiếp." | "The setup is finished. Here is what to do next.";

    ways: "Gặp khó khăn?" | "Stuck?";
    way_owner: "Quên mật khẩu hoặc mất điện thoại?" | "Forgot the password or lost the phone?";
    way_again: "Làm lại từ đầu" | "Start again";
    way_code: "Không thấy mã thiết lập?" | "Cannot find the setup code?";
    owner_title: "Tạo lại tài khoản chủ sở hữu" | "Make the owner account anew";
    owner_text: "Mật khẩu cũ, Mã 6 số trên điện thoại cũ và các phiên đăng nhập của tài khoản này sẽ hết hiệu lực." | "The old password, the code on the old phone and the sessions of this account stop working.";
    owner_send: "Tạo lại" | "Make anew";
    owner_done: "Đã tạo lại. Hãy làm tiếp với tên và mật khẩu mới." | "Done. Go on with the new name and password.";
    again_q: "Làm lại từ đầu?" | "Start again from nothing?";
    again_q_text: "Kho sẽ được tạo mới: mảnh khóa và tài khoản đã tạo không dùng được nữa. Dữ liệu cũ vẫn được giữ lại, không bị xóa." | "The vault is made anew: the key shares and accounts made so far stop working. The old data is kept, not deleted.";
    again_send: "Tạo kho mới" | "Create a new vault";

    clock_title: "Đồng hồ của máy chủ bị lệch" | "The clock of the server is off";
    clock_times: "Máy chủ đang là {server}, máy của bạn đang là {here}." | "The server says {server}, your computer says {here}.";
    clock_ahead: "Máy chủ đi nhanh hơn {d}." | "The server is {d} ahead.";
    clock_behind: "Máy chủ đi chậm hơn {d}." | "The server is {d} behind.";
    clock_why: "Mã 6 số chỉ đúng khi hai đồng hồ khớp nhau." | "The 6-digit code only works when both clocks agree.";
    clock_set: "Đặt giờ máy chủ theo máy này" | "Set the server clock from this computer";
    clock_first: "Xem giờ trên máy của bạn trước. Muốn đặt giờ, nhập Mã thiết lập rồi bấm nút bên dưới." | "Check the time of your computer first. To set the clock, type the setup code and press the button below.";
    clock_done: "Đã đặt giờ máy chủ." | "The server clock is set.";
    reload_hint: "Chờ đã lâu? Hãy tải lại trang: chứng chỉ của máy chủ có thể đã mới, và trình duyệt sẽ hỏi lại." | "Taking long? Reload the page: the certificate of the server may be new, and the browser may ask again.";
    reload: "Tải lại trang" | "Reload the page";
    seconds: "{n} giây" | "{n} seconds";
    minutes: "{n} phút" | "{n} minutes";
    hours: "{n} giờ" | "{n} hours";
    days: "{n} ngày" | "{n} days";

    err_not_finished: "Kho đang được cài đặt. Hãy làm xong các bước cài đặt trước." | "The vault is being set up. Finish the steps of the setup first.";
    err_owner_not_proven: "Mảnh khóa hoặc tên chủ sở hữu không đúng. Chưa có gì thay đổi." | "The key shares or the name of the owner are not right. Nothing was changed.";
    err_clock: "Đồng hồ của máy chủ lệch so với điện thoại, nên Mã 6 số bị từ chối. Hãy đặt lại giờ máy chủ." | "The clock of the server does not agree with the phone, so the 6-digit code is refused. Set the clock of the server.";
}
