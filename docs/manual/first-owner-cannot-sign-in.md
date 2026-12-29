# The first owner cannot sign in / Chủ sở hữu đầu tiên không đăng nhập được

The account was made at the setup, nobody has signed in yet, and the page asks for a code. Nothing has to be installed again.

- **Versions after v0.1.0-rc.2:** the setup code has no time limit. Use way 1. After an update from rc.1 or rc.2, the setup code comes back on the console when the vault is still empty and its owner never had a second factor.
- **v0.1.0-rc.1 and v0.1.0-rc.2:** the setup code works for 24 hours, then use way 2.

## Tiếng Việt
Từ phiên bản sau v0.1.0-rc.2, mã thiết lập không còn giới hạn 24 giờ: dùng cách 1 cho đến khi hoàn tất thiết lập. Nếu đã cập nhật từ rc.1 hoặc rc.2, mã thiết lập hiện lại trên màn hình máy ảo khi kho còn trống và chủ sở hữu chưa từng có mã 6 số.

**Cách 1: bằng mã thiết lập (rc.1 và rc.2: trong 24 giờ sau khi thiết lập).** "Mã dùng một lần" chính là **mã thiết lập**: mã 20 ký tự, bốn nhóm năm, đã hiện trên màn hình máy ảo và đã nhập ở trang "Thiết lập lần đầu".
1. Mở trang của kho, đăng nhập bằng tài khoản chủ sở hữu đã tạo.
2. Ở ô "Mã dùng một lần", nhập lại mã thiết lập.
3. Quét mã QR bằng ứng dụng xác thực, rồi nhập mã 6 số.

Nếu mã 6 số bị từ chối, hãy so giờ của điện thoại với giờ của máy chủ. Các phiên bản sau rc.2 cho biết lệch bao nhiêu và cho chỉnh giờ máy chủ bằng mã thiết lập.

Quên mật khẩu hoặc mất điện thoại khi chưa hoàn tất thiết lập (sau rc.2): mã thiết lập tạo lại tài khoản chủ sở hữu, hoặc bắt đầu thiết lập lại từ đầu.

**Cách 2: rc.1 và rc.2 khi đã quá 24 giờ, hoặc không còn mã thiết lập.** Cần đủ số mảnh khóa để mở kho (mặc định 3 trong 5).
1. Mở màn hình của máy ảo (console). Nếu kho đang bị niêm phong, chọn "Mở niêm phong bằng mảnh khóa" trước.
2. Chọn "Mất mã khôi phục? Làm lại bước khôi phục", rồi "Tiếp tục". Các bản sau rc.2 không còn mục này: hãy chọn "Khôi phục: tạo tài khoản nội bộ mới", hoặc "Chủ sở hữu mất điện thoại hoặc quên mật khẩu" (mục này chỉ đặt lại mật khẩu và mã cho tài khoản đó, không tắt gì).
3. Nhập các mảnh khóa, một tên đăng nhập và một mật khẩu mới.
4. Màn hình hiện một mã đăng ký, chỉ một lần. Hãy ghi lại.
5. Mở trang của kho, đăng nhập bằng tên và mật khẩu mới, nhập mã đó vào ô "Mã dùng một lần", rồi quét mã QR.

Bước này không xóa gì, nhưng tắt các quyền, tài khoản, máy và cài đặt đã có. Sau khi đăng nhập, trang "Khôi phục" liệt kê những mục đó: xác nhận mục đúng, xóa tài khoản cũ không dùng.

## English
**Way 1: with the setup code (rc.1 and rc.2: within 24 hours of the setup).** The "One-time code" is the **setup code**: 20 characters in four groups of five, shown on the console and typed on the page "First setup". Sign in with the owner account, type the setup code again as the one-time code, scan the QR code, type the 6 digits. If the digits are refused, compare the clocks of the phone and the server; versions after rc.2 say how far they are apart and let you set the clock of the server with the setup code. Password forgotten or phone lost before the setup is finished (after rc.2): the setup code makes the owner account anew, or starts the setup again from nothing.

**Way 2: rc.1 and rc.2 after 24 hours, or without the setup code.** You need as many key shares as open the vault (3 of 5 by default). On the console: unseal first if the vault is sealed; choose "Lost the recovery code? Do the recovery again", then "Go on" (versions after rc.2 no longer have this entry: choose "Recovery: make a new local account", or "Owner lost the phone or the password", which only sets a new password and code for that account and turns nothing off); type the shares, a user name and a new password; write down the enrolment code, which is shown once. Then sign in on the page with that name and password, and type the code as the one-time code. Nothing is deleted, but rights, accounts, machines and settings that were there are off until the owner confirms them on the page "Recovery".
