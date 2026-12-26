# The certificate of the vault
[Tiếng Việt](#tiếng-việt)

For administrators. After reading you know which certificate the vault shows, how to replace it with one of your company, and what to do if browsers no longer connect.

## What is there after the installation
At its first start the vault makes its own small certificate authority (CA) and a certificate for its name. Browsers warn until they know this CA. You have two ways:
- **Keep it**: any signed-in person can download the certificate of the internal CA; install it on the computers. The vault renews its own certificate.
- **Use a certificate of your company CA**, as described below. The vault does **not** renew this one. The dashboard warns before it ends.

## With a request (recommended)
The private key is made on the vault and never leaves it.
1. Enter the names and addresses under which people and applications reach the vault, and create the **request (CSR)**.
2. Have your CA sign it as a web server certificate. The request has an RSA key with 3072 bits, which the usual templates accept.
3. Import the certificate as PEM, best together with the intermediate certificates.

Only the last request counts. If you create a new one, an answer to the old one no longer fits.

## With a file
Import a **PFX** file with its password, or certificate and private key as **PEM**. A private key in PEM that has a password of its own is not accepted; use PFX for it. A PFX made with very old settings may be refused; then export it again with AES-256.

Creating a request and importing ask for a fresh second factor and are in the audit log. The vault refuses a certificate that has ended, is not for servers, has no name, is signed with SHA-1 or does not fit its key. In that case the one in use stays.

The private key can never be read again, by nobody and at no page. It is not part of a backup.

## If browsers no longer connect
A valid certificate with the wrong name is accepted, because the vault cannot know every name in your DNS. If browsers refuse the name after an import, open the vault by its IP address, for example `https://10.0.0.20`. There the browser only warns. Compare the fingerprint with the one in the audit log or of your file, sign in and import a certificate with the right names. Applications do not connect until then.

# Tiếng Việt

Dành cho quản trị viên. Đọc xong, bạn biết kho đang dùng chứng chỉ nào, cách thay bằng chứng chỉ của công ty và việc cần làm khi trình duyệt không kết nối được nữa.

## Sau khi cài đặt
Ở lần khởi động đầu tiên, kho tự tạo một CA nội bộ nhỏ và một chứng chỉ cho tên của mình. Trình duyệt cảnh báo cho đến khi biết CA này. Bạn có hai cách:
- **Giữ nguyên**: ai đã đăng nhập đều tải được chứng chỉ của CA nội bộ để cài lên máy tính. Kho tự gia hạn chứng chỉ của mình.
- **Dùng chứng chỉ do CA của công ty cấp**, như dưới đây. Kho **không** tự gia hạn chứng chỉ này. Trang tổng quan cảnh báo trước khi hết hạn.

## Dùng yêu cầu cấp chứng chỉ (nên dùng)
Khóa riêng được tạo trên kho và không bao giờ rời khỏi kho.
1. Nhập các tên và địa chỉ mà người dùng và ứng dụng dùng để vào kho, rồi tạo **yêu cầu (CSR)**.
2. Nhờ CA của công ty ký thành chứng chỉ máy chủ web. Yêu cầu dùng khóa RSA 3072 bit, phù hợp với các mẫu thông dụng.
3. Nhập chứng chỉ dạng PEM, tốt nhất kèm các chứng chỉ trung gian.

Chỉ yêu cầu cuối cùng có giá trị. Nếu bạn tạo yêu cầu mới, chứng chỉ ký cho yêu cầu cũ không còn khớp.

## Dùng tệp có sẵn
Nhập tệp **PFX** kèm mật khẩu, hoặc chứng chỉ và khóa riêng dạng **PEM**. Khóa riêng dạng PEM có mật khẩu riêng không được chấp nhận; hãy dùng PFX. Tệp PFX tạo bằng thiết lập quá cũ có thể bị từ chối; hãy xuất lại với AES-256.

Tạo yêu cầu và nhập chứng chỉ đều cần xác nhận lại yếu tố thứ hai và có trong nhật ký. Kho từ chối chứng chỉ đã hết hạn, không dành cho máy chủ, không có tên, ký bằng SHA-1 hoặc không khớp với khóa. Khi đó chứng chỉ đang dùng được giữ nguyên.

Không ai đọc lại được khóa riêng, ở bất kỳ trang nào. Khóa cũng không nằm trong bản sao lưu.

## Khi trình duyệt không kết nối được nữa
Kho vẫn nhận một chứng chỉ hợp lệ nhưng sai tên, vì kho không thể biết mọi tên trong DNS của bạn. Nếu sau khi nhập trình duyệt từ chối tên đó, hãy mở kho bằng địa chỉ IP, ví dụ `https://10.0.0.20`; khi đó trình duyệt chỉ cảnh báo. Hãy so dấu vân tay với tệp chứng chỉ của bạn, đăng nhập rồi nhập chứng chỉ có đúng tên. Trong lúc chờ, các ứng dụng chưa kết nối được.
