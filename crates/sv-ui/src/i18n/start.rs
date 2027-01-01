//! Texts of "First steps", and of the address and the certificate of the vault.
catalogue! {
    []
    nav: "Thiết lập ban đầu" | "First steps";
    lead: "Năm việc để kho sẵn sàng cho cả công ty. Làm theo thứ tự, việc nào cũng có thể để sau." | "Five things that make the vault ready for the company. In this order, and each of them can wait.";
    steps: "Các việc" | "The steps";
    done: "Đã xong" | "Done";
    open: "Chưa làm" | "To do";
    back: "Việc trước" | "Back";
    next: "Việc tiếp theo" | "Next";
    to_overview: "Về trang tổng quan" | "To the overview";
    banner: "Thiết lập ban đầu còn {n} việc: {what}." | "First steps, {n} to do: {what}.";
    banner_go: "Làm tiếp" | "Continue";

    address: "Địa chỉ của kho" | "Address of the vault";
    address_lead: "Địa chỉ mà mọi người gõ vào trình duyệt để mở kho. Chứng chỉ và đăng nhập công ty đều theo địa chỉ này." | "What people type into the browser to open the vault. The certificate and the company sign-in follow it.";
    address_url: "Địa chỉ chính" | "Main address";
    address_url_hint: "Nên dùng một tên trong DNS của công ty, ví dụ https://vault.congty.vn. Dùng địa chỉ IP cũng được." | "Best a name in the DNS of the company, for example https://vault.example.com. An IP address works too.";
    address_more: "Tên và địa chỉ khác" | "Other names and addresses";
    address_more_hint: "Mỗi dòng một tên hoặc một địa chỉ IP, không có https://." | "One name or IP address per line, without https://.";
    address_missing: "Bạn đang mở kho bằng {host}, nhưng chứng chỉ không có địa chỉ này. Vì vậy trình duyệt báo không an toàn. Bấm nút bên dưới để sửa." | "You opened the vault as {host}, and the certificate does not hold it. That is why the browser warns. The button below repairs it.";
    address_fine: "Chứng chỉ có đúng địa chỉ bạn đang mở: {host}." | "The certificate holds the address you opened: {host}.";
    address_send: "Lưu địa chỉ và cấp lại chứng chỉ" | "Save and renew the certificate";
    address_done: "Chứng chỉ mới đã có địa chỉ này. Hãy tải lại trang để trình duyệt dùng chứng chỉ mới." | "The new certificate holds the address. Reload the page, so that the browser uses it.";
    address_outside: "Chứng chỉ đang dùng do CA bên ngoài cấp nên kho không tự sửa được. Hãy tạo yêu cầu mới với địa chỉ này ở việc tiếp theo." | "The certificate comes from another CA, so the vault cannot change it. Make a new request with this address in the next step.";
    address_owner: "Chỉ chủ sở hữu đổi được địa chỉ của kho." | "Only an owner changes the address of the vault.";
    reload: "Tải lại trang" | "Reload the page";

    cert: "Chứng chỉ SSL" | "SSL certificate";
    cert_ways: "Chọn một cách để trình duyệt tin kho này" | "Choose how browsers come to trust this vault";
    cert_ca: "CA của công ty (AD CS)" | "CA of the company (AD CS)";
    cert_ca_text: "Tốt nhất khi máy của nhân viên đã tin CA này. Tạo yêu cầu, đưa cho người quản lý CA, rồi nhập chứng chỉ nhận về." | "Best when the computers already trust it. Make a request, give it to whoever runs the CA, then import the certificate you get back.";
    cert_file: "Đã có chứng chỉ" | "A certificate you have";
    cert_file_text: "Nhập tệp PFX, hoặc PEM kèm khóa riêng. Có hiệu lực ngay, không phải khởi động lại." | "Import a PFX file, or PEM with its private key. It is used at once, without a restart.";
    cert_own: "CA nội bộ của kho" | "Internal CA of the vault";
    cert_own_text: "Dùng được ngay và tự gia hạn. Tải CA này về rồi cài vào mục \"Trusted Root Certification Authorities\" của từng máy, hoặc đẩy một lần qua Group Policy." | "Works at once and renews itself. Download this CA and install it under \"Trusted Root Certification Authorities\" on each computer, or once by Group Policy.";
    cert_own_get: "Tải CA về" | "Download the CA";

    sso: "Đăng nhập công ty (SSO)" | "Company sign-in (SSO)";
    sso_lead: "Nhân viên đăng nhập bằng tài khoản công ty. Khi tài khoản đó bị khóa, người nghỉ việc không đăng nhập vào kho được nữa." | "People sign in with their company account. When that account is closed, somebody who left can no longer sign in here.";
    sso_ms: "Microsoft Entra ID" | "Microsoft Entra ID";
    sso_ms_text: "Công ty dùng Microsoft 365. Cần một đăng ký ứng dụng (app registration), không cần secret." | "The company uses Microsoft 365. Needs an app registration, no secret.";
    sso_saml: "SAML 2.0" | "SAML 2.0";
    sso_saml_text: "ADFS, Okta, Keycloak, Google Workspace, hoặc enterprise application của Entra." | "ADFS, Okta, Keycloak, Google Workspace, or an enterprise application in Entra.";
    sso_ldap: "Active Directory (LDAPS)" | "Active Directory (LDAPS)";
    sso_ldap_text: "Mạng không có internet. Nhân viên dùng mật khẩu Windows và Mã 6 số." | "A network without internet. People use their Windows password and a 6-digit code.";
    sso_on: "Đang bật" | "On";
    sso_require: "Đăng nhập thử được rồi, bạn có thể bắt buộc dùng cách này: chọn Microsoft hoặc SAML, rồi xem phần \"Bắt buộc đăng nhập một lần và lớp thứ hai\" ở bên dưới." | "Once this sign-in works you can require it: pick Microsoft or SAML and see \"Require single sign-on and a second factor\" below.";
    saml_1: "Ở nhà cung cấp danh tính, tạo một ứng dụng SAML cho kho." | "At the identity provider, make a SAML application for the vault.";
    saml_2: "Chép hai giá trị bên dưới sang đó: Entity ID và địa chỉ nhận trả lời (ACS). Chọn Name ID kiểu persistent, ký assertion và gửi kèm nhóm của người dùng." | "Copy the two values below into it: entity ID and reply address (ACS). Choose the persistent name ID, sign the assertion and send the groups of the person.";
    saml_3: "Tải tệp metadata XML của nhà cung cấp về, rồi chọn tệp đó bên dưới." | "Download the metadata XML of the provider and choose the file below.";
    saml_4: "Bấm Thử kết nối. Khi kết quả đạt, đánh dấu bật rồi bấm Lưu." | "Press Test. When it passes, tick the switch and press Save.";
    ldap_1: "Tạo một tài khoản chỉ đọc trong Active Directory cho kho." | "Make a read-only account for the vault in Active Directory.";
    ldap_2: "Điền địa chỉ ldaps:// của máy chủ miền và dán chứng chỉ CA của miền." | "Enter the ldaps:// address of the domain controllers and paste the CA certificate of the domain.";
    ldap_3: "Bấm Thử kết nối. Mỗi máy chủ miền phải trả lời \"dùng được\"." | "Press Test. Every domain controller has to answer that it works.";
    ldap_4: "Chọn khi nào dùng cách này rồi bấm Lưu." | "Choose when it is used and press Save.";
    last_try: "Mở một cửa sổ ẩn danh và đăng nhập thử bằng một tài khoản công ty." | "Open a private window and try to sign in with a company account.";
    last_grant: "Cấp quyền cho nhóm ở trang Quyền truy cập." | "Give the groups their rights on the page Access.";
    moved: "Phần này đang dùng địa chỉ {old}, khác địa chỉ của kho là {new}." | "This part still uses {old}, and the vault is at {new}.";
    moved_use: "Dùng địa chỉ của kho" | "Use the address of the vault";

    backup: "Sao lưu hằng ngày" | "Daily backup";
    log: "Chuyển nhật ký ra ngoài" | "Log forwarding";
}
