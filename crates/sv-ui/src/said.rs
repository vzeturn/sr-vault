//! Sentences of the server, in the language of the page. The server speaks English; a sentence that is not in this list
//! is not shown as a reason (`tests/said.rs` finds the missing ones). `{name}` stands for a part that differs.
use crate::i18n::{Lang, fill};

/// Each line of an answer is one sentence. None: at least one of them is not known.
pub fn said(lang: Lang, text: &str) -> Option<String> {
    let lines: Option<Vec<_>> = text.lines().map(|l| one(lang, l)).collect();
    lines.filter(|l| !l.is_empty()).map(|l| l.join(" "))
}

fn one(lang: Lang, line: &str) -> Option<String> {
    crate::said_controls::all().find_map(|(en, vi)| {
        let parts = parts(en, line)?;
        Some(match lang {
            Lang::En => line.to_owned(),
            Lang::Vi => fill(vi, &parts),
        })
    })
}

/// What stands in the places of the pattern. The same name twice must stand for the same text.
fn parts<'a>(pattern: &'a str, line: &'a str) -> Option<Vec<(&'a str, &'a str)>> {
    if pattern == line {
        return Some(vec![]);
    }
    let (mut pattern, mut line) = (pattern, line);
    let mut out: Vec<(&str, &str)> = vec![];
    while let Some((before, rest)) = pattern.split_once('{') {
        let (name, after) = rest.split_once('}')?;
        line = line.strip_prefix(before)?;
        let next = after.split('{').next().unwrap_or_default();
        let end = if after.is_empty() {
            line.len()
        } else if next.len() == after.len() {
            line.len().checked_sub(next.len())?
        } else {
            line.find(next)?
        };
        let part = line.get(..end)?;
        match out.iter().find(|(n, _)| *n == name) {
            Some((_, same)) if *same != part => return None,
            Some(_) => {}
            None => out.push((name, part)),
        }
        line = line.get(end..)?;
        pattern = after;
    }
    (line == pattern).then_some(out)
}

/// English, Vietnamese.
pub const SENTENCES: &[(&str, &str)] = &[
    (
        "A review needs a name of at most 100 signs.",
        "Đợt rà soát cần một tên, tối đa 100 ký tự.",
    ),
    (
        "A review lasts 1 to 90 days.",
        "Một đợt rà soát kéo dài từ 1 đến 90 ngày.",
    ),
    (
        "Another review is still open. Finish it first.",
        "Còn một đợt rà soát chưa xong. Hãy kết thúc đợt đó trước.",
    ),
    (
        "There are too many grants for one review.",
        "Có quá nhiều quyền cho một đợt rà soát.",
    ),
    (
        "A note has at most 200 signs.",
        "Lý do dài tối đa 200 ký tự.",
    ),
    ("This review is finished.", "Đợt rà soát này đã kết thúc."),
    (
        "This right is already decided.",
        "Quyền này đã được quyết định.",
    ),
    (
        "There is no room for this note. Leave it out.",
        "Không còn chỗ cho lý do này. Hãy bỏ trống.",
    ),
    ("This right is already gone.", "Quyền này không còn nữa."),
    (
        "This right has changed since the review began. Look at it again.",
        "Quyền này đã đổi từ khi đợt rà soát bắt đầu. Hãy xem lại.",
    ),
    (
        "Another owner has to decide about a right of your own.",
        "Quyền của chính bạn phải do một chủ sở hữu khác quyết định.",
    ),
    (
        "Some rights are not decided yet.",
        "Còn quyền chưa quyết định.",
    ),
    (
        "A review is due every 7 to 366 days, or never.",
        "Chu kỳ rà soát là 7 đến 366 ngày, hoặc không nhắc.",
    ),
    (
        "No code can be written for this secret.",
        "Bí mật này không viết được mã mẫu.",
    ),
    (
        "The address begins with https:// and holds only a name or an IP address, perhaps with a port.",
        "Địa chỉ bắt đầu bằng https:// và chỉ gồm tên hoặc địa chỉ IP, có thể thêm cổng.",
    ),
    (
        "At most 20 further names or IP addresses, without https://, port or path.",
        "Nhiều nhất 20 tên hoặc địa chỉ IP khác, không có https://, cổng hay đường dẫn.",
    ),
    (
        "The metadata is valid and holds {n} certificate(s). The sign-in itself shows whether the identity provider knows this vault.",
        "Tệp metadata hợp lệ và có {n} chứng thư. Phải đăng nhập thử mới biết nhà cung cấp danh tính có nhận Kho này không.",
    ),
    (
        "SAML: the metadata file is not valid",
        "SAML: tệp metadata không hợp lệ.",
    ),
    (
        "SAML: entity id, address or certificates are not usable",
        "SAML: mã định danh, địa chỉ hoặc chứng thư không dùng được.",
    ),
    (
        "SAML: the metadata has no redirect sign-in address",
        "SAML: tệp metadata không có địa chỉ đăng nhập kiểu chuyển hướng.",
    ),
    (
        "SAML: the metadata has no usable certificate or has expired",
        "SAML: tệp metadata không có chứng thư dùng được hoặc đã hết hạn.",
    ),
    (
        "SAML: the entity id of the identity provider",
        "SAML: mã định danh của nhà cung cấp danh tính không đúng.",
    ),
    (
        "SAML: the clock tolerance is 0 to 120 seconds",
        "SAML: độ lệch đồng hồ cho phép là 0 đến 120 giây.",
    ),
    (
        "The clock tolerance is 0 to 120 seconds.",
        "Độ lệch đồng hồ cho phép là 0 đến 120 giây.",
    ),
    ("LDAP: no server", "LDAP: chưa có máy chủ nào."),
    (
        "LDAP: a server address is wrong",
        "LDAP: một địa chỉ máy chủ bị sai.",
    ),
    (
        "LDAP: a server address may hold only name and port",
        "LDAP: địa chỉ máy chủ chỉ gồm tên và cổng.",
    ),
    (
        "LDAP: only ldaps, or ldap with StartTLS, is allowed",
        "LDAP: chỉ được dùng ldaps, hoặc ldap kèm StartTLS.",
    ),
    (
        "LDAP: the CA certificate is not valid",
        "LDAP: chứng thư CA không hợp lệ.",
    ),
    (
        "LDAP: a CA certificate is required",
        "LDAP: cần có chứng thư CA.",
    ),
    (
        "LDAP: the service account needs a name and a password",
        "LDAP: tài khoản dịch vụ cần cả tên và mật khẩu.",
    ),
    ("LDAP: the base DN is empty", "LDAP: chưa nhập DN gốc."),
    (
        "LDAP: the base DN holds a sign that is not allowed",
        "LDAP: DN gốc có ký tự không được phép.",
    ),
    (
        "LDAP: the user filter must be valid and hold {user}",
        "LDAP: bộ lọc người dùng phải hợp lệ và có chỗ {user}.",
    ),
    (
        "LDAP: the user filter must stay valid with * in place of {user}",
        "LDAP: bộ lọc người dùng phải vẫn hợp lệ khi thay {user} bằng *.",
    ),
    (
        "LDAP: too many pairs of suffixes",
        "LDAP: có quá nhiều cặp đuôi tên.",
    ),
    (
        "LDAP: a suffix must be a domain, such as example.com",
        "LDAP: đuôi tên phải là một tên miền, ví dụ example.com.",
    ),
    ("{url}: works.", "{url}: hoạt động tốt."),
    (
        "{url}: the server refuses the account or its password.",
        "{url}: máy chủ từ chối tài khoản hoặc mật khẩu của tài khoản.",
    ),
    (
        "{url}: no answer ({reason}). Check that the name {name} is right, that the server listens on port {port}, that its certificate is from this CA and for this name, and that a firewall between the vault and the server lets TCP port {port} through.",
        "{url}: không trả lời ({reason}). Hãy kiểm tra: tên {name} có đúng không, máy chủ có mở cổng {port} không, chứng thư có phải do CA này cấp và đúng tên này không, tường lửa giữa Kho và máy chủ có cho qua cổng TCP {port} không.",
    ),
    ("At most 10 servers.", "Nhiều nhất 10 máy chủ."),
    (
        "The servers, the CA or the account changed: type the password of the account again.",
        "Máy chủ, CA hoặc tài khoản đã đổi: hãy nhập lại mật khẩu của tài khoản.",
    ),
    (
        "Idle time 1 to 1440 minutes, session 1 to 24 hours, second factor 1 to 60 minutes.",
        "Thời gian nghỉ từ 1 đến 1440 phút, phiên từ 1 đến 24 giờ, xác minh lại từ 1 đến 60 phút.",
    ),
    (
        "The sign-in at Microsoft is on. Only one of SAML and Microsoft can be on: switch Microsoft off first.",
        "Đăng nhập Microsoft đang bật. Chỉ bật được một trong hai, SAML hoặc Microsoft: hãy tắt Microsoft trước.",
    ),
    (
        "The label has at most 60 characters.",
        "Nhãn dài nhất 60 ký tự.",
    ),
    (
        "The server took a test message and confirmed it.",
        "Máy chủ đã nhận và xác nhận một bản tin thử.",
    ),
    (
        "The server needs a name or address and a port.",
        "Cần nhập tên hoặc địa chỉ máy chủ và cổng.",
    ),
    (
        "The certificate of the CA of the log server is needed, as PEM.",
        "Cần chứng thư CA của máy chủ nhật ký, dạng PEM.",
    ),
    (
        "Check that the name {host} is right, that the server listens for TLS on port {port}, and that a firewall between the vault and the server lets this TCP port through.",
        "Hãy kiểm tra: tên {host} có đúng không, máy chủ có nhận TLS ở cổng {port} không, tường lửa giữa Kho và máy chủ có cho qua cổng TCP này không.",
    ),
    (
        "The settings are not usable: they need a host, a port and the CA of the server.",
        "Cài đặt chưa dùng được: cần máy chủ, cổng và CA của máy chủ.",
    ),
    (
        "The server cannot be reached.",
        "Không kết nối được tới máy chủ.",
    ),
    (
        "The certificate of the server is not from this CA or not for this name.",
        "Chứng thư của máy chủ không do CA này cấp hoặc không đúng tên này.",
    ),
    (
        "The connection broke while the records were sent.",
        "Kết nối bị đứt khi đang gửi bản ghi.",
    ),
    (
        "The server took the data but did not close the connection as RFC 5425 (4.4) asks, so nobody knows whether it has everything.",
        "Máy chủ đã nhận dữ liệu nhưng không đóng kết nối đúng như RFC 5425 (4.4), nên không biết chắc nó có nhận đủ không.",
    ),
    (
        "The vault could not give or note the records.",
        "Kho không lấy hoặc không ghi nhận được các bản ghi.",
    ),
    (
        "The settings are damaged. Save them again.",
        "Cài đặt bị hỏng. Hãy lưu lại.",
    ),
    (
        "The audit is not forwarded to a log server, so an old copy of the whole vault cannot be noticed.",
        "Nhật ký chưa được gửi sang máy chủ nhật ký, nên không phát hiện được nếu cả Kho bị thay bằng một bản cũ.",
    ),
    (
        "{n} audit records wait for the log server. {t}",
        "{n} bản ghi nhật ký đang chờ máy chủ nhật ký.",
    ),
    (
        "Another backup is being made.",
        "Đang có một bản sao lưu khác được tạo.",
    ),
    (
        "The daily backup failed. See the audit.",
        "Sao lưu hằng ngày bị lỗi. Hãy xem nhật ký.",
    ),
    ("No daily backup is made.", "Chưa bật sao lưu hằng ngày."),
    ("There is no backup yet.", "Chưa có bản sao lưu nào."),
    (
        "The newest backup is {days} days old.",
        "Bản sao lưu mới nhất đã {days} ngày tuổi.",
    ),
    (
        "The folder of the backups cannot be read.",
        "Không đọc được thư mục sao lưu.",
    ),
    (
        "The time is between 00:00 and 23:59.",
        "Giờ phải từ 00:00 đến 23:59.",
    ),
    (
        "Between 1 and 60 backups are kept.",
        "Giữ từ 1 đến 60 bản sao lưu.",
    ),
    ("The product needs a name.", "Sản phẩm cần có tên."),
    (
        "A colour is written as #rrggbb.",
        "Màu phải viết dạng #rrggbb.",
    ),
    (
        "A font must be a WOFF2 file.",
        "Phông chữ phải là tệp WOFF2.",
    ),
    (
        "The picture must be a plain SVG: no script, no links to other places, no embedded pages. In a drawing program choose \"plain SVG\".",
        "Hình phải là SVG thuần: không có mã lệnh, liên kết ra ngoài hay trang nhúng. Trong phần mềm vẽ, hãy chọn \"plain SVG\".",
    ),
    (
        "The PFX file is not valid base64.",
        "Tệp PFX không phải base64 hợp lệ.",
    ),
    (
        "The PFX file cannot be opened. Check the file and its password.",
        "Không mở được tệp PFX. Hãy kiểm tra tệp và mật khẩu.",
    ),
    (
        "The PFX file has to hold exactly one private key.",
        "Tệp PFX phải có đúng một khóa riêng.",
    ),
    (
        "The private key in the PFX file is of an unknown kind.",
        "Không nhận ra loại khóa riêng trong tệp PFX.",
    ),
    (
        "The certificate is not valid PEM.",
        "Chứng thư không phải PEM hợp lệ.",
    ),
    (
        "The private key has a password. Import it as a PFX file.",
        "Khóa riêng có mật khẩu. Hãy nhập bằng tệp PFX.",
    ),
    (
        "The private key is not valid PEM.",
        "Khóa riêng không phải PEM hợp lệ.",
    ),
    (
        "One of the certificates cannot be read.",
        "Có một chứng thư không đọc được.",
    ),
    (
        "The service is not ready: a check and a trial must pass first.",
        "Dịch vụ chưa sẵn sàng: phải qua bước kiểm tra và chạy thử trước.",
    ),
    (
        "Somebody else is changing this service.",
        "Có người khác đang sửa dịch vụ này.",
    ),
    (
        "This kind of system is not available.",
        "Loại hệ thống này chưa dùng được.",
    ),
    (
        "This account must never be changed by the vault.",
        "Kho không bao giờ được đổi mật khẩu của tài khoản này.",
    ),
    (
        "Another secret holds this account.",
        "Một bí mật khác đang giữ tài khoản này.",
    ),
    (
        "The secret is not bound to a service.",
        "Bí mật chưa được gắn với dịch vụ nào.",
    ),
    (
        "The present value was not proven by a sign-in at the service.",
        "Giá trị hiện tại chưa được xác nhận bằng một lần đăng nhập vào dịch vụ.",
    ),
    (
        "The secret has no field username and password.",
        "Bí mật không có trường username và password.",
    ),
    (
        "A rotation of this secret is not finished.",
        "Một lần đổi mật khẩu của bí mật này chưa xong.",
    ),
    (
        "The vault is working with this service. Try again shortly.",
        "Kho đang làm việc với dịch vụ này. Hãy thử lại sau ít phút.",
    ),
    (
        "The last rotation of this secret did not fail.",
        "Lần đổi mật khẩu gần nhất của bí mật này không bị lỗi.",
    ),
    (
        "Rotation is off for this secret.",
        "Bí mật này chưa bật tự động đổi mật khẩu.",
    ),
    (
        "A trial or another change of this service is running.",
        "Dịch vụ này đang chạy thử hoặc đang được sửa.",
    ),
    (
        "The service was changed during the check.",
        "Dịch vụ đã bị sửa trong lúc kiểm tra.",
    ),
    (
        "Too many wrong passwords for this account. Try again later.",
        "Tài khoản này nhập sai mật khẩu quá nhiều lần. Hãy thử lại sau.",
    ),
    (
        "This check does not belong to these values.",
        "Lần kiểm tra này không phải của các giá trị đang nhập.",
    ),
    (
        "Another service has this name.",
        "Đã có dịch vụ khác mang tên này.",
    ),
    (
        "Another service has this address.",
        "Đã có dịch vụ khác dùng địa chỉ này.",
    ),
    (
        "Somebody else changed this service.",
        "Người khác vừa sửa dịch vụ này.",
    ),
    (
        "The type of a service cannot change.",
        "Không đổi được loại của dịch vụ.",
    ),
    (
        "Secrets are bound to this service.",
        "Đang có bí mật gắn với dịch vụ này.",
    ),
    (
        "The server does not answer now.",
        "Máy chủ hiện không trả lời.",
    ),
    (
        "The server shows another fingerprint now.",
        "Máy chủ hiện đưa ra một dấu vân tay chứng thư khác.",
    ),
    (
        "This is no certificate of a CA in PEM form.",
        "Đây không phải là chứng thư CA dạng PEM.",
    ),
    (
        "Set the address of this server first: the certificate is for it.",
        "Hãy đặt địa chỉ của máy chủ này trước, vì chứng thư được cấp cho địa chỉ đó.",
    ),
    (
        "The directory address starts with https:// and holds no user name and no #.",
        "Địa chỉ thư mục ACME bắt đầu bằng https://, không có tên người dùng và không có dấu #.",
    ),
    (
        "That is no e-mail address.",
        "Đây không phải là địa chỉ e-mail.",
    ),
    (
        "The key id of the external account binding is not valid.",
        "Mã khóa liên kết tài khoản (EAB) không hợp lệ.",
    ),
    (
        "Paste the certificate of the CA that signed the certificate of the ACME server, as PEM.",
        "Hãy dán chứng thư của CA đã ký chứng thư của máy chủ ACME, dạng PEM.",
    ),
    (
        "A binding key needs its key id.",
        "Khóa liên kết cần có mã khóa đi kèm.",
    ),
    (
        "Type the binding key of this key id.",
        "Hãy nhập khóa liên kết của mã khóa này.",
    ),
    (
        "The binding key is base64 and at least 16 bytes long.",
        "Khóa liên kết ở dạng base64 và dài ít nhất 16 byte.",
    ),
    (
        "The saved settings of ACME cannot be read, so the certificate is not renewed.",
        "Không đọc được cài đặt ACME đã lưu, nên chứng thư không được gia hạn.",
    ),
    (
        "The certificate cannot be fetched by ACME. The one in use stays until its end.",
        "Không lấy được chứng thư qua ACME. Chứng thư đang dùng vẫn giữ đến khi hết hạn.",
    ),
    ("The certificate has ended.", "Chứng thư đã hết hạn."),
    (
        "The certificate is not valid yet.",
        "Chứng thư chưa đến ngày có hiệu lực.",
    ),
    (
        "This is the certificate of a CA, not of a server.",
        "Đây là chứng thư của CA, không phải của máy chủ.",
    ),
    (
        "The certificate holds no server name (subject alternative name).",
        "Chứng thư không có tên máy chủ (subject alternative name).",
    ),
    (
        "The certificate cannot be read.",
        "Không đọc được chứng thư.",
    ),
    (
        "The certificate is not meant for a server (TLS web server authentication).",
        "Chứng thư này không dành cho máy chủ (TLS web server authentication).",
    ),
    (
        "The certificate is signed with SHA-1 or MD5. Ask for one with SHA-256.",
        "Chứng thư ký bằng SHA-1 hoặc MD5. Hãy xin bản ký bằng SHA-256.",
    ),
    (
        "The key of the certificate is too short. RSA needs 2048 bits.",
        "Khóa của chứng thư quá ngắn. RSA cần 2048 bit.",
    ),
    (
        "Give either a certificate in PEM or a PFX file.",
        "Chỉ đưa một trong hai: chứng thư PEM hoặc tệp PFX.",
    ),
    ("Between 1 and 10 certificates.", "Từ 1 đến 10 chứng thư."),
    (
        "No request waits for a certificate. Give the private key too.",
        "Không có yêu cầu nào đang chờ chứng thư. Hãy đưa cả khóa riêng.",
    ),
    (
        "The certificate does not belong to the last request made here.",
        "Chứng thư không khớp với yêu cầu gần nhất tạo tại đây.",
    ),
    (
        "The private key does not belong to the certificate.",
        "Khóa riêng không khớp với chứng thư.",
    ),
    (
        "Between 1 and 50 names or addresses, without scheme, port or path.",
        "Từ 1 đến 50 tên hoặc địa chỉ, không kèm giao thức, cổng hay đường dẫn.",
    ),
    (
        "The common name has at most 64 characters.",
        "Tên chung (CN) dài nhất 64 ký tự.",
    ),
    ("The setup is finished.", "Việc thiết lập đã xong."),
    (
        "The server cannot do this on this machine. Do it on the machine itself.",
        "Máy chủ không làm được việc này trên máy này. Hãy làm ngay tại máy.",
    ),
    ("This time cannot be right.", "Giờ này không thể đúng."),
    (
        "The machine does not accept this.",
        "Máy không chấp nhận thay đổi này.",
    ),
    (
        "The machine did not do it. Use the console of the machine.",
        "Máy không làm được việc này. Hãy dùng màn hình console của máy.",
    ),
    (
        "The tenant id must be the GUID of your own tenant. It is on the overview page of the app registration.",
        "Mã tenant phải là GUID của chính tổ chức bạn. Mã này ở trang tổng quan của app registration.",
    ),
    (
        "The client id must be a GUID. It is on the overview page of the app registration.",
        "Mã client phải là GUID. Mã này ở trang tổng quan của app registration.",
    ),
    (
        "The SAML settings are damaged, so nobody knows whether SAML was on. Save them again first.",
        "Cài đặt SAML bị hỏng nên không biết SAML có đang bật không. Hãy lưu lại cài đặt SAML trước.",
    ),
    (
        "SAML is on. Only one of SAML and Microsoft can be on: switch SAML off first.",
        "SAML đang bật. Chỉ bật được một trong hai, SAML hoặc Microsoft: hãy tắt SAML trước.",
    ),
    (
        "Test the sign-in first. A passed test counts for one day, and only for these ids and this address.",
        "Hãy đăng nhập thử trước. Kết quả thử có hiệu lực một ngày, chỉ cho đúng các mã và địa chỉ này.",
    ),
    (
        "There is no way back yet: a local account with the role owner or administrator has to sign in once with a second factor.",
        "Chưa có đường lui: một tài khoản nội bộ có vai trò chủ sở hữu hoặc quản trị phải đăng nhập một lần bằng mã xác minh.",
    ),
    (
        "This version does not fetch the signing keys itself. The browsers of the administrators report them.",
        "Bản này không tự tải khóa ký. Trình duyệt của người quản trị sẽ gửi khóa về.",
    ),
    (
        "Save the tenant id and the client id first.",
        "Hãy lưu mã tenant và mã client trước.",
    ),
    (
        "The sign-in works. Nobody was signed in and nothing was linked.",
        "Đăng nhập hoạt động tốt. Không có ai được đăng nhập và không có gì được liên kết.",
    ),
    (
        "The answer of Microsoft did not pass: {why}.",
        "Trả lời của Microsoft không đạt: {why}.",
    ),
    (
        "This is not a list of signing keys of Microsoft for this tenant.",
        "Đây không phải danh sách khóa ký của Microsoft cho tổ chức này.",
    ),
    (
        "Nobody with this name has signed in yet. The person has to try once, then the vault knows the account.",
        "Chưa có ai đăng nhập bằng tên này. Người đó cần thử đăng nhập một lần, sau đó Kho mới biết tài khoản.",
    ),
    (
        "More than one account has this name. Use the id of the account from the audit.",
        "Có nhiều tài khoản trùng tên này. Hãy dùng mã tài khoản trong nhật ký.",
    ),
    (
        "The vault needs no recovery: an owner can sign in.",
        "Kho không cần khôi phục: vẫn có chủ sở hữu đăng nhập được.",
    ),
    (
        "A record is damaged and nobody can say which one. Look through accounts, second factors, machines and settings before it is removed.",
        "Có một bản ghi bị hỏng nhưng không xác định được là bản nào. Hãy xem lại tài khoản, mã xác minh, máy và cài đặt trước khi gỡ bỏ.",
    ),
    (
        "The record is damaged or gone. Its content cannot be shown. Set it up again, then remove this entry if it is still here.",
        "Bản ghi bị hỏng hoặc đã mất nên không xem được nội dung. Hãy thiết lập lại, rồi gỡ mục này nếu nó vẫn còn.",
    ),
    ("Between 1 and 500 ids.", "Từ 1 đến 500 mã."),
    (
        "The vault is set up. Its owner can restore a backup.",
        "Kho đã được thiết lập. Chủ sở hữu có thể khôi phục từ bản sao lưu.",
    ),
    (
        "The backup is damaged. Nothing was changed.",
        "Bản sao lưu bị hỏng. Chưa có gì thay đổi.",
    ),
    (
        "No backup waits for its shares.",
        "Không có bản sao lưu nào đang chờ mảnh khóa.",
    ),
    (
        "This backup has other recovery shares than the vault in use, so it cannot replace it. Restore it on a new machine.",
        "Bản sao lưu này dùng bộ mảnh khóa khác với Kho đang chạy nên không thay thế được. Hãy khôi phục trên một máy mới.",
    ),
    (
        "A backup is being restored.",
        "Đang khôi phục một bản sao lưu.",
    ),
    (
        "The backup was made by a newer version. Update this server first.",
        "Bản sao lưu do phiên bản mới hơn tạo ra. Hãy cập nhật máy chủ này trước.",
    ),
    (
        "This file is not a backup.",
        "Tệp này không phải bản sao lưu.",
    ),
    (
        "No restore waits for a review.",
        "Không có lần khôi phục nào chờ xem lại.",
    ),
    (
        "This is your own account.",
        "Đây là tài khoản của chính bạn.",
    ),
    (
        "The user name of an account cannot be changed.",
        "Không đổi được tên đăng nhập của tài khoản.",
    ),
    ("There is no such machine.", "Không có máy này."),
    (
        "Another machine has this name.",
        "Đã có máy khác dùng tên này.",
    ),
    (
        "Choose one account of each kind.",
        "Hãy chọn mỗi loại một tài khoản.",
    ),
    ("The vault is set up already.", "Kho đã được thiết lập rồi."),
    (
        "Between 2 and 16 shares, and at least 2 of them to open the vault.",
        "Từ 2 đến 16 mảnh khóa, và cần ít nhất 2 mảnh để mở Kho.",
    ),
    (
        "This machine has no TPM, so it cannot open the vault by itself.",
        "Máy này không có TPM nên không tự mở Kho được.",
    ),
    (
        "Another file of yours is still on its way. Wait for its end.",
        "Một tệp khác của bạn đang được gửi. Hãy đợi gửi xong.",
    ),
    (
        "There is no space for this file now. Ask for less, or try again later.",
        "Hiện không đủ chỗ cho tệp này. Hãy lấy ít hơn hoặc thử lại sau.",
    ),
    (
        "The last break-glass account with the owner role must stay.",
        "Phải giữ lại tài khoản khẩn cấp cuối cùng có vai trò chủ sở hữu.",
    ),
    ("The request broke off.", "Yêu cầu bị đứt giữa chừng."),
    ("The upload broke off.", "Việc gửi tệp bị đứt giữa chừng."),
    (
        "The second factor is set up already.",
        "Mã xác minh đã được thiết lập rồi.",
    ),
    (
        "This account is linked to somebody else.",
        "Tài khoản này đã được liên kết với người khác.",
    ),
    ("This name is taken.", "Tên này đã có người dùng."),
    (
        "The password needs 14 or more characters and must not hold the user name.",
        "Mật khẩu cần ít nhất 14 ký tự và không được chứa tên đăng nhập.",
    ),
    (
        "give at least one address range",
        "Hãy nhập ít nhất một dải địa chỉ được phép kết nối.",
    ),
    (
        "not an address range: {text}",
        "Không phải dải địa chỉ hợp lệ: {text}",
    ),
    (
        "token life: 60 seconds to 12 hours",
        "Thời hạn thẻ truy cập phải từ 60 giây đến 12 giờ.",
    ),
    (
        "machine name: 1 to 128 letters, digits, spaces and signs without accents",
        "Tên máy gồm 1 đến 128 chữ cái không dấu, chữ số, dấu cách và ký hiệu.",
    ),
    (
        "The old secret id still works. Wait for its end, or end every old one now with an overlap of 0.",
        "Mật mã cũ vẫn còn dùng được. Hãy chờ nó hết hạn, hoặc nhập 0 giờ để ngừng ngay mọi mật mã cũ.",
    ),
    (
        "The secret id of the machine {name} has ended.",
        "Mật mã của máy {name} đã hết hạn.",
    ),
    (
        "The secret id of the machine {name} ends within a day.",
        "Mật mã của máy {name} hết hạn trong vòng một ngày.",
    ),
    (
        "The secret id of the machine {name} ends in {days} days.",
        "Mật mã của máy {name} hết hạn sau {days} ngày.",
    ),
    (
        "overlap: 0 to 24 hours",
        "Số giờ mật mã cũ còn dùng được phải từ 0 đến 24.",
    ),
    (
        "life of the secret id: 0 (no end) to 3650 days",
        "Số ngày dùng được của mật mã phải từ 0 (không hết hạn) đến 3650.",
    ),
    (
        "token sign-in: the key list is not a JWKS with a usable key (RSA, P-256, Ed25519)",
        "Đăng nhập bằng mã đã ký: danh sách khóa không phải JWKS có khóa dùng được (RSA, P-256, Ed25519).",
    ),
    (
        "token sign-in: too many keys",
        "Đăng nhập bằng mã đã ký: danh sách có quá nhiều khóa.",
    ),
    (
        "token sign-in: two keys have the same id",
        "Đăng nhập bằng mã đã ký: có hai khóa trùng mã khóa.",
    ),
    (
        "token sign-in: the key list holds a private key; paste public keys only",
        "Đăng nhập bằng mã đã ký: danh sách có khóa riêng tư. Chỉ dán khóa công khai.",
    ),
    (
        "token sign-in: issuer and audience are needed",
        "Đăng nhập bằng mã đã ký: cần có nơi cấp mã và đối tượng nhận.",
    ),
    (
        "token sign-in: 1 to 16 claim rules, each with a name and a value",
        "Đăng nhập bằng mã đã ký: cần 1 đến 16 điều kiện, mỗi điều kiện có tên và giá trị.",
    ),
    (
        "token sign-in: a rule on the subject, repository, project or namespace is needed; a beginning names the owner and ends in / or : before the *",
        "Đăng nhập bằng mã đã ký: cần một điều kiện về sub, kho mã, dự án hoặc namespace. Phần đầu phải nêu chủ sở hữu và có / hoặc : ngay trước dấu *.",
    ),
    (
        "token sign-in: the address of the keys is an https address",
        "Đăng nhập bằng mã đã ký: địa chỉ lấy khóa phải là địa chỉ https.",
    ),
    (
        "token sign-in: either pasted keys, or an https address with its CA certificate",
        "Đăng nhập bằng mã đã ký: chỉ chọn một cách: dán khóa, hoặc điền địa chỉ https cùng chứng thư CA.",
    ),
    (
        "token sign-in: the CA certificate (PEM) of the key address is needed",
        "Đăng nhập bằng mã đã ký: cần chứng thư CA (PEM) của địa chỉ lấy khóa.",
    ),
    (
        "a certificate fingerprint is 64 hex digits (SHA-256)",
        "Dấu vân tay chứng thư gồm 64 chữ số hệ 16 (SHA-256).",
    ),
    (
        "this name or certificate belongs to another machine",
        "Tên hoặc chứng thư này đã thuộc về máy khác.",
    ),
    (
        "user name: letters, digits, dot, dash",
        "Tên đăng nhập chỉ gồm chữ cái không dấu, chữ số, dấu chấm và gạch nối.",
    ),
    (
        "The free space on the disk is not known.",
        "Không biết ổ đĩa còn trống bao nhiêu.",
    ),
    (
        "These settings are damaged and do not work: {names}. Save them again.",
        "Các cài đặt này bị hỏng và không hoạt động: {names}. Hãy lưu lại.",
    ),
    (
        "{n} stored records are damaged or gone. An owner finds them on the list of the recovery and can remove them there.",
        "{n} bản ghi bị hỏng hoặc đã mất. Chủ sở hữu xem và gỡ chúng trong danh sách khôi phục.",
    ),
    (
        "{n} alerts about wrong passwords or codes in the last 24 hours. See the audit.",
        "{n} cảnh báo về mật khẩu hoặc mã sai trong 24 giờ qua. Hãy xem nhật ký.",
    ),
];
