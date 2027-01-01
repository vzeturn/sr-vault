//! "For developers": how an application reads a secret safely.
catalogue! { []
    title: "Cho lập trình viên" | "For developers";
    lead: "Ứng dụng đọc mật khẩu thế nào cho an toàn, cái gì bảo vệ mật khẩu, cắt quyền ra sao và ai đã đọc." | "How an application reads a secret safely, what protects it, how access is taken away and who has read it.";

    ways: "Ba cách đăng nhập, cách tốt nhất trước" | "Three ways in, best first";
    way_token: "Token của Kubernetes hoặc của pipeline" | "Token of Kubernetes or of a pipeline";
    way_token_when: "Dùng khi ứng dụng chạy trong Kubernetes, GitHub Actions hoặc GitLab CI. Không có mật khẩu nào được cất: nền tảng cấp token ngắn hạn, ứng dụng đổi nó lấy quyền đọc." | "Take it when the application runs in Kubernetes, GitHub Actions or GitLab CI. No password is stored: the platform gives a short-lived token and the application trades it for the right to read.";
    way_aws: "Cặp khóa dạng AWS" | "Key pair of AWS form";
    way_aws_when: "Dùng khi ứng dụng đã gọi AWS SDK hoặc AWS CLI. Đây không phải mật khẩu, nhưng vẫn là một khóa mà máy chủ của ứng dụng phải giữ; mặc định hết hạn sau 90 ngày." | "Take it when the application already uses the AWS SDK or CLI. It is not a password, but it is still a key that the server of the application has to keep; by default it ends after 90 days.";
    way_secret: "Mật mã máy dùng một lần hiện" | "Secret id, shown once";
    way_secret_when: "Dùng khi hai cách trên không được. Mật mã chỉ hiện một lần, mặc định hết hạn sau 90 ngày, đặt nó vào biến môi trường, không bao giờ vào mã nguồn." | "Take it when the two ways above do not fit. The secret is shown once and ends after 90 days by default; put it in an environment variable, never into the source code.";
    make_here: "Tạo ở trang Máy và ứng dụng" | "Make it on the machines page";
    make_ask: "Nhờ quản trị viên hoặc người quản lý bí mật tạo cho bạn." | "Ask an administrator or the person who manages the secret to make it for you.";

    code: "Mã mẫu" | "Sample code";
    code_lead: "Mã đã có sẵn địa chỉ của kho này. Tên bí mật là ví dụ: đổi thành tên của bạn, hoặc mở bí mật và xem phần “Dùng trong mã” để có mã đúng cho nó." | "The code has the address of this vault. The name of the secret is an example: put in yours, or open the secret and see “Use in code” for code that fits it.";
    open_secrets: "Mở danh sách bí mật" | "Open the secrets";
    cache: "Bộ nhớ đệm và khi đổi mật khẩu" | "The cache and a change of the password";
    cache_text: "Mã giữ giá trị trong một phút để không hỏi kho mỗi lần. Khi đăng nhập bị từ chối, mã đọc lại một lần rồi thử lại." | "The code keeps the value for one minute, so it does not ask the vault each time. After a refused sign-in it reads again once and tries again.";
    cache_one: "Một tài khoản: khi đổi mật khẩu có thể bị từ chối tối đa 1,8 giây." | "One account: at a change of the password there can be refusals for up to 1.8 s.";
    cache_two: "Hai tài khoản luân phiên: không lần nào bị từ chối." | "Two accounts in turn: no sign-in is refused.";

    protects: "Cái gì bảo vệ bí mật" | "What protects a secret";
    layer: "Lớp" | "Layer";
    does: "Tác dụng" | "What it does";
    l_tls: "Đường truyền TLS" | "TLS";
    l_tls_text: "Chỉ TLS 1.3 và 1.2 loại mạnh; không ai trên đường đi đọc được." | "Only TLS 1.3 and strong 1.2; nobody on the way can read it.";
    l_rights: "Phân quyền" | "Rights";
    l_rights_text: "Quyền cấp theo thư mục hoặc từng bí mật; không có quyền thì không thấy." | "Rights are given per folder or per secret; without one there is nothing to see.";
    l_address: "Giới hạn địa chỉ" | "Address limits";
    l_address_text: "Mỗi ứng dụng chỉ được gọi từ dải địa chỉ đã khai." | "An application may call only from the address ranges that were entered for it.";
    l_life: "Token có hạn" | "Tokens that end";
    l_life_text: "Token đăng nhập hết hạn sau 15 phút theo mặc định." | "The token of a sign-in ends after 15 minutes by default.";
    l_crypt: "Mã hóa" | "Encryption";
    l_crypt_text: "Giá trị được mã hóa trước khi ghi xuống đĩa; khóa gốc chỉ ở trong bộ nhớ, khi kho niêm phong thì không đọc được." | "Values are encrypted before they are written to disk; the root key is only in memory, and a sealed vault reads nothing.";
    l_record: "Ghi lại mọi lần đọc" | "Record of every read";
    l_record_text: "Mỗi lần đọc và mỗi lần bị từ chối đều vào nhật ký; không ghi được nhật ký thì không đưa bí mật." | "Every read and every refusal is recorded; if the record cannot be written, no secret is given.";

    cut: "Cắt quyền ngay" | "Take access away now";
    cut_lock: "Khóa một máy: trên trang Máy và ứng dụng, tắt “Đang dùng”. Bị từ chối ngay." | "Lock a machine: on the machines page switch “Enabled” off. It is refused at once.";
    cut_tokens: "Hủy mọi token của máy: “Cấp mật mã mới” với 0 giờ chồng lấn. Mật mã cũ, mọi token và khóa truy cập hết hiệu lực ngay." | "End every token of a machine: “New secret” with 0 hours of overlap. The old secret, every token and access key end at once.";
    cut_change: "Đổi mật khẩu ngay: mở bí mật và bấm đổi." | "Change the password now: open the secret and change it.";
    cut_open: "Mở trang Máy và ứng dụng" | "Open the machines page";
    cut_ask: "Bạn không có quyền khóa máy hoặc hủy token. Báo ngay quản trị viên hoặc người quản lý bí mật." | "You may not lock a machine or end tokens. Tell an administrator or the person who manages the secret at once.";
    cut_none: "Không có bí mật nào trong danh sách này mà bạn đổi được mật khẩu ngay." | "None of the secrets listed here has a password that you may change now.";

    reads: "Lần đọc của tôi và của máy" | "My reads and the reads of my machines";
    reads_lead: "Lịch sử từng bí mật chỉ người quản lý bí mật đó xem được. Chọn một bí mật." | "The history of a secret is shown only to who manages it. Choose a secret.";
    find: "Tìm bí mật" | "Find a secret";
    choose: "Chọn bí mật" | "Choose a secret";
    no_managed: "Bạn không quản lý bí mật nào trong danh sách này. Hỏi người quản lý bí mật xem ai đã đọc." | "You manage none of the secrets listed here. Ask who manages a secret who has read it.";
    more_secrets: "Còn nhiều bí mật hơn: gõ tên để tìm." | "There are more secrets: type a name to find one.";
    mine: "Của tôi" | "Mine";
    machines: "Của máy được đọc bí mật này" | "Of the machines that may read this secret";
    none: "Không có trong các bản ghi mới nhất." | "None in the newest records.";
    audit: "Xem toàn bộ nhật ký" | "See the whole audit log";

    errors: "Lỗi và mã của bạn nên làm gì" | "Errors and what your code should do";
    code_col: "Mã" | "Code";
    means: "Nghĩa là" | "Means";
    todo: "Mã nên làm" | "The code should";
    e401: "Đăng nhập bị từ chối hoặc token đã hết; máy bị tắt hoặc gọi sai địa chỉ." | "Sign-in refused or the token ended; also a machine switched off or a wrong address.";
    e401_do: "Đăng nhập lại một lần. Không lặp liên tục: sau nhiều lần sai sẽ phải chờ lâu dần." | "Sign in again once. Do not loop: after many wrong tries the waits grow.";
    e403: "Có quyền gì đó trên bí mật nhưng không có quyền dùng." | "There is some right on the secret, but not the right to use it.";
    e403_do: "Không thử lại. Nhờ người quản lý cấp quyền." | "Do not try again. Ask who manages the secret.";
    e404: "Không có tên đó, hoặc không có quyền nào trên nó (cố ý trả như nhau)." | "No such name, or no right on it at all (the same on purpose).";
    e404_do: "Kiểm tra tên và quyền." | "Check the name and the right.";
    e409: "Trạng thái không cho phép, hoặc bản ghi đã hỏng." | "The state does not allow it, or the stored record is damaged.";
    e409_do: "Không thử lại. Báo người quản lý." | "Do not try again. Tell who manages the secret.";
    e429: "Gọi quá nhiều." | "Too many calls.";
    e429_do: "Chờ đúng số giây của Retry-After." | "Wait as long as Retry-After says.";
    e503: "Kho đang niêm phong hoặc chưa sẵn sàng." | "The vault is sealed or not ready.";
    e503_do: "Dùng giá trị đang giữ, thử lại thưa dần. Một người phải mở niêm phong." | "Use the kept value and try again less and less often. A person has to unseal the vault.";
}
