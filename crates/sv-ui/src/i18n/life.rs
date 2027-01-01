//! Versions, labels, filters and deletion of a secret.
catalogue! {
    []
    filter_tag: "Lọc theo nhãn: khóa hoặc khóa=giá trị" | "Filter by tag: key or key=value";
    filter_words: "Từ trong mô tả" | "Words of the description";
    removed_only: "Các bí mật đã xóa" | "Removed secrets";
    removed_none: "Không có bí mật nào đã xóa" | "No removed secret";
    removed_none_text: "Bí mật đã xóa nằm ở đây cho đến ngày bị xóa hẳn." | "A removed secret stays here until the day it is gone for good.";
    removed_on: "Ngày xóa" | "Removed on";
    gone_on: "Xóa hẳn ngày" | "Gone for good on";
    wait: "Thời gian chờ" | "Waiting time";
    days: "ngày" | "days";
    remove_text: "Ứng dụng sẽ không đọc được nữa. Khôi phục được cho đến ngày dưới đây; sau đó mất hẳn." | "Applications can no longer read it. It can be restored until the day below; after that it is gone for good.";
    use_again: "Dùng lại phiên bản này" | "Use this version again";
    use_title: "Dùng lại phiên bản này?" | "Use this version again?";
    use_text: "Ứng dụng sẽ đọc giá trị của phiên bản này. Phiên bản đang dùng được giữ lại với nhãn AWSPREVIOUS." | "Applications will read the value of this version. The one in use now is kept as AWSPREVIOUS.";
    use_never: "Giá trị này chưa bao giờ được dùng." | "This value was never in use.";
    use_service: "Mật khẩu tại dịch vụ không được đổi." | "The password at the service is not changed.";
    used: "Đã chuyển sang phiên bản đã chọn." | "The chosen version is in use.";
    label_add: "Thêm nhãn" | "Add label";
    label_name: "Tên nhãn" | "Name of the label";
    label_hint: "Một phiên bản mang nhãn này; đặt vào phiên bản khác thì nhãn chuyển đi. Không bắt đầu bằng AWS." | "One version carries the label; putting it on another moves it. Not starting with AWS.";
    label_remove: "Gỡ nhãn {name}" | "Remove the label {name}";
}
