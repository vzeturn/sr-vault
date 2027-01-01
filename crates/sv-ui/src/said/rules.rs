//! Why a text of the rules for machines is not accepted.

/// English, Vietnamese.
pub const SENTENCES: &[(&str, &str)] = &[
    (
        "A principal of the policy is not a machine of this vault.",
        "Một máy nêu trong quy tắc không phải là máy của kho này.",
    ),
    (
        "Somebody else changed this secret. Open it again and repeat your change.",
        "Người khác vừa sửa bí mật này. Hãy mở lại rồi làm lại thay đổi của bạn.",
    ),
    (
        "A resource of the policy is not this secret.",
        "Một tài nguyên trong quy tắc không phải là bí mật này.",
    ),
    (
        "{what} is empty or of the wrong form",
        "Phần {what} đang trống hoặc viết sai dạng.",
    ),
    (
        "the policy is longer than 20480 characters",
        "Văn bản quy tắc dài quá 20480 ký tự.",
    ),
    (
        "the policy is not valid JSON",
        "Văn bản quy tắc không phải JSON hợp lệ.",
    ),
    ("unknown policy version", "Phiên bản quy tắc không biết."),
    ("Id must be text", "Id phải là chữ."),
    (
        "the policy has no statement",
        "Văn bản không có câu lệnh nào.",
    ),
    ("unknown element", "Có một phần tử không biết."),
    ("Sid must be text", "Sid phải là chữ."),
    (
        "Effect must be Allow or Deny",
        "Effect phải là Allow hoặc Deny.",
    ),
    (
        "NotPrincipal belongs to a Deny without Principal",
        "NotPrincipal chỉ đi với Deny và không có Principal.",
    ),
    (
        "NotPrincipal takes named machines only",
        "NotPrincipal chỉ nhận tên máy cụ thể.",
    ),
    (
        "Principal is missing or of an unsupported kind",
        "Thiếu Principal hoặc Principal thuộc loại không được hỗ trợ.",
    ),
    (
        "unsupported principal: * or arn:aws:iam::000000000000:user/<machine>",
        "Principal không được hỗ trợ: chỉ * hoặc arn:aws:iam::000000000000:user/<tên máy>.",
    ),
    ("unknown action", "Có một thao tác không biết."),
    ("unsupported resource", "Tài nguyên không được hỗ trợ."),
    ("unsupported condition", "Điều kiện không được hỗ trợ."),
    ("an address is not valid", "Có một địa chỉ không hợp lệ."),
];
