//! Sentences about who may sign in and the review of the access rights.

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
        "Switch on the sign-in at Microsoft or SAML first, and let an administrator or an owner sign in through it once.",
        "Hãy bật đăng nhập Microsoft hoặc SAML trước, rồi để một quản trị viên hoặc chủ sở hữu đăng nhập qua đó một lần.",
    ),
    (
        "An administrator or an owner has to sign in through the identity provider once before this can be switched on.",
        "Một quản trị viên hoặc chủ sở hữu phải đăng nhập qua nhà cung cấp một lần rồi mới bật được.",
    ),
    (
        "Only the identity provider may be used to sign in: switch that off first, then the provider.",
        "Đang chỉ cho đăng nhập qua nhà cung cấp: hãy tắt quy định đó trước, rồi mới tắt nhà cung cấp.",
    ),
    (
        "At most 10 authentication context values, each of 1 to 256 characters.",
        "Tối đa 10 giá trị ngữ cảnh xác thực, mỗi giá trị từ 1 đến 256 ký tự.",
    ),
];
