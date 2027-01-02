//! Network settings of the machine, and its warnings.
pub const SENTENCES: &[(&str, &str)] = &[
    (
        "Another change of the network waits for its confirmation.",
        "Một thay đổi mạng khác đang chờ xác nhận.",
    ),
    (
        "This change of the network does not wait any more. The old settings are back, or it is already confirmed.",
        "Thay đổi mạng này không còn chờ nữa. Cài đặt cũ đã trở lại, hoặc thay đổi đã được xác nhận.",
    ),
    (
        "Another machine already uses this address.",
        "Một máy khác đang dùng địa chỉ này.",
    ),
    (
        "A second person has to approve settings, and a change of the network cannot wait for one. Make it at the console of the machine.",
        "Cài đặt cần người thứ hai duyệt, mà thay đổi mạng không chờ được. Hãy thay đổi tại màn hình console của máy.",
    ),
    (
        "Another network card is chosen at the console of the machine.",
        "Muốn đổi card mạng, hãy làm tại màn hình console của máy.",
    ),
    (
        "Backups are only on this machine. When it is lost, they are lost with it.",
        "Bản sao lưu chỉ nằm trên máy này. Mất máy là mất cả bản sao lưu.",
    ),
    ("Nothing would change.", "Không có gì thay đổi."),
    (
        "The change is not in use yet. Try again in a few seconds.",
        "Thay đổi chưa có hiệu lực. Hãy thử lại sau vài giây.",
    ),
    (
        "This connection is older than the change. Try again in a few seconds.",
        "Kết nối này có từ trước khi thay đổi. Hãy thử lại sau vài giây.",
    ),
    (
        "A network with DHCP is set at the console of the machine.",
        "Mạng có DHCP được đặt tại màn hình console của máy.",
    ),
    (
        "The confirmation has to come over the new address. Open the link to the new address.",
        "Phải xác nhận qua địa chỉ mới. Hãy mở liên kết tới địa chỉ mới.",
    ),
];
