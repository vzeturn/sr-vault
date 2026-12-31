//! Vietnamese words for what the system helper answers at the console. The helper, the journal and the audit log keep
//! English; a sentence that is not listed here is shown as it came, so nothing is lost.
use crate::ui::Lang;

const WHOLE: [(&str, &str); 38] = [
    (
        "another change is waiting for its confirmation",
        "Một thay đổi khác đang chờ xác nhận.",
    ),
    (
        "another update is not finished",
        "Một bản cập nhật khác chưa xong.",
    ),
    (
        "an update is being written",
        "Đang ghi một bản cập nhật. Đợi ghi xong rồi làm lại.",
    ),
    (
        "a checksum is wrong",
        "Tệp cập nhật bị hỏng: sai mã kiểm tra. Hãy chép lại tệp.",
    ),
    (
        "each entry is one server and one port",
        "Mỗi dòng là một máy chủ và một cổng.",
    ),
    (
        "no usable settings file",
        "Không có tệp cấu hình dùng được.",
    ),
    ("not a regular file", "Đây không phải là một tệp thường."),
    ("port 0 is not allowed", "Không dùng được cổng 0."),
    ("the clock was not set", "Chưa đặt được đồng hồ."),
    (
        "the confirmation did not come over the new address",
        "Xác nhận không đến từ địa chỉ mới.",
    ),
    ("the console password is needed", "Cần mật khẩu console."),
    (
        "the data partition is already open",
        "Phân vùng dữ liệu đã mở rồi.",
    ),
    (
        "the data partition is not open",
        "Phân vùng dữ liệu chưa mở.",
    ),
    ("the destination is too wide", "Địa chỉ đích quá rộng."),
    (
        "the disk did not keep the data",
        "Ổ đĩa không giữ được dữ liệu vừa ghi. Hãy kiểm tra ổ đĩa.",
    ),
    (
        "the file is cut off",
        "Tệp cập nhật bị thiếu phần cuối. Hãy chép lại tệp.",
    ),
    (
        "the gateway must be in the subnet or link-local",
        "Gateway phải nằm trong mạng con của máy.",
    ),
    (
        "the hardware clock was not set",
        "Chưa đặt được đồng hồ phần cứng.",
    ),
    (
        "the list of servers holds an address that is not allowed",
        "Danh sách máy chủ có địa chỉ không được phép.",
    ),
    (
        "the request is too long or cut off",
        "Yêu cầu quá dài hoặc bị cắt.",
    ),
    ("the settings are damaged", "Tệp cấu hình bị hỏng."),
    (
        "the settings are damaged, set them again at the console",
        "Tệp cấu hình bị hỏng. Hãy đặt lại ở màn hình này.",
    ),
    ("the setup is finished", "Việc cài đặt đã xong."),
    (
        "the signature is not valid",
        "Chữ ký của tệp cập nhật không đúng. Không cài tệp này.",
    ),
    ("the system refused it", "Hệ thống từ chối."),
    (
        "there is extra data at the end",
        "Tệp cập nhật có dữ liệu thừa ở cuối. Không cài tệp này.",
    ),
    (
        "there is no medium with the label SVUPDATE",
        "Không thấy đĩa hoặc USB có nhãn SVUPDATE.",
    ),
    (
        "there is no previous version to go back to",
        "Không có bản trước để quay về.",
    ),
    (
        "there is no such change waiting; the time may be over",
        "Không còn thay đổi nào đang chờ. Có thể đã hết giờ xác nhận.",
    ),
    ("this address is not banned", "Địa chỉ này không bị chặn."),
    ("this is not a possible time", "Giờ này không hợp lệ."),
    (
        "this is not an installed SR Vault",
        "Đây không phải là SR Vault đã cài.",
    ),
    (
        "this is not an SR Vault update file",
        "Đây không phải là tệp cập nhật của SR Vault.",
    ),
    (
        "this start is not a trial of an update",
        "Lần khởi động này không phải là chạy thử bản cập nhật.",
    ),
    ("too many entries", "Quá nhiều dòng."),
    ("unknown request", "Yêu cầu không rõ."),
    ("wrong password or key", "Sai mật khẩu hoặc khóa."),
    ("wrong recovery key", "Sai khóa phục hồi."),
];

/// Sentences with a value inside: what stands before it, what stands after it, and the words with {} for it.
const AROUND: [(&str, &str, &str); 12] = [
    (
        "address ",
        " is already used by another machine",
        "Địa chỉ {} đang được một máy khác dùng.",
    ),
    ("wait ", " seconds", "Hãy đợi {} giây rồi thử lại."),
    ("time zone ", " does not exist", "Không có múi giờ {}."),
    (
        "the settings could not be applied, the old ones are back: ",
        "",
        "Không áp dụng được cấu hình, đã trả lại cấu hình cũ: {}",
    ),
    (
        "the settings could not be saved: ",
        "",
        "Không lưu được cấu hình: {}",
    ),
    ("the content is damaged: ", "", "Nội dung tệp bị hỏng: {}"),
    ("read or write error: ", "", "Lỗi đọc hoặc ghi: {}"),
    (
        "the data partition stays closed: ",
        "",
        "Phân vùng dữ liệu chưa mở được: {}",
    ),
    (
        "the new system cannot be entered in the TPM: ",
        "",
        "Không ghi được hệ thống mới vào TPM: {}",
    ),
    (
        "the TPM could not be bound again: ",
        "",
        "Không gắn lại được TPM: {}",
    ),
    (
        "the new version could not be confirmed: ",
        "",
        "Không xác nhận được bản mới: {}",
    ),
    (
        "the system helper does not answer: ",
        "",
        "Dịch vụ hệ thống không trả lời: {}",
    ),
];

pub fn words(l: Lang, text: &str) -> String {
    if l == Lang::En {
        return text.to_owned();
    }
    if let Some((_, vi)) = WHOLE.iter().find(|(en, _)| *en == text) {
        return (*vi).to_owned();
    }
    if let Some((new, old)) = text
        .strip_prefix("version ")
        .and_then(|t| t.split_once(" is not newer than the installed "))
    {
        return format!("Bản {new} không mới hơn bản đang cài {old}.");
    }
    AROUND
        .iter()
        .find_map(|(before, after, vi)| {
            let value = text.strip_prefix(before)?.strip_suffix(after)?;
            Some(vi.replace("{}", value))
        })
        .unwrap_or_else(|| text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_are_said_in_the_language_of_the_console_and_nothing_is_lost() {
        let vi = |t| words(Lang::Vi, t);
        assert_eq!(vi("wrong password or key"), "Sai mật khẩu hoặc khóa.");
        assert_eq!(vi("wait 30 seconds"), "Hãy đợi 30 giây rồi thử lại.");
        assert_eq!(
            vi("version 0.1 is not newer than the installed 0.2"),
            "Bản 0.1 không mới hơn bản đang cài 0.2."
        );
        assert_eq!(vi("something new: x"), "something new: x");
        assert_eq!(words(Lang::En, "wait 30 seconds"), "wait 30 seconds");
    }
}
