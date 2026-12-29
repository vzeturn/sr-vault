# First steps and ways back: walk of the pages

Walked as a person who has never seen the product, in the pages built with the made-up server (`?mock=...`). "Vault" is "Kho" on the pages.

| Step | What the person sees | What was missing | Repair |
|---|---|---|---|
| Unseal | "Mở khóa", how many key shares are needed and given, one field for a share | Where shares come from, and what to do when there are too few | A line under the form: shares were handed out at setup; without enough of them the vault cannot be opened, find the holders |
| Sign-in, only local accounts (a new vault) | A line saying that no sign-in method was set up, and a small link named for emergencies | A dead end for a new person and for the owner after setup: the form was behind a link meant for emergencies | The page shows the local form itself, with "Đăng nhập bằng tài khoản nội bộ của Kho" and the two help lines |
| Sign-in, local account beside other ways | The other ways first, then the small link named for emergencies | A new person did not know that their account is behind that link | The text to send to a new person says so (step 2) |
| Sign-in, directory | "Tên đăng nhập" and password of the domain | What to do about a lost phone or password | "Mất điện thoại?" and "Quên mật khẩu?", each saying what is true for this kind of account |
| Sign-in, Microsoft | One button; after it the 6-digit code or its setup | The same, and who gives the enrolment code | The same two help lines; the setup page says what the code is, who makes it, how long it is good and what to do without it |
| Sign-in, break-glass | The small link named for emergencies, then name and password | The text promised an alert to the administrators on every use. No such alert exists | The text now says that every sign-in is written to the audit log |
| Second factor, first time | "Cài Mã 6 số trên điện thoại", a field "Mã đăng ký" | Who gives the code; an only owner had no way on | Who and where ("Quyền truy cập, mục Người dùng, nút Tạo mã đăng ký", 24 hours); the step at the machine for an only owner |
| Second factor, QR code | "Dùng ứng dụng xác thực trên điện thoại để quét" | Which app; what without one | Two examples, and "install one first" |
| Second factor, code page | "nhập mã 6 số" | Which code (other services also send 6 digits) | "Mã 6 số của Kho" |
| New local account | The dialog closed after creating | No code for the person, nothing to send | The code, its end, "Tạo mã mới", and a text to send without the password |
| Restore in a running vault | A warning that all data is replaced | That nothing happens until the share holders act, and what follows | The warning says both |
| Restore on a new machine | Setup code, file, shares | Nothing found | none |
| Recovery, the waiting page | "Kho không chứng minh được dữ liệu đã lưu" | Jargon | "Kho chưa kiểm tra được dữ liệu của mình là đúng" |
| Recovery, ways switched off | A name for emergencies on the local account | A second word for the local account | "tài khoản nội bộ", as on the other pages |
| Secrets, right after the setup | "Thêm bí mật đầu tiên", the form, then "Bạn không có quyền làm việc này" | An owner has no right on a folder, and nothing said so or where to get it (found on a virtual machine) | The page says it first; "Cấp quyền cho tôi" opens the form filled in |
| Giving access | "Mã nhóm, tài khoản hoặc tên máy" | What to type for a person | "Người dùng: tên đăng nhập" |
| Console, owner lost phone or password | Three shares, the name, the password | A typing error or a short password showed only at the end and cost all the shares; the reason was in English (found on a virtual machine) | Each share and the password are checked at once; after a name that is not right the person chooses: the name again with the shares kept, or everything again. The shares are gone after five minutes without a key |
| Console, enrolment code | 43 letters, large and small, to type by hand in the browser | l, I and 1 look alike | Four groups of five letters, no letters that look alike, small letters are fine |
| Setup, the page with the key shares | "Đóng trình duyệt cũng không sao" beside shares that are shown once | A reload lost all shares, and nothing said what to do then (found on a virtual machine) | The page says not to close it yet and the browser asks; the next page tells who kept nothing to start again, and that nothing is lost |
| Installer, serial port | "Bật console trên cổng serial COM1?" | What it is for, what to choose | "Chỉ cần khi máy không có màn hình", and "Không" in doubt |
| Installer, while it works | Lines in English | Vietnamese was chosen | Vietnamese lines; no time server reads "không có" |
| Console, update | "Không, quay lại" and "Có", then "OK" | No question, no version, nothing about the restart | What will happen, the question, then the version and the next steps |
| Console, after the update of a vault that was not set up | "ĐANG NIÊM PHONG" | The setup code comes only after the vault is opened, and nobody said so | Two lines say it |
| Install manual, update in Vietnamese | Nothing | The steps stood only in English | Four steps |
| Secrets, a new person without a right | "Thư mục này chưa có bí mật" | Not true: they may not see it | "Chưa có bí mật nào bạn xem được ở đây", and whom to ask |
| Text to send to a new person | How to sign in | The warning of the browser about the certificate | One line: ask the sender before going on |
| Overview and audit log, who did it | "unknown", "setup", "appliance" | Words for programmers | "Chưa đăng nhập", "Máy chủ" |

The pages, the message to send to a new person, the console and the manuals now use one name, "tài khoản nội bộ" (tests `the_local_account_has_one_name` and `a_person_reads_one_name_for_the_local_account`). The installation, the update of a vault that was stuck and the first further person were walked on a virtual machine by a tester who had not written the code, in Vietnamese; no person new to the product has tried it.
