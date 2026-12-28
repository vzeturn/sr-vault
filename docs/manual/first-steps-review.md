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

The pages, the message to send to a new person, the console and the manuals now use one name, "tài khoản nội bộ" (tests `the_local_account_has_one_name` and `a_person_reads_one_name_for_the_local_account`). The walk is reading and the made-up server only; no person new to the product has tried it.
