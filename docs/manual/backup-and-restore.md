# Backup and restore
[Tiếng Việt](#tiếng-việt)

For the owner and the administrators of the vault. After reading you know what the daily backup covers, where a copy has to go, and how to bring a vault back.

## The one thing to remember
**A backup on the same disk is no backup.** The vault writes its daily backup to its own data partition. That helps when somebody deletes a secret or an update goes wrong. It does not help when the disk, the virtual machine or the storage is lost, because the backup is lost with it. Download a backup regularly and keep it on another system.

| What happens | Daily backup on the vault | Copy on another system |
|---|---|---|
| A secret or folder was changed by mistake | helps | helps |
| The disk or the virtual machine is lost | **does not help** | helps |
| The key shares are lost | does not help | **does not help** |

## The daily backup
It is on from the first day: every day at 02:00 UTC, and the last 7 are kept. An owner or administrator can change the time and the number (1 to 60). The new setting takes effect with the next backup.
- It is only made while the vault is open. When the vault was sealed at that time, the backup comes a few minutes after it is opened.
- Backups that a person makes are counted separately.
- Every backup, download, removal and failure is in the audit log. The dashboard warns when the daily backup failed, is off or is old.
- It stops before the disk is full: 512 MiB stay free for the vault itself.

## Keep a copy elsewhere
1. Open **Backup** and choose **Back up now**. This asks for your second factor.
2. **Download** the file and compare its SHA-256 with the one on the page.
3. Put it on another system, best where nobody can change it afterwards.

The file is encrypted. Without enough key shares nobody can read it, and that includes you: keep the shares apart from the backups.

The file does **not** hold the certificate of the server and its private key. After a restore on a new machine the vault has a new internal certificate; import yours again.

## Restore on a new machine
1. Install the appliance as described in [Install](install.md), up to the page that asks for the setup code. Do not set it up.
2. Below the form, choose **Do you have a backup of an earlier vault?**. Enter the setup code from the console and select the file.
3. The holders of the key shares enter their shares: the shares that were valid when the backup was made.
4. The server starts again with the restored vault. Open it with the same shares.

### Without the page
A version whose web pages do not offer the restore on a new machine does it with these calls. `vault.pem` is the certificate that your browser shows for this address; compare it before you use it. The code and the shares are read from the keyboard, so that they do not stay in the history. Repeat the last call for each share, on the same computer.
```
read -rs CODE; printf 'x-setup-code: %s' "$CODE" > code.txt
curl --cacert vault.pem -H @code.txt --data-binary @backup.svbak https://10.0.0.20/api/v1/restore/new; rm code.txt
read -rs SHARE; printf '{"share":"%s"}' "$SHARE" | curl --cacert vault.pem -b jar -c jar -H 'content-type: application/json' -d @- https://10.0.0.20/api/v1/restore/shares
```
`"done":true` in the last answer means that the server is starting again with the restored vault. Delete `jar` afterwards.

## Restore over a vault in use
Only an owner with a fresh second factor can begin this. Nothing changes until enough holders have entered their shares; the file waits for one hour at most.

The shares have to open both: the backup and the vault in use. As long as the shares were not replaced since the backup, they are the same ones. A backup from before that, or one of another vault, is refused here: restore it on a new machine, where the shares of the backup are enough.

Anybody who reaches the vault can begin to enter shares, and there are 64 places for that. When all are taken, your holders have to wait until places are given back, one hour at most. An owner ends this at once by cancelling the restore; then begin again.

If the vault cannot be opened any more, this way is closed, because nobody can prove to be an owner. Restore on a new machine instead.

## After a restore: check these
Everything is as it was **when the backup was made**:
- Rights, roles and accounts that were taken away since then **are back**. Go through people, rights and applications first, and take away again what has to go.
- Machine credentials that were withdrawn since then, for example because they leaked, **open the vault again**. Withdraw them again at once.
- A setup code that was still open when the backup was made is open again. Look at the list of people for an owner who has never signed in.
- Secrets that were changed since then have their old value. Compare with the systems they belong to.
- Approvals that were already used may be open again. Refuse the ones you do not need.
- Everybody has to sign in again. Codes for setting up a second factor are no longer valid.

The dashboard says so until an owner confirms, with a fresh second factor, that all of this was looked through. However long that takes, the notice does not go away by itself. The confirmation is in the audit log, and the next restore begins a new notice.

The vault that was there before stays on the data partition as `vault.redb.before-restore-…`. It needs room and holds the old secrets, encrypted. The vault never removes it by itself, and there is no page for it yet: plan the room for one more copy per restore.

### Bring back the vault that was put aside
A restore puts the vault of before aside, and so does "start again" during the setup. It lies in `/data/vault` on the data partition as `vault.redb.before-restore-<number>`; the number is a time in seconds since 1970, so the highest one is normally the newest. The file is complete. It opens with the key shares that belonged to it, not with those of the vault that took its place.

First ask: is there a backup of that vault? Then restore the backup, this needs no work on the disk. Without one, somebody who manages the machine does this, with the recovery key of the disk. There is no menu entry for it.
1. Shut the machine down and take a snapshot or a copy of its disk.
2. Start the machine from a Linux rescue system. Open the data partition with the recovery key: `cryptsetup open /dev/disk/by-partlabel/sv-data sv-data`, then `mount /dev/mapper/sv-data /mnt`.
3. In `/mnt/vault`, rename the file: `mv vault.redb.before-restore-<number> vault.redb.restored`. Rename nothing else and delete nothing. Renaming keeps the owner and the rights of the file; copying does not.
4. `umount /mnt`, `cryptsetup close sv-data`, and start the machine normally.

At the start the vault takes its place again, and the one that was there is put aside in turn. Then open it with its own key shares and go through the list above, as after every restore. If the vault was put aside and nobody of you did it, treat it as an attack: somebody had access to the disk of the machine.

## When the audit log says "different"
If the forwarding of the audit is on, the vault compares its chain with the last record that the log server confirmed. A dashboard that says the chain is different means: the database was exchanged for another one, outside of the restore described here. Going back to a snapshot of the virtual machine does this too. Compare with the records on the log server first. The warning stays on purpose, also after a restart. It ends with a restore: when the reason is known, download a new backup and restore it.

The vault only counts records as received when the log server ends the TLS connection properly (`close_notify`). A log server that just cuts the connection gets the same first 500 records again every 10 minutes, and nothing after them. Set it up to end connections properly.

## Try it
A backup that nobody has ever restored is a hope. Restore one on a second machine before real secrets go in, and once or twice a year after that. Delete that machine afterwards.

# Tiếng Việt

Dành cho chủ sở hữu và quản trị viên của kho. Đọc xong, bạn biết bản sao lưu hằng ngày bảo vệ được gì, phải cất bản sao ở đâu và cách khôi phục kho.

## Điều quan trọng nhất
**Bản sao lưu nằm trên cùng ổ đĩa không phải là bản sao lưu.** Kho ghi bản sao lưu hằng ngày vào chính phân vùng dữ liệu của nó. Bản này giúp khi có người xóa nhầm bí mật hoặc khi cập nhật bị lỗi. Nó không giúp khi mất ổ đĩa, máy ảo hay hệ thống lưu trữ, vì bản sao lưu mất theo. Hãy tải bản sao lưu về thường xuyên và cất ở một hệ thống khác.

| Chuyện xảy ra | Bản hằng ngày trên kho | Bản sao ở hệ thống khác |
|---|---|---|
| Sửa nhầm bí mật hoặc thư mục | giúp được | giúp được |
| Mất ổ đĩa hoặc máy ảo | **không giúp được** | giúp được |
| Mất các mảnh khóa | không giúp được | **không giúp được** |

## Bản sao lưu hằng ngày
Tính năng này bật ngay từ ngày đầu: mỗi ngày lúc 02:00 UTC, giữ 7 bản gần nhất. Chủ sở hữu hoặc quản trị viên đổi được giờ và số bản giữ lại (1 đến 60).
- Bản sao lưu chỉ được tạo khi kho đang mở. Nếu đến giờ mà kho đang khóa, bản sao lưu được tạo vài phút sau khi mở kho.
- Các bản do người dùng tự tạo được đếm riêng.
- Mọi lần sao lưu, tải về, xóa và lỗi đều có trong nhật ký. Trang tổng quan cảnh báo khi bản hằng ngày bị lỗi, bị tắt hoặc đã cũ.
- Việc sao lưu dừng trước khi đầy ổ đĩa: luôn chừa 512 MiB cho kho.

## Cất một bản ở nơi khác
1. Mở **Sao lưu**, chọn **Sao lưu ngay**. Bước này hỏi yếu tố thứ hai của bạn.
2. **Tải** tệp về và so mã SHA-256 với mã trên trang.
3. Cất tệp ở một hệ thống khác, tốt nhất là nơi không ai sửa được sau đó.

Tệp đã được mã hóa. Không đủ mảnh khóa thì không ai đọc được, kể cả bạn: hãy cất mảnh khóa tách khỏi bản sao lưu.

Tệp **không** chứa chứng chỉ của máy chủ và khóa riêng của nó. Sau khi khôi phục trên máy mới, kho có một chứng chỉ nội bộ mới; hãy nhập lại chứng chỉ của bạn.

## Khôi phục trên máy mới
1. Cài đặt theo [hướng dẫn cài đặt](install.md) đến trang hỏi mã thiết lập. Không thiết lập kho mới.
2. Ở cuối trang, chọn dòng **Bạn đã có bản sao lưu của một kho cũ?**. Nhập mã thiết lập trên màn hình console và chọn tệp.
3. Những người giữ mảnh khóa nhập mảnh của mình: các mảnh có hiệu lực vào lúc tạo bản sao lưu.
4. Máy chủ khởi động lại với kho đã khôi phục. Mở kho bằng chính các mảnh đó.

### Khi chưa có trang này
Nếu giao diện của phiên bản bạn dùng chưa có trang khôi phục trên máy mới, hãy dùng các lệnh sau. `vault.pem` là chứng chỉ trình duyệt hiện cho địa chỉ này; hãy đối chiếu trước khi dùng. Mã và mảnh khóa được nhập từ bàn phím nên không nằm lại trong lịch sử lệnh. Lặp lại lệnh cuối cho từng mảnh, trên cùng một máy tính.
```
read -rs CODE; printf 'x-setup-code: %s' "$CODE" > code.txt
curl --cacert vault.pem -H @code.txt --data-binary @backup.svbak https://10.0.0.20/api/v1/restore/new; rm code.txt
read -rs SHARE; printf '{"share":"%s"}' "$SHARE" | curl --cacert vault.pem -b jar -c jar -H 'content-type: application/json' -d @- https://10.0.0.20/api/v1/restore/shares
```
Khi câu trả lời cuối có `"done":true`, máy chủ đang khởi động lại với kho đã khôi phục. Sau đó hãy xóa tệp `jar`.

## Khôi phục đè lên kho đang dùng
Chỉ chủ sở hữu vừa xác nhận yếu tố thứ hai mới bắt đầu được. Không có gì thay đổi cho đến khi đủ người nhập mảnh khóa; tệp chờ tối đa một giờ.

Các mảnh khóa phải mở được cả hai: bản sao lưu và kho đang dùng. Nếu chưa thay mảnh khóa kể từ khi tạo bản sao lưu thì đó là cùng một bộ. Bản sao lưu có trước lần thay mảnh khóa, hoặc của một kho khác, sẽ bị từ chối ở đây: hãy khôi phục trên một máy mới, nơi chỉ cần mảnh khóa của bản sao lưu.

Bất kỳ ai kết nối được tới kho đều có thể bắt đầu nhập mảnh khóa, và chỉ có 64 chỗ. Khi hết chỗ, người giữ mảnh khóa của bạn phải chờ có chỗ trống, tối đa một giờ. Chủ sở hữu có thể chấm dứt ngay bằng cách hủy lần khôi phục rồi bắt đầu lại.

Nếu không mở được kho nữa thì không dùng được cách này, vì không ai chứng minh được mình là chủ sở hữu. Khi đó hãy khôi phục trên một máy mới.

## Sau khi khôi phục, hãy kiểm tra
Mọi thứ trở về đúng **lúc tạo bản sao lưu**:
- Quyền, vai trò và tài khoản đã thu hồi sau thời điểm đó **có hiệu lực trở lại**. Việc đầu tiên là rà lại người dùng, quyền và ứng dụng, rồi thu hồi lại những gì cần thu hồi.
- Thông tin đăng nhập của máy đã thu hồi sau thời điểm đó, ví dụ vì bị lộ, **lại mở được kho**. Hãy thu hồi lại ngay.
- Mã thiết lập còn dùng được khi tạo bản sao lưu thì nay lại dùng được. Hãy xem trong danh sách người dùng có chủ sở hữu nào chưa từng đăng nhập không.
- Bí mật đã đổi sau thời điểm đó mang giá trị cũ. Hãy đối chiếu với hệ thống tương ứng.
- Phê duyệt đã dùng rồi có thể mở lại. Hãy từ chối những phê duyệt không cần.
- Mọi người phải đăng nhập lại. Mã đăng ký yếu tố thứ hai không còn hiệu lực.

Trang tổng quan giữ thông báo này cho đến khi một chủ sở hữu vừa xác nhận yếu tố thứ hai xác nhận rằng đã rà soát hết. Dù mất bao lâu, thông báo cũng không tự biến mất. Việc xác nhận được ghi vào nhật ký, và lần khôi phục sau sẽ mở một thông báo mới.

Kho cũ vẫn nằm trên phân vùng dữ liệu với tên `vault.redb.before-restore-…`. Tệp này chiếm chỗ và chứa các bí mật cũ ở dạng mã hóa. Kho không bao giờ tự xóa tệp và hiện chưa có trang để xóa: hãy dự trù thêm chỗ cho một bản sao sau mỗi lần khôi phục.

### Lấy lại kho đã được cất sang bên
Khi khôi phục, kho cũ được cất sang bên; khi chọn "làm lại từ đầu" trong lúc thiết lập cũng vậy. Kho đó nằm trong `/data/vault` trên phân vùng dữ liệu với tên `vault.redb.before-restore-<số>`; số này là thời điểm tính bằng giây từ năm 1970, nên thường số lớn nhất là bản mới nhất. Tệp còn nguyên vẹn. Kho mở bằng các mảnh khóa của chính nó, không phải mảnh khóa của kho đã thay chỗ.

Trước hết hãy hỏi: có bản sao lưu của kho đó không? Nếu có, hãy khôi phục từ bản sao lưu, không cần đụng đến ổ đĩa. Nếu không, người quản lý máy làm các bước sau, cần khóa khôi phục của ổ đĩa. Bảng điều khiển của máy không có mục cho việc này.
1. Tắt máy và tạo snapshot hoặc một bản sao của ổ đĩa.
2. Khởi động máy từ một hệ thống Linux cứu hộ. Mở phân vùng dữ liệu bằng khóa khôi phục: `cryptsetup open /dev/disk/by-partlabel/sv-data sv-data`, rồi `mount /dev/mapper/sv-data /mnt`.
3. Trong `/mnt/vault`, đổi tên tệp: `mv vault.redb.before-restore-<số> vault.redb.restored`. Không đổi tên tệp nào khác và không xóa gì. Đổi tên giữ nguyên chủ sở hữu và quyền của tệp; sao chép thì không.
4. `umount /mnt`, `cryptsetup close sv-data`, rồi khởi động máy bình thường.

Khi khởi động, kho đó trở lại chỗ của mình, còn kho đang ở đó được cất sang bên. Sau đó hãy mở kho bằng các mảnh khóa của nó và xem lại danh sách ở trên, như sau mọi lần khôi phục. Nếu kho bị cất sang bên mà không ai trong các bạn làm việc đó, hãy coi là một cuộc tấn công: có người đã truy cập ổ đĩa của máy.

## Khi nhật ký báo "khác nhau"
Nếu bật chuyển tiếp nhật ký, kho so chuỗi nhật ký của mình với bản ghi cuối cùng mà máy chủ log đã xác nhận. Cảnh báo chuỗi khác nhau nghĩa là cơ sở dữ liệu đã bị thay bằng một bản khác, không qua cách khôi phục ở trên. Quay lại snapshot của máy ảo cũng gây ra cảnh báo này. Trước hết hãy đối chiếu với máy chủ log. Cảnh báo được giữ lại có chủ ý, kể cả sau khi khởi động lại, và chỉ hết sau một lần khôi phục: khi đã rõ nguyên nhân, hãy tải một bản sao lưu mới rồi khôi phục bản đó.

Kho chỉ tính bản ghi là đã nhận khi máy chủ log kết thúc kết nối TLS đúng cách (`close_notify`). Máy chủ log cắt ngang kết nối sẽ nhận lại đúng 500 bản ghi đầu mỗi 10 phút và không nhận được gì sau đó. Hãy cấu hình để máy chủ kết thúc kết nối đúng cách.

## Hãy thử
Bản sao lưu chưa từng được khôi phục chỉ là hy vọng. Hãy khôi phục thử trên một máy thứ hai trước khi đưa bí mật thật vào, và sau đó mỗi năm một hoặc hai lần. Thử xong thì xóa máy đó.
