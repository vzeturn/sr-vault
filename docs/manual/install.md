# Install SR Vault / Cài đặt SR Vault

[English](#english) | [Tiếng Việt](#tiếng-việt)

Replace `X.Y.Z` with the version you downloaded. / Thay `X.Y.Z` bằng phiên bản bạn đã tải.

# English

You need about 30 minutes, one empty virtual machine, one free fixed IP address, and the people who will hold the key shares (five by default).

> A version with an addition such as `-rc.1` is a pre-release for trying out: do not store real secrets in it. The notes of each release say what was tested, what was not, and which parts are switched off.

## 1. Download
Use a computer with internet access. Open [Releases](https://github.com/vzeturn/sr-vault/releases) and download `sr-vault-X.Y.Z-amd64.iso` and `SHA256SUMS` into the same folder. The vault itself never needs the internet.

Read the release notes: if they say that there is no update bundle, a vault installed from this ISO can never be updated. Use such a release for trials only.

## 2. Check the file
**Checksum** (was the file damaged on the way?)

Linux: `sha256sum -c --ignore-missing SHA256SUMS`

macOS: `shasum -a 256 -c --ignore-missing SHA256SUMS`

Windows PowerShell; both lines must show the same value:
```powershell
(Get-FileHash .\sr-vault-X.Y.Z-amd64.iso -Algorithm SHA256).Hash.ToLower()
(Select-String -Path .\SHA256SUMS -Pattern 'amd64.iso' -SimpleMatch).Line
```

**Attestation** (was it built by this project on GitHub, from public code?) Install [GitHub CLI](https://cli.github.com), sign in once with `gh auth login`, then:
```
gh attestation verify sr-vault-X.Y.Z-amd64.iso --repo vzeturn/sr-vault --signer-workflow vzeturn/sr-vault/.github/workflows/release.yml
```
It must report a successful verification. If one of the two checks fails, delete the file and do not install it. The checksum alone proves nothing about the origin: somebody who can replace the ISO can replace SHA256SUMS too.

## 3. Create the virtual machine
| Setting | Value |
|---|---|
| Processor | x86-64 with AES, at least 2 cores |
| Memory | at least 4 GB, fixed |
| Disk | one empty disk, 40 GB (at least 30 GB) |
| Firmware | UEFI with Secure Boot |
| TPM | virtual TPM 2.0 |
| Network | one card in the network of your servers |

Without a TPM the installation works, but the key of the data partition then lies on the same disk, and the vault cannot open by itself after a restart. The virtual TPM belongs to the machine: include it in moves and copies, and keep the recovery key of step 4. A virtual TPM added after the installation is not taken into use: it needs a new installation and a restore of a backup. Somebody who has the disk of a machine without a TPM can also change it so that the shares are caught when they are typed.

The release run starts the ISO under QEMU/KVM only. The steps for Hyper-V and VMware follow their documentation; try them with a test machine first.

### Hyper-V
In PowerShell as administrator on the Hyper-V host (Windows Server 2016 or later); change the paths and the name of the switch:
```powershell
$vm = 'sr-vault'
New-VM -Name $vm -Generation 2 -MemoryStartupBytes 4GB -NewVHDPath 'D:\VM\sr-vault.vhdx' -NewVHDSizeBytes 40GB -SwitchName 'Servers'
Set-VM -Name $vm -ProcessorCount 2 -StaticMemory -AutomaticCheckpointsEnabled $false
$dvd = Add-VMDvdDrive -VMName $vm -Path 'D:\ISO\sr-vault-X.Y.Z-amd64.iso' -Passthru
Set-VMFirmware -VMName $vm -FirstBootDevice $dvd -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority
Set-VMKeyProtector -VMName $vm -NewLocalKeyProtector
Enable-VMTPM -VMName $vm
Start-VM -Name $vm
```
- Windows Server 2016 does not know `-AutomaticCheckpointsEnabled`; leave it out there.
- The template must be "Microsoft UEFI Certificate Authority". With the default "Microsoft Windows" the ISO does not start.
- A local key protector binds the TPM to this host. Before the machine moves to another host, export the certificates "Shielded VM Local Certificates" of this host and import them there. Otherwise the TPM is lost and the recovery key is needed.

### VMware
1. A virtual TPM needs vCenter with a key provider: vCenter > Configure > Key Providers > Add Native Key Provider, then back it up. A single ESXi host without vCenter cannot add one.
2. New virtual machine: guest Linux, "Debian GNU/Linux 12 (64-bit)" or a later one; 2 CPUs; 4 GB memory with "Reserve all guest memory"; 40 GB disk on a "VMware Paravirtual" controller; network card VMXNET 3.
3. VM Options > Boot Options: firmware EFI, Secure Boot on.
4. Virtual Hardware > Add New Device > Trusted Platform Module.
5. CD/DVD drive: the ISO from the datastore, "Connect at Power On".

### Proxmox VE
Upload the ISO to the storage `local`. In the shell of the node; change the number, the storage and the bridge:
```
qm create 120 --name sr-vault --ostype l26 --machine q35 --bios ovmf --cpu host --cores 2 --memory 4096 --balloon 0 \
  --efidisk0 local-lvm:1,efitype=4m,pre-enrolled-keys=1 --tpmstate0 local-lvm:1,version=v2.0 \
  --scsihw virtio-scsi-single --scsi0 local-lvm:40 --net0 virtio,bridge=vmbr0 \
  --ide2 local:iso/sr-vault-X.Y.Z-amd64.iso,media=cdrom --boot 'order=scsi0;ide2'
qm start 120
```
`pre-enrolled-keys=1` switches Secure Boot on.

## 4. Install
Have ready: host name, IP address with its prefix (for example `10.0.0.20/24`), gateway, DNS servers, time servers, and the networks that may open the vault.

1. Start the machine and open its screen. Choose "SR Vault - cai dat / install", then the language.
2. Choose the disk and type its name to agree. **Everything on this disk is erased.**
3. Host name, then "Static IP address": address with prefix, gateway, VLAN (0 for none), DNS servers, time servers.
4. Time zone. Then the allowed networks, for example `10.0.0.0/8`. Only these can open the vault. There is one list: the same networks reach the vault and its administration.
5. A console password of at least 12 characters, typed twice.
6. The recovery key. **Write it down now**; it is not shown again. Type its last 4 characters.
7. Read the summary, choose "ERASE the disk and install". When it is finished, take the ISO out of the drive and restart.

The console then shows `https://` with your address and, on the line `TLS SHA-256`, the fingerprint of the certificate. The address can be changed later at the console; a change that nobody confirms within two minutes is taken back.

For an installation without questions see "Unattended installation" in the documents of the same version.

## 5. First setup
1. In a browser of an allowed network open `https://10.0.0.20` (your address). The browser warns about the certificate, because the vault made it itself. Before you go on, open that certificate in the browser (from the warning page or the address bar) and compare its SHA-256 fingerprint with the line `TLS SHA-256` on the console screen. Every pair of characters must be the same. If they differ, stop: something between you and the vault answers in its place. Continue only from a network you trust, and import a certificate of your own CA later.
2. Enter the setup code from the console. It proves that you are at the machine. It stays there and can be used again until the setup is finished, however long that takes.
3. Choose the number of shares and how many are needed. The default is 5 and 3.
4. Decide whether the vault opens by itself after a restart (needs a TPM). It is convenient at night, but somebody who takes the machine together with its TPM can then open it.
5. **Give each share to one person.** They are shown once. Type enough of them back.
6. Make the owner account and its second factor (an authenticator app). If the six digits are refused, the page says how far the clock of the server is from the time of your phone; with the setup code you can set it there.
7. Restart the machine, open the vault with the shares if it does not open by itself, and sign in again. Then finish the setup. From now on the vault works, the setup code is gone and nobody can use it any more. Until then the vault takes no secret and no setting.
   If a password, the phone or a share is lost before the end, use the setup code again: it makes the owner account anew, or starts the setup again from nothing. See [the first owner cannot sign in](first-owner-cannot-sign-in.md).
8. The first secret: open the page "Secrets". An owner runs the vault but has no right on any folder yet, so the page offers to give you one first. Press "Give me access", look at it, press "Save"; the audit log keeps it.
9. Then set up: sign-in through your directory, a second local account, the certificate, the forwarding of the audit log, a backup. Try a restore on a second machine before real secrets go in. See [backup and restore](backup-and-restore.md) and [the certificate](certificate.md).

## 6. What to keep safe
| What | Where | If it is lost |
|---|---|---|
| Key shares | One per person, in a sealed envelope or an own password manager; never two in one place, never in the vault itself | With too few shares left, a sealed vault and its backups cannot be opened by anybody |
| Recovery key | On paper in a safe, away from the shares | When the TPM or Secure Boot changes, the data partition stays locked: restore from a backup |
| Console password | With the administrators of the server | No changes at the console |
| Local account and its second factor | Sealed; every sign-in is written to the audit log | No sign-in while the directory is down |
| Backups | On another system | The data since then is gone |

**Do not type the recovery key without a known cause.** The machine asks for it after the TPM or Secure Boot changed, for example after a move to another host or new firmware settings. If it asks and you know of no such change, somebody may have changed the machine or its disk to read the key. Do not type it; find out first, and if in doubt restore a backup on a new machine.

The makers cannot recover any of them. A snapshot of the virtual machine is not a backup: keep backups of the vault, and protect snapshots and copies of the disk like the vault itself.

## 7. Changes after the installation
- **Update.** At the console only, from a medium: a CD image or a disk with the volume label `SVUPDATE` that holds the update bundle under the name `update.svu`. Attach it to the virtual machine, then choose "Update from medium (label SVUPDATE)" and give the console password. Wait until the main screen says "ready, restart needed" behind the version; if the file is refused, the reason stands there. Then choose "Restart" and open the vault with the key shares (unless it opens by itself). The data stays. If the setup was not finished, the setup code shows at the console once the vault is open. "Go back to the previous version" returns to the version before; from this version it no longer works once a machine with an end date or a signed token exists, see [machines without a password](machines-without-a-password.md). Uploading an update in the browser is not included in this version.
- **Network.** In the browser under Settings, Network (an owner, with a fresh second factor), or at the console with "Change network". The browser goes to the new address and has to confirm there within 120 seconds; otherwise the old settings return by themselves. When the gateway changes, open the new address from another network than the one of the vault: inside the same network the page opens even with a wrong gateway. DHCP, allowed networks, IPv6 and another network card are changed at the console only. When a second person has to approve settings, the network is changed at the console too.
- **The server clock is wrong after the setup.** A 6-digit code is then refused. At the console, choose "Change network", fill in "Time servers (NTP)" with the IP address of a time server, and choose "Keep the change". Without a time server the clock comes from the machine that runs the virtual machine: set the clock of that machine, then restart the virtual machine.
- **Blocking an address in the firewall** is not included in this version. Who can connect is set by the allowed networks.
- **What was done at the console** is in the audit log, under actions that start with `appliance.`. It arrives some seconds later; while the vault is sealed it waits in the machine.

# Tiếng Việt

Bạn cần khoảng 30 phút, một máy ảo trống, một địa chỉ IP cố định còn trống và những người sẽ giữ mảnh khóa (mặc định là năm người).

> Phiên bản có phần đuôi như `-rc.1` là bản dùng thử: không lưu bí mật thật vào đó. Ghi chú của từng bản phát hành nói rõ đã kiểm thử những gì, chưa thử những gì và phần nào đang tắt.

## 1. Tải về
Dùng một máy có internet. Mở [Releases](https://github.com/vzeturn/sr-vault/releases), tải `sr-vault-X.Y.Z-amd64.iso` và `SHA256SUMS` vào cùng một thư mục. Bản thân kho không bao giờ cần internet.

Hãy đọc ghi chú phát hành: nếu ghi chú nói không có gói cập nhật thì kho cài từ ISO này không bao giờ cập nhật được. Chỉ dùng bản như vậy để thử.

## 2. Kiểm tra tệp
**Mã kiểm tra** (tệp có bị hỏng khi tải không?)

Linux: `sha256sum -c --ignore-missing SHA256SUMS`

macOS: `shasum -a 256 -c --ignore-missing SHA256SUMS`

Windows PowerShell; hai dòng phải cho cùng một giá trị:
```powershell
(Get-FileHash .\sr-vault-X.Y.Z-amd64.iso -Algorithm SHA256).Hash.ToLower()
(Select-String -Path .\SHA256SUMS -Pattern 'amd64.iso' -SimpleMatch).Line
```

**Chứng thực nguồn gốc** (tệp có đúng do dự án này tạo trên GitHub từ mã nguồn công khai không?) Cài [GitHub CLI](https://cli.github.com), đăng nhập một lần bằng `gh auth login`, rồi chạy:
```
gh attestation verify sr-vault-X.Y.Z-amd64.iso --repo vzeturn/sr-vault --signer-workflow vzeturn/sr-vault/.github/workflows/release.yml
```
Lệnh phải báo xác minh thành công. Nếu một trong hai bước không đạt, hãy xóa tệp và không cài. Chỉ riêng mã kiểm tra không chứng minh được nguồn gốc: ai thay được ISO thì cũng thay được SHA256SUMS.

## 3. Tạo máy ảo
| Thiết lập | Giá trị |
|---|---|
| Bộ xử lý | x86-64 có AES, ít nhất 2 nhân |
| Bộ nhớ | ít nhất 4 GB, cố định |
| Ổ đĩa | một ổ trống, 40 GB (ít nhất 30 GB) |
| Firmware | UEFI, bật Secure Boot |
| TPM | TPM 2.0 ảo |
| Mạng | một card trong mạng máy chủ của bạn |

Không có TPM vẫn cài được, nhưng khóa của phân vùng dữ liệu khi đó nằm trên cùng ổ đĩa và kho không tự mở sau khi khởi động lại. TPM ảo đi theo máy ảo: khi chuyển hoặc sao chép máy, hãy mang theo cả TPM, và giữ khóa khôi phục ở bước 4.

Quy trình phát hành chỉ khởi động thử ISO trên QEMU/KVM. Các bước cho Hyper-V và VMware dựa theo tài liệu của hãng; hãy thử trước trên một máy thử nghiệm.

### Hyper-V
Mở PowerShell với quyền quản trị trên máy chủ Hyper-V (Windows Server 2016 trở lên); đổi đường dẫn và tên switch cho đúng:
```powershell
$vm = 'sr-vault'
New-VM -Name $vm -Generation 2 -MemoryStartupBytes 4GB -NewVHDPath 'D:\VM\sr-vault.vhdx' -NewVHDSizeBytes 40GB -SwitchName 'Servers'
Set-VM -Name $vm -ProcessorCount 2 -StaticMemory -AutomaticCheckpointsEnabled $false
$dvd = Add-VMDvdDrive -VMName $vm -Path 'D:\ISO\sr-vault-X.Y.Z-amd64.iso' -Passthru
Set-VMFirmware -VMName $vm -FirstBootDevice $dvd -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority
Set-VMKeyProtector -VMName $vm -NewLocalKeyProtector
Enable-VMTPM -VMName $vm
Start-VM -Name $vm
```
- Windows Server 2016 không có tham số `-AutomaticCheckpointsEnabled`; hãy bỏ tham số này.
- Mẫu Secure Boot phải là "Microsoft UEFI Certificate Authority". Với mẫu mặc định "Microsoft Windows", ISO không khởi động.
- Bộ bảo vệ khóa cục bộ gắn TPM với máy chủ này. Trước khi chuyển máy ảo sang máy chủ khác, hãy xuất các chứng chỉ "Shielded VM Local Certificates" của máy chủ này và nhập vào máy mới. Nếu không, TPM sẽ mất và phải dùng khóa khôi phục.

### VMware
1. TPM ảo cần vCenter có nhà cung cấp khóa: vCenter > Configure > Key Providers > Add Native Key Provider, rồi sao lưu nhà cung cấp khóa. Một máy ESXi đơn lẻ không có vCenter thì không thêm được TPM.
2. Tạo máy ảo: hệ điều hành Linux, "Debian GNU/Linux 12 (64-bit)" hoặc mới hơn; 2 CPU; 4 GB bộ nhớ với "Reserve all guest memory"; ổ 40 GB trên bộ điều khiển "VMware Paravirtual"; card mạng VMXNET 3.
3. VM Options > Boot Options: firmware EFI, bật Secure Boot.
4. Virtual Hardware > Add New Device > Trusted Platform Module.
5. Ổ CD/DVD: chọn ISO trong datastore, bật "Connect at Power On".

### Proxmox VE
Tải ISO lên kho lưu trữ `local`. Trong shell của node; đổi số máy, kho lưu trữ và bridge cho đúng:
```
qm create 120 --name sr-vault --ostype l26 --machine q35 --bios ovmf --cpu host --cores 2 --memory 4096 --balloon 0 \
  --efidisk0 local-lvm:1,efitype=4m,pre-enrolled-keys=1 --tpmstate0 local-lvm:1,version=v2.0 \
  --scsihw virtio-scsi-single --scsi0 local-lvm:40 --net0 virtio,bridge=vmbr0 \
  --ide2 local:iso/sr-vault-X.Y.Z-amd64.iso,media=cdrom --boot 'order=scsi0;ide2'
qm start 120
```
`pre-enrolled-keys=1` là để bật Secure Boot.

## 4. Cài đặt
Chuẩn bị sẵn: tên máy, địa chỉ IP kèm độ dài mạng (ví dụ `10.0.0.20/24`), gateway, máy chủ DNS, máy chủ giờ và các mạng được phép mở kho.

1. Bật máy ảo và mở màn hình của máy. Chọn "SR Vault - cai dat / install", rồi chọn ngôn ngữ.
2. Chọn ổ đĩa và gõ tên ổ đĩa để đồng ý. **Mọi dữ liệu trên ổ này sẽ bị xóa.**
3. Tên máy, rồi "Địa chỉ IP cố định": địa chỉ kèm độ dài mạng, gateway, VLAN (0 là không dùng), máy chủ DNS, máy chủ giờ.
4. Múi giờ. Sau đó là các mạng được phép, ví dụ `10.0.0.0/8`. Chỉ những mạng này mở được kho.
5. Mật khẩu màn hình console, ít nhất 12 ký tự, gõ hai lần.
6. Khóa khôi phục. **Hãy chép lại ngay**, khóa không hiện lại lần nữa. Gõ 4 ký tự cuối của khóa.
7. Đọc phần tóm tắt, chọn "XÓA ổ đĩa và cài đặt". Khi cài xong, tháo ISO khỏi ổ đĩa ảo và khởi động lại.

Sau đó màn hình console hiện `https://` kèm địa chỉ của bạn và, ở dòng `TLS SHA-256`, dấu vân tay của chứng chỉ. Địa chỉ có thể đổi về sau tại console; thay đổi không được xác nhận trong hai phút sẽ tự trở về như cũ.

Để cài không cần trả lời câu hỏi, xem "Unattended installation" trong tài liệu của cùng phiên bản.

## 5. Thiết lập lần đầu
1. Trên trình duyệt thuộc mạng được phép, mở `https://10.0.0.20` (địa chỉ của bạn). Trình duyệt cảnh báo về chứng chỉ vì kho tự tạo chứng chỉ này. Trước khi đi tiếp, hãy mở chứng chỉ đó trong trình duyệt (từ trang cảnh báo hoặc thanh địa chỉ) và đối chiếu dấu vân tay SHA-256 với dòng `TLS SHA-256` trên màn hình console. Mọi cặp ký tự phải giống nhau. Nếu khác, hãy dừng lại: có thứ gì đó ở giữa đang trả lời thay cho kho. Chỉ tiếp tục khi bạn tin mạng đang dùng, và về sau hãy nhập chứng chỉ của CA riêng.
2. Nhập mã thiết lập hiện trên console. Mã này chứng minh bạn đang ở tại máy. Mã nằm yên ở đó và dùng lại được cho đến khi thiết lập xong, bất kể mất bao lâu.
3. Chọn tổng số mảnh khóa và số mảnh cần để mở. Mặc định là 5 và 3.
4. Quyết định kho có tự mở sau khi khởi động lại hay không (cần TPM). Cách này tiện khi máy khởi động lại ban đêm, nhưng người lấy được cả máy ảo lẫn TPM có thể mở kho.
5. **Trao mỗi mảnh khóa cho một người.** Trang này chỉ hiện một lần. Sau đó nhập lại đủ số mảnh cần để mở.
6. Tạo tài khoản chủ sở hữu và Mã 6 số (ứng dụng xác thực trên điện thoại). Nếu mã 6 số bị từ chối, trang cho biết giờ của máy chủ lệch bao nhiêu so với điện thoại; bạn chỉnh được giờ ngay ở đó bằng mã thiết lập.
7. Khởi động lại máy, mở kho bằng các mảnh khóa nếu kho không tự mở, rồi đăng nhập lại. Sau đó bấm "Hoàn tất cài đặt". Từ lúc này kho hoạt động, mã thiết lập mất hiệu lực và không ai dùng lại được. Trước lúc đó kho chưa nhận bí mật và cài đặt nào.
   Nếu quên mật khẩu, mất điện thoại hoặc mất mảnh khóa trước khi xong, hãy dùng lại mã thiết lập: tạo lại tài khoản chủ sở hữu, hoặc làm lại từ đầu. Xem [chủ sở hữu đầu tiên không đăng nhập được](first-owner-cannot-sign-in.md).
8. Bí mật đầu tiên: mở trang "Bí mật". Chủ sở hữu quản lý kho nhưng chưa có quyền trên thư mục nào, nên trang đề nghị bạn tự cấp quyền trước. Bấm "Cấp quyền cho tôi", xem lại rồi bấm "Lưu"; nhật ký ghi lại việc này.
9. Sau đó thiết lập: đăng nhập qua thư mục của công ty, tài khoản nội bộ thứ hai, chứng chỉ, chuyển tiếp nhật ký, sao lưu. Hãy thử khôi phục trên một máy thứ hai trước khi đưa bí mật thật vào.

## 6. Những thứ phải giữ an toàn
| Thứ cần giữ | Để ở đâu | Nếu bị mất |
|---|---|---|
| Mảnh khóa | Mỗi người một mảnh, trong phong bì dán kín hoặc trình quản lý mật khẩu riêng; không để hai mảnh cùng chỗ, không để trong chính kho này | Khi còn quá ít mảnh, không ai mở được kho đang niêm phong và các bản sao lưu |
| Khóa khôi phục | Trên giấy, trong két, tách khỏi các mảnh khóa | Khi TPM hoặc Secure Boot thay đổi, phân vùng dữ liệu vẫn khóa: phải khôi phục từ bản sao lưu |
| Mật khẩu console | Quản trị viên máy chủ giữ | Không thay đổi được gì tại console |
| Tài khoản nội bộ và yếu tố thứ hai | Niêm phong; mỗi lần đăng nhập đều được ghi vào nhật ký | Không đăng nhập được khi thư mục ngừng hoạt động |
| Bản sao lưu | Trên một hệ thống khác | Mất dữ liệu kể từ bản trước đó |

Nhà phát triển không khôi phục được thứ nào trong số này. Snapshot của máy ảo không phải là bản sao lưu: hãy giữ bản sao lưu của kho, và bảo vệ snapshot cũng như bản sao ổ đĩa như chính kho.

## 7. Thay đổi sau khi cài đặt
- **Cập nhật.** Chỉ làm tại console, từ một đĩa CD ảo hoặc ổ đĩa có nhãn `SVUPDATE`, trong đó có gói cập nhật tên là `update.svu`.
  1. Gắn đĩa đó vào máy ảo.
  2. Tại console, chọn "Cập nhật từ đĩa (nhãn SVUPDATE)", đọc phần giải thích, chọn "Có" rồi nhập mật khẩu console.
  3. Đợi màn hình chính hiện "sẵn sàng, cần khởi động lại" cạnh số phiên bản. Nếu tệp bị từ chối, lý do hiện ở đó. Sau đó chọn "Khởi động lại".
  4. Mở trang của kho và nhập các mảnh khóa để mở kho (không cần nếu kho tự mở). Dữ liệu vẫn giữ nguyên. Nếu trước đó cài đặt chưa xong, mã thiết lập hiện ở console sau khi kho mở.

  "Quay về phiên bản trước" đưa máy về phiên bản trước lần cập nhật. Từ phiên bản này, không quay về được nữa khi đã có máy đặt ngày hết hạn hoặc dùng mã đã ký: xem [machines-without-a-password.md](machines-without-a-password.md), và sao lưu trước khi cập nhật. Phiên bản này chưa cập nhật được từ trình duyệt.
- **Mạng.** Trên trình duyệt tại Cài đặt, Mạng (chủ kho, vừa nhập lại lớp thứ hai), hoặc tại console bằng "Đổi mạng". Trình duyệt phải sang địa chỉ mới và xác nhận ở đó trong 120 giây; nếu không, cài đặt cũ tự trở lại. Mạng được phép, IPv6 và card mạng khác chỉ đổi tại console. Khi cài đặt cần người thứ hai duyệt, mạng cũng đổi tại console.
- **Giờ máy chủ sai sau khi đã thiết lập xong.** Khi đó Mã 6 số bị từ chối. Tại console, chọn "Đổi mạng", điền "Máy chủ giờ (NTP)" bằng địa chỉ IP của một máy chủ giờ, rồi chọn "Giữ thay đổi". Không có máy chủ giờ thì giờ lấy từ máy chạy máy ảo: chỉnh giờ của máy đó, rồi khởi động lại máy ảo.
