# Test cases of xtask

Unit tests (`cargo test -p xtask`), no container needed:
- Package sources are fixed snapshots, the build image is fixed by digest.
- The lists "needed", "forbidden" and "removed" of the image do not contradict each other; every file taken out of a package is checked.
- Attack: no login or rescue unit stays open, no SSH server, compiler, bash, dbus or sudo in the package list.
- Attack: the signing key is refused inside the repository, also through a link; an existing key is never replaced; a key that others can read is refused.
- The tools for the browser interface have the versions that the interface names, each with its checksum.
- SBOM: no package twice, own crates left out, licence expressions in SPDX form; format, version of the format and a serial number from the content (GitHub attests no list without them).

Checks in every image build:
- Needed files exist, forbidden programs do not exist, no set-id and no world-writable file, exactly one kernel.
- The manifest is verified with the public key that is in the image.
- Every driver that Hyper-V, VMware, KVM and Proxmox need for the start is in the initramfs or in the kernel (disk controllers, CD, network
  cards, TPM, dm-verity); the drivers for their screens are in the system.

`cargo xtask vm-test`, QEMU without internet (the container is cut off from the network, the guest network is restricted):

| Case | Machine |
| --- | --- |
| TPM without recovery key is refused, nothing is written to the disk | UEFI, Secure Boot, TPM, virtio |
| Unattended installation, start from the disk, data partition opened by the TPM, no failed unit | same |
| Same setup file a second time is refused | same |
| Good update: other slot, trial, active, HTTPS answers | same |
| Nothing answers on ports 22, 80, 111, 5355 | same |
| The server runs with the settings file of the helper; its setup code is on the console | same |
| Real server: HTTPS answers with the browser interface; a wrong setup code is refused, the one from the console sets the vault up and then is gone | same |
| Real server: after the update, and after the way back from the bad one, the same vault is there and closed; two of three shares leave it closed, three open it | same |
| Real server: owner account and changed settings stay over the update and over the way back | same |
| Real server: closed by the owner, the vault opens with its shares given one by one at the console | same |
| Address in use by another machine is refused, the old one keeps working | same |
| Wrong address without confirmation returns by itself | same |
| Confirmed address stays | same |
| Client network without the own computer, then power cut: old settings are back | same |
| Bad update (server ends at once): trial, restart, old version is back | same |
| After the first start every TPM entry has registers 4, 7 and 9 | same |
| Previous version chosen at the console, and back: the TPM opens the data both times | same |
| Attack: one harmless word more in the command line (grub.cfg on the disk): data stays locked | same |
| Attack: initramfs four bytes longer: data stays locked | same |
| Attack: changed root file system: no start | same |
| The disk as it was before opens again without a key | same |
| Another TPM (copied disk): data stays locked, the recovery key opens it, the next start needs nobody | same |
| Same installation, start, address, no failed unit; the disk has no serial number and is named by its path | VMware with UEFI: Secure Boot, TPM (TIS interface), pvscsi, vmxnet3, SATA CD, screen and DMI texts of VMware |
| After the first start every TPM entry has registers 4, 7 and 9; the next start opens the data without anybody | same |
| The machine is moved without its TPM: data stays locked, the recovery key opens it | same, TPM taken out |
| Installation without a recovery key, start with the key from the disk, restart | VMware with UEFI, no TPM |
| Installation with the screens over the serial port, gateway outside of the subnet refused | VMware with BIOS: no TPM, pvscsi, vmxnet3, DMI texts of VMware |
| Start from the disk, key from the disk | same |

Since the browser interface is in the source, the version under test and the good update both hold the real server with the interface; before
that the good update holds a small test server. The bad one always ends at once.

The firmware of the VMware machines is built once from the source of the Debian package with the driver for pvscsi, which the package leaves
out (build/firmware, about five minutes).

The good update is the release of the version under test when that is a release candidate (0.1.0-rc.1 to 0.1.0), else the next patch.

Not covered by a machine: Hyper-V (drivers are only checked for presence), VMware itself (the machines above are QEMU with the devices
of VMware; firmware, TPM and CPU of ESXi are not the real ones), real hardware, the full screen form of the installer (looked at by picture).

## Release image (unit)

- `iso` and `update-bundle` run only on a clean tree: a changed file, a file git does not know, or no repository at all is refused (A).
