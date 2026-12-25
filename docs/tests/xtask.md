# Test cases of xtask

Unit tests (`cargo test -p xtask`), no container needed:
- Package sources are fixed snapshots, the build image is fixed by digest.
- The lists "needed", "forbidden" and "removed" of the image do not contradict each other; every file taken out of a package is checked.
- Attack: no login or rescue unit stays open, no SSH server, compiler, bash, dbus or sudo in the package list.
- Attack: the signing key is refused inside the repository, also through a link; an existing key is never replaced; a key that others can read is refused.
- SBOM: no package twice, own crates left out, licence expressions in SPDX form.

Checks in every image build:
- Needed files exist, forbidden programs do not exist, no set-id and no world-writable file, exactly one kernel.
- The manifest is verified with the public key that is in the image.

`cargo xtask vm-test`, QEMU without internet (the container is cut off from the network, the guest network is restricted):

| Case | Machine |
| --- | --- |
| TPM without recovery key is refused, nothing is written to the disk | UEFI, Secure Boot, TPM, virtio |
| Unattended installation, start from the disk, data partition opened by the TPM, no failed unit | same |
| Same setup file a second time is refused | same |
| Good update: other slot, trial, active, HTTPS answers | same |
| Nothing answers on ports 22, 80, 111, 5355 | same |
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
| Installation with the screens over the serial port, gateway outside of the subnet refused | BIOS, no TPM, pvscsi, vmxnet3 |
| Start from the disk, key from the disk | same |

Not covered by a machine: Hyper-V (drivers are only checked for presence), real hardware, the full screen form of the installer (looked at by picture).
