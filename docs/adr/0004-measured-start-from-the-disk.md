# ADR 0004: The TPM gives the key only to the unchanged start from the disk

Status: accepted, 25/12/2026. Belongs to D8 in SPEC.md.

## Problem
Shim, GRUB and the kernel are signed by Debian, and Secure Boot checks them. What they read from the disk is not signed: grub.cfg with the
kernel command line, the initramfs, and the root file system. Until now the TPM gave the key of the data partition when register 7 was right,
that is, when Secure Boot was on with the Debian programs. That is true for every Debian start, also for a changed one.

**Who:** somebody who can write to the virtual disk of the switched-off machine and start it with its own (virtual) TPM: an administrator of the
storage, somebody who can edit or restore files of the datastore, an operator who can attach the disk to another machine for a moment.
**How:** add `init=/bin/sh` to the command line, or put an own program into the initramfs or the root file system, and start the machine.
**Gets:** the open data partition, silently and without the recovery key: the settings, the hash of the console password, the encrypted store of
the vault, and, when the vault opens by itself with the TPM (D5), its root key and so every secret. With a sealed vault: a changed vault that
waits for the next people to type their shares.

**Not covered:** who controls the hypervisor while the machine runs reads the memory and the TPM directly. No start check helps against that. The
same is true for the recovery key: who types it into a changed machine gives it away.

## Decision
1. The TPM asks for three registers (SHA-256):

   | Register | Holds |
   | --- | --- |
   | 4 | the started programs: shim, GRUB, kernel |
   | 7 | the state of Secure Boot and the certificates used |
   | 9 | what GRUB read (grub.cfg, kernel, initramfs), then the command line and the initramfs once more, measured by the kernel |

2. The root file system is opened through dm-verity. Its hash lies in the initramfs, so register 9 covers it, and every block is checked when it is
   read. The kernel command line names only `/dev/mapper/sv-root`: without our initramfs there is nothing to start.
3. grub.cfg is written once and is the same for both slots. What changes (the current slot, a trial start) is in `grubenv`, which GRUB reads
   unmeasured. Only three names are taken from it, and they can only choose between the two slots.
4. **Update:** before the trial start the running system calculates registers 4 and 9 of the new slot and adds an entry for it. It first
   calculates its own values the same way and compares them with the TPM. When they differ, the update is refused and nothing is started. After an
   update there are entries for two systems: the new and the previous one. The next update removes the older.
5. **Installation:** register 9 is calculated in the installer, register 7 is taken from the running start. Register 4 depends on how the firmware
   starts programs, which differs between makers, so the first start from the disk adds it, before the vault holds anything.
6. The TPM is used only with UEFI. Under BIOS neither GRUB nor the kernel measures anything, so the TPM would open the data for every change. A BIOS
   machine uses the key file on the disk; the installer says that this does not protect a disk that somebody can copy or change.

Why register 4 as well: with 7 and 9 alone, an old kernel signed by Debian that does not measure what it reads could be started. Register 9
would still be empty, and the changed system could then fill in the right values itself. Registers can only be extended, so with register 4 fixed
only the shim, GRUB and kernel of this image can come so far, and these always measure first.

The initramfs of Debian can only be extended with shell scripts. Two short ones (one at build time, one that opens the root file system) are an
exception to D1. When the root file system does not open, the machine starts again; `panic=30` on the measured command line means that there is
never a shell.

Secure Boot goes on through the Debian signed shim. Nothing is signed by us, no key is enrolled, and nobody has to be at the screen.

## Alternatives
- **Unified kernel image with a key of our own.** One signed file, and updates need no calculation. But the Debian shim accepts it only after
  somebody has confirmed our key at the screen of every machine (MOK). That ends the unattended installation and adds a second key that must never be
  lost. To be looked at again when there is a shim signed for this product.
- **Register 8** (commands of GRUB). It is different for a normal start, a trial and the choice of the previous version, and adds nothing: the
  commands come from grub.cfg, and the command line is in register 9.
- **systemd-pcrlock.** Made for this, but marked as experimental, and it does not know the records of GRUB.
- **Check the signature of the image in the initramfs.** The initramfs itself is what somebody changes.

## Consequences
- Needs the recovery key once, then the TPM is bound again by itself: a new TPM, Secure Boot switched on or off, a new list of revoked programs, and
  a firmware that starts programs in another way (for example because it tried another device first).
- An update with a kernel or GRUB that measures in a new way would be calculated wrongly. The trial start then finds the data closed and the old
  version comes back after 5 minutes, or somebody types the recovery key within that time. `cargo xtask vm-test` finds this before a release.
- The previous version can be started by somebody who has only the disk. It is a genuine system, but it may have a fault that the new one repairs.
  Installing the next update takes it away.
- A copy of the disk taken before the end of the first start has an entry without register 4. The vault is still empty then, but the
  key of the partition stays the same. Take no snapshot between the installation and the first start, or delete it.
- Somebody can still put an own, empty data partition in place of the real one. The machine then shows a vault that is not set up. Nothing is
  started from the data partition (it is mounted without programs), so the genuine system does not hand over the TPM.

## Test cases
Unit: registers of a recorded real start; each changed file and each changed command line gives another value; damaged log, damaged
kernel; a system that does not explain its own values calculates nothing; an update without an entry is never started; an entry of another
TPM is not kept. Machine (`cargo xtask vm-test`): changed command line, changed initramfs, changed root file system, the disk as it was before,
good update, bad update, previous version, another TPM with the recovery key.
