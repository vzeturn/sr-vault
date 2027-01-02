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
| Real server, the six steps as the browser does them: a wrong setup code is refused; after the shares and the second factor the console still shows the code; a secret is refused before the finish; the server restarts the machine; shares, sign-in, finish; then the console shows no setup code and the old code is refused | same |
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

The checks run in groups, side by side, each in its own container with its own disk, TPM, network and ports (`--jobs`, at most four;
default from the cores and the free memory of the docker host, two processors and 4 GB for each):

| Group | Starts from | Checks |
| --- | --- | --- |
| uefi | an empty disk | installation, first start, setup, good update, ports, bad update and way back, shares at the console |
| network | a copy of the UEFI machine after the good update | previous version and back, address and client network, power cut |
| attack | a copy of the same | changed disk, another TPM |
| bios | an empty disk | the VMware machine with BIOS |
| vmware | an empty disk | the VMware machines with UEFI |

So the attacks and the changes of the network run on the machine as it is after the good update; the bad update and the way back run on
the machine without them. Each group writes its lines at once into build/vm/checks-GROUP.log and prints them in one block; one result
follows. The tools of the machines are a docker image (srvault-vm-tools) that docker keeps from one run to the next.

Cases of the result (unit, `cargo test -p xtask`):
- Green only when every check of every wanted group passed; the whole run has 46 checks.
- One red check, or a program error inside a group, makes the run red.
- A group that never started, because the group it comes after ended without the state, is red, and so is each of its checks.
- A group that stops early: each check without a result is red. A check that is not in the list is red.
- Never more groups at once than `--jobs`; a group that comes after another one runs while that one goes on.
- `--jobs` 0, 5, no number or no value is refused; unknown figures of the docker host mean one group at a time.

Not covered by a machine: Hyper-V (drivers are only checked for presence), VMware itself (the machines above are QEMU with the devices
of VMware; firmware, TPM and CPU of ESXi are not the real ones), real hardware, the full screen form of the installer (looked at by picture).

## Setting up first (ADR 0006): upgrade, owner reset, clock

Written before the code. `reset` and `clock` are part of the whole run. `upgrade` needs the ISO of the old version:
`--old-iso PATH` (adds the group to the whole run; without it the run says that the group was not run, and `--only upgrade`
fails). Its update is the version under test, built and signed in this run, or `--new-update PATH`. A machine accepts only
what was signed with the key of its own image, so both must fit: an ISO built from the tag v0.1.0-rc.2 with the test key
and the bundle of this run, or the published ISO and a bundle that the signed release step made.

| Group | Starts from | Cases |
| --- | --- | --- |
| upgrade | an empty disk, the ISO of 0.1.0-rc.2 | stuck installation: shares given back, owner account made, one wrong code, nobody signed in. Copied; the copy is updated 1 hour later and another copy 25 hours later: restart, sealed, shares at the console, the setup code is on the console again, the six steps go to the end with the same shares and owner account |
| upgrade | a second empty disk, the same ISO | vault of rc.2 in use (secret, second factor, program, changed settings): after the update no setup code, the setup is closed to the old setup code, all is there, the second factor works; the way back to rc.2 opens the same |
| next | an empty disk, the ISO of the release before (`--only next --old-iso PATH`) | the six steps with the old version, secret, program and changed settings; the update from the medium: same shares open it, all is there, no setup code; the directory and the log server saved with the old version work without a new setting, the audit names them: a person of the directory (Samba, reached by its name) signs in over LDAPS with a second factor; a wrong password, a wrong code, an account locked or switched off in the directory are refused with the same answer, the audit has the reason, and the person signs in again after the unlock; the records arrive; the environment check reaches the directory and the log server; the same after a restart; the log server switched off is closed; without the directory the owner still signs in and the page says what to check; the way back opens the same vault; a name of the directory that moves to an address open for another port only: blocked, and opened after the vault has looked the name up again |
| reset | an empty disk, a finished setup | no such menu line while the vault is sealed; a share given twice is refused at once; three shares with a mistyped name change nothing, left alone for five minutes the console drops the shares; a second time the shares are kept and only the name and the password are typed again; then the old password, the old second factor and the old session end; new password and the code shown once set up a new second factor; secret, program and settings are the same; no setup code appears |
| clock | an empty disk, the machine 7 hours ahead | the right six digits get clock_differs that names the 7 hours; POST /setup/clock with the setup code; the enrolment works; the clock stays right over the restart of the six steps; after the finish the code sets no clock |
| clock | the same machine, 7 hours ahead again | after the finish nobody gets in; "Change network" with a time server inside the test network (only for this boot the guest may reach its host) puts the clock right and the owner signs in with the same second factor |
| clock | the same start | the test of a log server connects to the address that the owner typed: the firewall of the machine lets it through |

## Every command of the console, the plug, a new machine

`--only console --old-update PATH` (an update file of an older version, signed with the key that the ISO trusts; it adds the group
to the whole run). Each row has its own check in the run.

| Command in the source (`Action`) | Case |
| --- | --- |
| Refresh | the state comes again and is right |
| Unseal | a wrong share is refused, the right ones open the vault |
| Network | another address taken back: the old one answers at once; kept: the new one answers |
| Clients | a network without this computer shuts it out, taken back and allowed it comes in again |
| Password | after the change and a restart the old one is refused, the new one is taken |
| Restart, PowerOff | the machine starts again with its vault closed; the machine is off |
| Update | a medium with an older version is refused |
| Downgrade | the plug is pulled while it is written: the version of before starts with its vault; then the whole step: the older version runs with the same vault |
| Previous | the version of before is back with the same vault |
| Unlock | another TPM: the partition stays locked, the recovery key opens it |
| ResetOwner | the shares end the old password and the old session |
| Recover | the code of the new password is lost too: the shares make a new account, which is the owner; the one of before opens nothing |

- The plug is pulled five times, at another moment each time (3 to 7 seconds), while three writers keep new secrets: after each start every
  secret that the server had acknowledged is there with its value, and the audit chain is whole. The whole machine (QEMU) is killed, so
  nothing in it can write its memory to the disk. What the machine had sent to its disk stays in the memory of the host: a disk that
  loses its own cache is not covered.
- Backup after that, downloaded; a new machine with an empty disk, other firmware variables and another TPM, installed from the ISO: a wrong setup
  code (A) and a file without its end are refused, the good file with the shares gives the same secret, program, owner and
  settings, and every secret of the writers.
- Unit: the list of commands is read from the source of the console; one without a check fails.

Unit tests, no container:
- Attack: the guest network of every boot is restricted unless the boot asks for the time server.
- A wrong code that the groups send has six digits and is never the right one.
- A file argument that names no file is an error, never a group silently left out.
- The upgrade is in a run only with the ISO of the old version; `--only upgrade` without it fails.
- The difference of the clocks is read from a `clock_differs` answer with its sign, and from no other answer.
- The time server of the test answers a request with mode 4, stratum 2, the sender's time as originate time and the clock of
  its host; a request that is too short gets no answer.

Not built: a copy of a machine made during the setup (password forgotten and phone lost, start again from nothing). A copy
needs another TPM and the recovery key; both routes are covered on the server level (crates/sv-server/tests/it/setting_up.rs).
Only a clock that is ahead is tried in a machine; behind is covered on the server level (P6).

## Release image (unit)

- `iso` and `update-bundle` run only on a clean tree: a changed file, a file git does not know, or no repository at all is refused (A).
