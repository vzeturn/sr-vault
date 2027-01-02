<!-- if trial -->
> [!WARNING]
> This is a pre-release for trying out. Do not store real secrets in it.

<!-- end -->
SR Vault {version} is one ISO for one virtual machine. It needs no internet.

## What is new
- **The vault checks its environment.** Machine, names, time, Microsoft, directory, certificate, log server, copies outside, rotation services and persons: each result says what was tested, what it means and how to repair it. What was not checked is never shown as good. docs/readiness.md says what it contacts and what it does not check.
- **Network in the browser.** An owner changes the address, the gateway and the name servers under Settings. Unless somebody confirms on the new address within 120 seconds, the old settings return by themselves. DHCP is set at the console only.
- **Warnings reach the log server** also when nobody is signed in, such as a certificate near its end, each once a day. The dashboard warns as long as no copy of the backup is stored outside the vault.
- **The page of a secret can do everything.** Versions with their labels, use an older version again, tags, search by tag, removal with a waiting time of 7 to 30 days and taking it back, rules for machines (only these machines, these networks, this label), and a list of who has which right, also as CSV.
- **Requests and a second person.** A person asks for a right for a limited time and another one approves it. Every change of a setting is kept with what was before, can be put back, and can wait for a second person (off at first).
- **Copies outside.** The vault sends each backup, and once a month the signed audit records, to an SFTP server. Groups from Active Directory can be checked every few hours.
- **Rotation** also for MySQL, MariaDB and Linux accounts over SSH (tried in containers, see docs/rotation.md), and with cron and rate expressions as AWS clients write them.
- **Evidence for an auditor.** A signed file for a period: who has rights, reviews, rotations, changes, sign-in rules. docs/standards.md says what each control of ISO 27001 and NIST rests on and what is missing. This is no certificate, and the vault makes no claim of FIPS validation.
- **Watching.** Unusual reading and reads of a removed secret raise a notice; numbers for a monitoring system with a token of their own.
- **For developers.** A page with the ways to read a secret, and runs of the genuine AWS libraries and tools against the vault: docs/aws-parity.md lists what is the same, what is different and what is missing.
- **Passwords that are easy to guess are refused** when one is set. Passwords that are there stay valid.
- **Way back.** A version before this one does not know the second person for settings: after going back it has no effect, without a word. It reads rotation expressions as plain days and goes on with a paused secret (docs/rotation.md).

## Files
| File | Purpose |
|---|---|
| sr-vault-{version}-amd64.iso | Installs the vault on an empty virtual machine |
<!-- if signed -->
| sr-vault-{version}.svu | Updates an installed vault |
| SHA256SUMS.sig, release-key.der | Signature of SHA256SUMS, and the public key (also in the repository as docs/release-key.der) |
<!-- end -->
| SHA256SUMS | Checksums of the files |
| sr-vault-{version}-amd64.cdx.json | List of all parts of the ISO (SBOM, CycloneDX) |

## Check the download
```
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify sr-vault-{version}-amd64.iso --repo vzeturn/sr-vault
```
The second command proves that GitHub built this file from this repository. On Windows see the manual.

## Installation
[docs/manual/install.md](https://github.com/vzeturn/sr-vault/blob/v{version}/docs/manual/install.md) (English, Tiếng Việt)

<!-- if signed -->
## Update
Put sr-vault-{version}.svu under the name `update.svu` on a medium with the label SVUPDATE, attach it to the virtual machine, and choose the update at the console. The vault starts the new version on trial and returns to the old one when it is not healthy. Make a backup first.
<!-- end -->
<!-- if unsigned -->
## Updates are not possible yet
This release has no update bundle, because the project has no release key yet. **A vault installed from this ISO can never take an update**: it trusts only the key of its own build, and that key was deleted after the build. To move to a later version, install that version on a new virtual machine and restore a backup. Use this release for trials only.
<!-- end -->

## Tested before publishing
- The checks of the repository on exactly this commit.
- This ISO: unattended installation in a virtual machine (QEMU/KVM, UEFI with Secure Boot, TPM 2.0, no internet), start from the disk, answer over HTTPS.

Not tested by this run: Hyper-V, VMware, Proxmox, real hardware, BIOS.

## Not in this version
These parts are in work and switched off. The interface does not show them, and the server refuses their calls.
- Updates in the browser: they are done at the console of the machine

## Known limits
- Passwords are rotated on SQL Server, PostgreSQL, MySQL, MariaDB, Active Directory and Linux. The list of accounts that are never rotated has no page yet, only the API.
- When the data disk is completely full, nobody can sign in until there is room. The dashboard and the log server warn from 80 % on. The way out is a new machine with a larger disk and a backup.
- Who approves a change of a service needs the right to reveal its secret.
- The signed audit file that is sent every month has no command of its own to check it; the manual says what is in it.
- docs/results.md says what was tried for this version, with numbers, and what was not.
- One signed export of the audit log holds at most 256 MiB. Forward the log to another machine if you expect more.
- When an owner links a Microsoft account whose name differs, another owner with a directory account has to confirm it.

## What was not tried
- **VMware ESXi itself.** The installation was tried under QEMU/KVM with the virtual hardware that VMware offers (UEFI, PVSCSI, VMXNET 3), with and without a TPM.
- **A real Microsoft Entra tenant.** The sign-in was tried against a stand-in provider. Before it is switched on, the settings page makes a test sign-in with your tenant; keep an emergency account with its second factor as the way back.
