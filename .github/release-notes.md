<!-- if trial -->
> [!WARNING]
> This is a pre-release for trying out. Do not store real secrets in it.

<!-- end -->
SR Vault {version} is one ISO for one virtual machine. It needs no internet.

## What is new
- **Repaired: the window with the keys of a new application** was built again twice a second. The button that waits for the connection did nothing, and the tick "I have stored these values" went away again.
- **Repaired: an enrolment code goes to the account that was chosen.** The administrator picks the account from a list. Before, a typed name could mean another account with the same name. The text for a person with a company account names the right way to sign in.
- The addresses of a new application are marked as needed, as the vault asks for them.
- **More of the AWS interface.** Tags, version labels, policies of one secret, deletion with a time to restore, filters and batch reads answer to the AWS command line and SDKs. The list of what is met, different and missing is in docs/aws-parity.md.
- **Way back.** A vault file in which a policy of one secret was stored cannot be opened by a version before this one. Until the first such policy the older version opens it.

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
- Password rotation, and the guided set-up of the systems whose passwords are rotated
- The check of the environment (readiness)
- Updates and network settings in the browser: both are done at the console of the machine

## Known limits
- One signed export of the audit log holds at most 256 MiB. Forward the log to another machine if you expect more.
- When an owner links a Microsoft account whose name differs, another owner with a directory account has to confirm it.

## What was not tried
- **VMware ESXi itself.** The installation was tried under QEMU/KVM with the virtual hardware that VMware offers (UEFI, PVSCSI, VMXNET 3), with and without a TPM.
- **A real Microsoft Entra tenant.** The sign-in was tried against a stand-in provider. Before it is switched on, the settings page makes a test sign-in with your tenant; keep an emergency account with its second factor as the way back.
