<!-- if early -->
> [!WARNING]
> SR Vault is in development. Do not store real secrets in it.

<!-- end -->
<!-- if trial -->
This is a pre-release for trying out. It is not meant for production.

<!-- end -->
SR Vault {version} is one ISO for one virtual machine. It needs no internet.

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
Upload sr-vault-{version}.svu on the update page, or bring it on a medium with the label SVUPDATE. The vault starts the new version on trial and returns to the old one when it is not healthy. Make a backup first.
<!-- end -->
<!-- if unsigned -->
## Updates are not possible yet
This release has no update bundle, because the project has no release key yet. **A vault installed from this ISO can never take an update**: it trusts only the key of its own build, and that key was deleted after the build. To move to a later version, install that version on a new virtual machine and restore a backup. Use this release for trials only.
<!-- end -->

## Tested before publishing
- The checks of the repository on exactly this commit.
- This ISO: unattended installation in a virtual machine (QEMU/KVM, UEFI with Secure Boot, TPM 2.0, no internet), start from the disk, answer over HTTPS.

Not tested by this run: Hyper-V, VMware, Proxmox, real hardware, BIOS.
