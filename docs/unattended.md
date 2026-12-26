# Unattended installation

The installer looks for a second medium with the volume label `SVSETUP` and the file `sv-setup.toml` on it (FAT, ext4 or ISO 9660). With such a
file it asks nothing. Without it the screens start. The file is checked completely before anything is written; a mistake ends with
`sv-installer: REFUSED: <reason>` on the screen and on the first serial port, and the machine switches off after Enter.

```toml
version = 1
language = "en"                      # vi (default) or en
disk = "/dev/disk/by-id/scsi-..."    # device path or serial number; exactly one disk must match
# erase = "/dev/disk/by-id/scsi-..." # repeat "disk" here when that disk is not empty
console_password_hash = "$argon2id$v=19$m=19456,t=2,p=1$..."  # or console_password = "..." (at least 12 characters)
serial_console = false               # console also on COM1
tpm = "auto"                         # auto (default): needs UEFI and a TPM 2.0, else refused; off: the disk key lies on the disk
recovery_key = "..."                 # needed when the machine has a TPM 2.0, starts with UEFI and tpm is auto; at least 24 letters and digits
timezone = "Asia/Ho_Chi_Minh"
finish = "reboot"                    # reboot (default) or power_off

[network]
# interface = "ens192"               # needed when there is more than one network card
hostname = "vault"
address = "10.0.0.20/24"             # or dhcp = true, without address and gateway
gateway = "10.0.0.1"
dns = ["10.0.0.2"]
search_domains = ["example.internal"]
ntp = ["10.0.0.3"]                   # IP addresses only: the firewall opens exactly these
# vlan = 20

[firewall]
clients = ["10.0.0.0/8"]             # networks that may open the vault; empty: every address
admins = []                          # leave empty: v0.1.0 has one list (clients) for the vault and its administration
```

- An unknown name in the file is an error, so a typing mistake cannot switch off a setting.
- No other disk than the named one is ever written. A disk that is not empty needs `erase` with the same text as `disk`.
- With more than one disk, do not write `/dev/sda`: the letters can change from start to start. Use a name from `/dev/disk/by-id/`, the
  serial number, or the place of the disk, `/dev/disk/by-path/...`. A VMware machine shows a serial number only with
  `disk.EnableUUID = TRUE`. The installation screens show the size and model of each disk and need none of this.
- The same file installs only once on a disk. When the medium stays in the drive after the installation, the second start stops instead of
  erasing the vault. To install again, change the file.
- The medium holds the console password (or its hash) and the recovery key. Store the recovery key somewhere safe and destroy the medium.
- Without the recovery key a changed TPM, Secure Boot setting or start file would lock the data partition for good. That is why it is mandatory.
- Take no snapshot of the machine between the installation and the end of the first start (docs/adr/0004).
- The code for the first set-up of the vault is made at the first start and shown on the console of the machine, never on the medium.

# Installation media and updates

```
cargo xtask keygen          # once; the key stays outside of the repository, keep a copy
cargo xtask iso             # dist/sr-vault-<version>-amd64.iso, SBOM, SHA256SUMS, SHA256SUMS.sig, release-key.der
cargo xtask update-bundle   # dist/sr-vault-<version>.svu
```

Check of the signature: `openssl pkeyutl -verify -pubin -keyform DER -inkey release-key.der -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig`.

An update without network: copy the `.svu` file as `update.svu` to a medium with the label `SVUPDATE` and choose "Update from medium" at the
console. The new version starts on trial in the other slot. When it is not healthy within five minutes, the machine goes back by itself.
