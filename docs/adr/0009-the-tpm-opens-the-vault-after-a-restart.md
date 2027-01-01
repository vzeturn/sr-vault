# ADR 0009: the TPM opens the vault after a restart

Status: accepted. Carries out decision D5 of the specification ("optional auto-unseal bound to a (v)TPM 2.0").

## Context
The core could keep the root key sealed by the machine, but the appliance had nothing that seals it. A restart at night left the vault closed until three people came with their shares. The choice in the setup was refused on every machine.

## Decision
- The root helper (`sv-sysd`) seals and opens the root key with `systemd-creds`, the key kind `tpm2` and register 7 (Secure Boot). Two new requests, `SealRoot` and `OpenRoot`, which only the user of the vault may send; the console may not, also after its login.
- The key goes through a pipe and over the local socket. It is never an argument, a file, a message or an audit detail.
- The sealed key stays in the vault file on the data partition. That partition opens only on this TPM after a measured start (ADR 0004: registers 4, 7 and 9), so the sealed key needs both. Register 4 and 9 are not bound a second time: they change with every version, and the helper binds them for the partition already.
- A machine whose data partition opens with a key file is refused, also when it has a TPM: its disk could be copied whole.
- A backup never holds the sealed key. A restored vault needs its shares.
- It is off at first. The owner switches it in the setup or under "System", with a fresh second factor; each change is in the audit chain as `vault.auto_unseal`, each opening as `vault.unseal` with `how=auto`.
- When the TPM does not open it, the vault stays sealed and the shares open it as before.
- `sr-vaultd` loses its own right to the TPM device, which it never used.

## Consequences
- Whoever takes the virtual machine together with its virtual TPM can start it, and it opens by itself. Protect the files of the TPM on the host like the shares. The page says so before it is switched on.
- The recovery key of the data partition, together with this machine and its TPM, can lead to the root key: a person who starts another signed system there opens the partition with it. Guard it like the shares. On our own system the vault does not open by itself after the recovery key was typed; the shares are needed once.
- Switching it off removes the sealed key from the vault file, not from older copies of the disk; on this machine the TPM still opens those.
- Sealing by hand holds until the next restart of the machine; a restart of the server alone does not undo it. In an emergency: switch it off first, then seal.
- While it is on, a program that runs as the user of the vault can ask for the root key also while the vault is sealed. Without it, it could not.
- After a change of Secure Boot (new keys, other firmware) the shares are needed once; then switch it off and on again.

## Not chosen
- The server talks to the TPM itself: it would need a TPM library and rights to the device.
- A key file beside the data: a copy of the disk would open itself.
