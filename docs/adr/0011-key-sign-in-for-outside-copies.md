# ADR 0011: key sign-in for the copies outside the machine

Status: accepted by the project session, 2027-01-01. An amendment of ADR 0010. D1 to D10 stay as they are.

## Context
The vault sends backups and month files of the audit records to an SFTP server of the customer (docs/outside-copies.md).
Many such servers take no password, only a key.

## Decision
- The SSH client of ADR 0010 is used for these copies too, with `russh-sftp` for the file protocol.
- The vault may sign in with an Ed25519 key that it made itself, for outside copies only. It is off by default: a password
  is the other way. No private key is imported, and the private key never leaves the vault; it is stored sealed.
- The rotation of Linux accounts stays as in ADR 0010: no key sign-in.
- The host key must be confirmed by a person before anything of the sign-in is sent.

## Consequences
- The vault now holds a long-lived private SSH key, and Rust crates work with it (`ed25519-dalek` through `russh`). This
  reason of ADR 0010 no longer holds for outside copies.
- Outside a validated module: the key exchange, the check of the host key, the hashes, the public key and the signature
  with the key of the vault. The random bytes of the key and the ciphers come from AWS-LC, which the vault does not run as
  its validated build either (docs/fips.md).
- A site that needs a validated module keeps outside copies off.

## Not chosen
- Password only: servers that allow keys only could not be used.
- A key that a person brings: a private key would travel and have a second copy outside.
- Signing with AWS-LC: `russh` signs with its own crates; replacing that means a change of that library.
- The `ssh` or `sftp` program of the system, `libssh2`, `libssh`: as in ADR 0010.
