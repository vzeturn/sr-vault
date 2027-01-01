# ADR 0010: the SSH client of the rotation brings its own key exchange

Status: accepted. An exception to section 3 of the specification (one cryptographic library, AWS-LC).
Amended by ADR 0011 for outside copies only: the same client, and sign-in with a key made by the vault.

## Context
Changing the password of a Linux account needs an SSH client. No Rust client does the whole protocol with AWS-LC; the ones in C are ruled out for the same reason as the C libraries for SAML, LDAP and SQL.

## Decision
- `sv-rotate` uses `russh`. Its ciphers (AES-GCM, ChaCha20-Poly1305) run in AWS-LC. Key exchange, the check of the host key and the hashes are Rust crates: `curve25519-dalek`, `ed25519-dalek`, `p256`, `p384`, `rsa` (signature checks only), `sha2`.
- No key sign-in: the vault holds no private SSH key, so no code of these crates works with a long-lived private key of ours.
- The exception holds for this driver only. Everything that protects the store, the sign-in and the backup stays with AWS-LC.
- The host key must be confirmed by a person before the first password is sent.

## Consequences
- This path lies outside a validated module; docs/fips.md says so. A site that needs one registers no Linux service.
- `cargo deny` and `cargo audit` watch these crates like the others.

## Not chosen
- The `ssh` program of the system: the appliance has none, and passwords would pass through a terminal helper.
- `libssh2`, `libssh`: C libraries with their own cryptography.
