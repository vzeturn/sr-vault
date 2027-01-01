# FIPS 140-3: where the vault stands

State on 1 January 2027, read on the NIST site and in the source of the libraries. A paper reading: nothing was built or measured.

**The vault does not run a validated cryptographic module, and must not be described as if it did.** There is no FIPS build option in the source today.

## What is validated

| | AWS-LC 3, static | AWS-LC 3, dynamic |
|---|---|---|
| Certificate | [#5314](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5314) | [#5298](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5298) |
| State, level | active, level 1 | active, level 1 |
| Valid | 5 June 2026 to 4 June 2031 | 3 June 2026 to 2 June 2031 |
| Module version | AWS-LC FIPS 3.1.0 | AWS-LC FIPS 3.1.0 |

Tested for both (security policies, tables 2 and 3): Amazon Linux 2023 on an Intel Xeon Platinum 8375C (c6i.metal) and on a Graviton4 (r8g.metal-24xl). Environments affirmed by the vendor in the policy of #5314: none. The policy adds that NIST makes no statement on the module in an environment that is not on the certificate.

The certificate counts only when the module is built from the unchanged source archive of version 3.1.0, by the steps of section 11.1 of the policy, and used in its approved mode.

AWS-LC 5 is with NIST ("comment resolution", 22 December 2026) and has no certificate yet.

## Does the vault match?

| Point | Vault | Match |
|---|---|---|
| Library | `aws-lc-sys` 0.48.0, the ordinary build | no |
| Version | the `fips` feature of `aws-lc-rs` 1.20 takes `aws-lc-fips-sys` 0.14.5 or later, which holds AWS-LC FIPS 4.3.0; 3.1.0 is in `aws-lc-fips-sys` 0.13.11, for `aws-lc-rs` up to 1.17 | no: switching the feature on is not enough |
| Operating system | Debian 13 (trixie), own image | no: not a tested environment |
| Processor | whatever the customer's host has | not on the list in general |
| Password hashing | Argon2id | not an algorithm approved by NIST |
| SSH to Linux targets (rotation) | `russh` 0.67: AES-GCM and ChaCha20-Poly1305 through AWS-LC; key exchange, host key check and hashes in Rust libraries (`curve25519-dalek`, `ed25519-dalek`, `p256`, `p384`, `rsa`, `sha2`) | outside the module, except AES-GCM |
| SSH to the SFTP server of the outside copies (off by default) | the same `russh`; with "sign in with the key of the vault" also an Ed25519 signature with a long-lived key of ours in `ed25519-dalek` (ADR 0011). A site that needs a validated module keeps outside copies off | outside the module, except AES-GCM |
| Key shares | Shamir, library `blahaj` | outside the module |
| SAML signatures, PFX import | Rust libraries `samael-crypto`, `p12-keystore` | outside the module |
| Vault encryption | AES-256-GCM, HKDF-SHA-256, HMAC-SHA-256, Ed25519 through AWS-LC | algorithms are in the module; approved use of each call not checked |

## What it would take

1. Build with AWS-LC FIPS 3.1.0 (an older `aws-lc-rs`), or wait for a certificate of a newer version that the current library holds.
2. Settle the environment: Amazon Linux 2023 as the base in place of Debian, or a statement from a laboratory on Debian.
3. Move password hashing, SAML and PFX to approved algorithms inside the module, or state them as outside it.
4. Ask the module at run time whether each service was approved, refuse the others, and test that.

Until these are done and proven, the words are: "uses AWS-LC, not its validated build".
