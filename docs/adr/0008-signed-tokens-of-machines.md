# ADR 0008: machines sign in with a signed token, and the password of a machine ends

Status: accepted (2027-01-01). D1 to D10 stay as they are.

## Context
A machine had one password-like credential, the secret id, with no end and no limit of use. Kubernetes, GitHub Actions and GitLab CI can give a job a short signed token (JWT, as in OpenID Connect) that says which job it is. With it the job needs no stored credential.

## Decision
### The secret id
- It has its own end (days from the day it was made; 90 for a new machine; 0, no end, is written by an administrator) and a largest number of sign-ins (0: no limit). A machine stored before this change has neither and goes on as before.
- A new secret id keeps the role id. The old one stays good for a chosen overlap of 0 to 24 hours, never past its own end or number. With overlap 0 it and its sessions end at once.
- A sign-in is counted in the same compare-and-swap that checks the secret. A sign-in that fails after that has used one of the number.

### The signed token
- `POST /api/v1/auth/machine/jwt` with `token` and exactly one of `machine` (name) or `role_id`. The session is the same as with a secret id.
- Per machine: issuer and audience (exact), claim rules (`name = value`, or a value ending in `*` as a prefix), and the keys of the issuer: a pasted key list (JWKS), or an HTTPS address with a pasted CA certificate.
- At least one rule names the subject, the repository, the project or the namespace. A prefix there ends in `/` or `:` and names more than the general beginning, so `repo:*` or `acme*` cannot be written.
- RS256 (the exponent 65537 only), ES256 and EdDSA (Ed25519). The type of the key fixes the algorithm. Never `none`, never HMAC. The key id (`kid`) is required.
- `exp` and `iat` are required, `nbf` is checked when present, with 60 seconds of skew. A token made for longer than 24 hours is refused.
- The key list at an address is read only over HTTPS with the pasted CA, without redirects, at most 256 KiB in 5 seconds. It is kept for one hour and read again for an unknown key id, at most once a minute. A list older than one hour is not used when it cannot be read again. The server of the address is added to the outbound rules (D9).
- Every refusal is `bad_credentials` to the caller; the audit has the reason, never the token. Address limits, a disabled machine and the throttle apply as with a secret id. The end and number of the secret id do not.

### A token is not remembered
None of the three issuers promises a token for one use: a Kubernetes pod presents the same projected token for its whole life. So a token may be presented again until it ends. What limits it: the exact audience (a token for another service is refused), the claim rules, the address limits and the 24 hours. A stolen token is good until it ends; disabling the machine or changing what it trusts ends the sessions.

## Not built
- Kerberos sign-in of machines.
- Nothing changes in the client certificate (mTLS) sign-in.
- No reading of the issuer's discovery document: the addresses are written by an administrator.

## Consequences
The appliance has no internet. For an issuer on the internet (github.com) the keys are pasted, and pasted again when the issuer changes them; until then its new tokens are refused.
