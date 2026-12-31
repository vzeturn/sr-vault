# ADR 0008: machines sign in with a signed token, and the password of a machine ends

Status: accepted (2027-01-01). D1 to D10 stay as they are.

## Context
A machine had one password-like credential, the secret id, with no end and no limit of use. Kubernetes, GitHub Actions and GitLab CI can give a job a short signed token (JWT, as in OpenID Connect) that says which job it is. With it the job needs no stored credential.

## Decision
### The secret id
- It has its own end (days from the day it was made; 90 for a new machine; 0, no end, is written by an administrator) and a largest number of sign-ins (0: no limit). A machine stored before this change has neither and goes on as before.
- A new secret id keeps the role id. The old one stays good for a chosen overlap of 0 to 24 hours, never past its own end or number. With overlap 0 it and its sessions end at once.
- Only one old secret id is kept. While it still works, another new one is refused (409) unless overlap 0 is asked, which ends every old one. For a disabled machine the overlap is always 0.
- The AWS access key of the machine lives as long as the secret id. A new secret id with an overlap keeps the access key until the end of the new one; overlap 0, or a new one after the end of the old, ends the access key until complete new credentials are made. The largest number of sign-ins does not count requests with the access key.
- What was made before the end outlives it: a session until its own end, a temporary AWS key up to 12 hours.
- Fewer days for the secret id do not shorten an old one in its overlap, which is 24 hours at most. More days make an ended secret id of the machine work again.
- The end is shown with the new credentials and in the form. The first page warns 30 days before, except to operators, who cannot see the machines.
- A sign-in is counted in the same compare-and-swap that checks the secret. A sign-in that fails after that has used one of the number.

### The signed token
- `POST /api/v1/auth/machine/jwt` with `token` and exactly one of `machine` (name) or `role_id`. The session is the same as with a secret id.
- Per machine: issuer and audience (exact), claim rules (`name = value`, or a value ending in `*` as a prefix), and the keys of the issuer: a pasted key list (JWKS), or an HTTPS address with a pasted CA certificate.
- At least one rule names the subject, the repository, the project or the namespace. A prefix there names the owner and ends in `/` or `:`, so `repo:*`, `repository_owner:*`, `environment:*` or `acme*` cannot be written. A subject that names only a branch, an event or an environment is refused also without `*`: every customer of the issuer can have the same.
- RS256 (the exponent 65537 only), ES256 and EdDSA (Ed25519). The type of the key fixes the algorithm. Never `none`, never HMAC. The key id (`kid`) is required.
- `exp` and `iat` are required, `nbf` is checked when present, with 60 seconds of skew. A token made for longer than 24 hours is refused.
- The key list at an address is read only over HTTPS with the pasted CA, without redirects, at most 256 KiB in 5 seconds. It is kept for one hour and read again for an unknown key id, at most once a minute. A list older than one hour is not used when it cannot be read again. The server of the address is added to the outbound rules (D9).
- Every refusal is `bad_credentials` to the caller; the audit has the reason, never the token. The address and the state of the machine are checked before the key list is asked for, so a caller from outside the allowed addresses causes no request to the issuer. Address limits, a disabled machine and the throttle apply as with a secret id. The end and number of the secret id do not.

### A token is not remembered
None of the three issuers promises a token for one use: a Kubernetes pod presents the same projected token for its whole life. So a token may be presented again until it ends. What limits it: the exact audience (a token for another service is refused), the claim rules, the address limits and the 24 hours. A stolen token is good until it ends; disabling the machine or changing what it trusts ends the sessions.

## Not built
- Kerberos sign-in of machines.
- Nothing changes in the client certificate (mTLS) sign-in.
- No reading of the issuer's discovery document: the addresses are written by an administrator.

## Consequences
- **No way back.** A version of the server that does not know the end, the number and the trust would drop them: a secret id with an end would have none. The first machine with a limit (a new machine has 90 days) or a trust, and the first audit record of a sign-in with a signed token, therefore raise the schema of the vault file to 3 in the same transaction. An older version refuses the file and its backups. A vault without them keeps its schema and can go back; reading or using a machine from before does not raise it. Removing the machine does not lower the schema.
- The audit of a machine has the claim rules as `name=value` and the SHA-256 of the pasted keys and of the CA certificate, not their text.
- Changing what a machine trusts, also pasting renewed keys of the issuer, ends its sessions and temporary AWS keys.
- A restored backup has the count of sign-ins from the day of the backup.
- The appliance has no internet. For an issuer on the internet (github.com) the keys are pasted, and pasted again when the issuer changes them; until then its new tokens are refused.
