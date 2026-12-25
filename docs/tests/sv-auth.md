# Test cases: sv-auth

Written before the code. The container tests (LDAP, V9) and V1 are ignored in a normal run; their files say how to start them. "Refused" always means: no principal, no session, generic public answer, a reason code for the audit.

## SAML (tests/saml.rs, fixtures signed in the test by an own signer, not by samael)
| # | Case | Expected |
|---|---|---|
| S1 | Assertion signed, all fields right | principal with id, login, groups |
| S2 | Response and assertion signed | accepted |
| S3 | Second IdP certificate (rollover) signs | accepted |
| S4 | No signature at all; signature removed | refused |
| S5 | Only the response is signed | refused (assertion signature required) |
| S6 | Signed with another key; KeyInfo carries the attacker certificate | refused |
| S7 | RSA-SHA1 signature with SHA-1 digest; SHA-256 signature with SHA-1 digest | refused |
| S8 | Changed after signing: NameID, group, one digit of the digest | refused |
| S9 | XSW1 to XSW8, and evil assertion before/after, in Extensions, in ds:Object, same ID twice | refused |
| S10 | Two assertions, both signed; encrypted assertion | refused |
| S11 | Comment inside NameID (before and after signing), CDATA, processing instruction | refused |
| S12 | DOCTYPE, internal entity, external entity, undefined entity | refused |
| S13 | Wrong audience, no audience, no conditions | refused |
| S14 | Wrong recipient, wrong destination, no destination | refused |
| S15 | Wrong issuer in the assertion, in the response | refused |
| S16 | Expired by more than 120 s; not yet valid by more than 120 s; the same inside the skew | refused / accepted |
| S17 | Same response a second time; same assertion under a new request | refused |
| S18 | Unknown RelayState; RelayState of another request; InResponseTo missing; request older than 10 min | refused |
| S19 | Two ACS posts of the same response at the same time | exactly one accepted |
| S20 | Entra group overage claim (groups.link, _claim_names) | refused with its own code |
| S21 | Status is not Success | refused |
| S22 | Not base64, not UTF-8, empty, 1 MiB, 10 000 nested elements | refused, no panic |
| S23 | IdP certificate expired; certificate ends within 60 days | refused / warning |
| S24 | Step-up: old AuthnInstant; other person than the session | refused |
| S25 | Metadata: DTD, no certificate, no redirect endpoint, http endpoint | config error |
| S26 | Every single byte of a valid response changed, one at a time | never another identity |
| S27 | HMAC algorithm with the public certificate as key; signature over another element; two references | refused |

## LDAP (tests/ldap_ad.rs, real Samba AD in a container; tests in src/ldap for the parts without network)
| # | Case | Expected |
|---|---|---|
| L1 | Right password with sAMAccountName and with UPN, LDAPS and StartTLS | principal, nested groups |
| L2 | Wrong password; unknown user | same error, an extra bind for unknown users |
| L3 | Empty password | refused before any network traffic |
| L4 | Disabled, expired, locked, must-change-password account | refused, reason only for the audit |
| L5 | Injection: "*", "alice)(objectClass=*", "*)(uid=*))(|(uid=*", NUL, backslash | refused, never another user |
| L6 | CA that did not sign the server; no CA; certificate for another host name | refused, password never sent |
| L7 | First server down (refused, and silent) | second server answers within the time limit |
| L8 | All servers down | "unavailable", not "wrong password" |
| L9 | Plain ldap:// without StartTLS; filter without {user}; filter that does not parse | config error |
| L10 | User name with special characters in the DN; group name with comma, brackets, star | right groups |
| L11 | Filter that matches two people | refused |
| L12 | Wrong service account password | "unavailable" |

## SigV4 (src/sigv4/tests.rs)
V1 all 38 cases of the published AWS suite (string to sign, signature, header form). The suite is not copied into this repository: the test is ignored unless AWS_SIGV4_SUITE names a checkout of it. V2 one changed byte in method, path, query, header, body, date, region, service: refused. V3 skew +-5 min edges. V4 replay. V5 unknown key id answers like a wrong signature. V6 session token: missing, wrong, on a permanent key, expired. V7 x-amz-target not signed; header twice; host not signed; no x-amz-date; presigned query; UNSIGNED-PAYLOAD; wrong content hash. V8 disabled machine, address outside the CIDR list. V9 request signed by the real AWS CLI in a container (tests/sigv4_cli.rs).

## Throttle, tickets, sessions, TOTP, local accounts, machines (unit tests beside the code, flows in tests/signin.rs)
- Throttle: delay doubles and has a ceiling; account and IP apart; success clears; memory bounded under 1 000 000 names; IPv6 counted per /64; parallel guesses cannot pass together; a known good address is not slowed by strangers.
- Ticket: one use, expires, 5 tries, purpose bound, two at once give one winner.
- Session: idle, absolute, unknown, CSRF, step-up window, revoke one and all of a user, token never in the store.
- TOTP: RFC 6238 vectors, +-1 step, same code twice, older step, two at once, enrolment needs a proof, enrolled user cannot enrol again.
- Local: Argon2id parameters of the SPEC, wrong password and unknown name cost one hash each, long input, name rules.
- Machine: wrong secret, unknown role, disabled, outside CIDR, IPv4-mapped address, certificate fingerprint, certificate out of date, delete removes every way in.
- Secrets have no Debug output; every error text is free of them.
