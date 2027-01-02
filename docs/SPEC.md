# SR Vault: specification v1

On-prem secrets vault, shipped as one ISO, for one VM on a network with no internet.
## 1. Fixed decisions
| # | Decision | Reason |
|---|---|---|
| D1 | All first-party code is Rust, including installer, console, UI (Leptos, WASM) and build tool (xtask). Not Rust: Linux kernel, systemd, GRUB/shim, AWS-LC (crypto primitives, has a FIPS 140-3 build). No first-party shell beyond one-line unit files. | Owner requirement; never hand-write crypto primitives |
| D2 | SSO is OpenID Connect with an existing app registration: tenant id and client id, no secret, code flow with PKCE in the browser. SAML 2.0 is an option. | The server never contacts Microsoft, and nobody has to create or change an application. Signing keys: docs/adr/0001-oidc-existing-app-registration.md |
| D3 | Sign-in order: Microsoft (OIDC, or SAML), then LDAPS + TOTP, then break-glass local account (Argon2id + TOTP). LDAP is offered at all times (setting `ldap.mode`: always / admin_enabled / off; default always). | The server cannot detect a Microsoft outage because it has no internet |
| D4 | Storage: redb, single node. Every value is encrypted before it reaches redb. | Embedded, ACID, pure Rust |
| D5 | Seal: Shamir 3 of 5 by default; optional auto-unseal bound to a (v)TPM 2.0. Recovery shares exist in both modes. | Reboot at night without people is a site choice |
| D6 | Apps: native REST and an AWS Secrets Manager compatible endpoint (JSON 1.1, SigV4), so existing AWS SDK code changes only the endpoint URL. | "Like AWS Secrets Manager" |
| D7 | TLS 1.3 and 1.2, AEAD + ECDHE suites only, X25519MLKEM768 preferred. | Windows Server 2016/2019 Schannel has no TLS 1.3 |
| D8 | Base OS: Debian 13 minimal, UEFI (Secure Boot through the Debian signed shim) and BIOS, read-only root in A/B slots, LUKS2 data partition. No SSH server installed. | Works on Hyper-V, VMware, Proxmox/KVM |
| D9 | No outbound traffic except to addresses configured by an admin (LDAP, NTP, DNS, syslog, rotation targets), enforced by nftables. No telemetry. | Air-gapped |
| D10 | Fail closed: if the audit record cannot be made durable, the secret is not returned. | NIST SP 800-53 AU-5 |

## 2. Crates
| Crate | Content |
|---|---|
| sv-types | Serde DTOs shared by server and UI. wasm-safe, no I/O |
| sv-core | Crypto envelope, seal/Shamir/TPM trait, redb store, policy engine, audit chain, backup |
| sv-auth | SAML, LDAP, TOTP, break-glass, sessions, machine identities, SigV4 verification |
| sv-rotate | Rotation state machine and drivers |
| sv-guide | Guided setup of a service: steps, prepare, undo and repair scripts. Pure functions, no network |
| sv-readiness | Readiness check: facts, rules and texts (wasm-safe); checks of machine and network behind the feature `checks` ([readiness.md](readiness.md)) |
| sv-server | `sr-vaultd`: axum HTTP, TLS, limits, AWS endpoint, scheduler, serves the UI |
| sv-ui | Leptos CSR app |
| sv-appliance | `sv-installer` (ISO TUI), `sv-console` (tty1 TUI), `sv-sysd` (root helper) |
| sv-samples | The code of "Use in code" as text, for ten languages. wasm-safe, no I/O. Its test drivers are never shipped (ADR 0002) |
| xtask | Builds rootfs, ISO, signed update bundle, SBOM |

sv-core, sv-auth and sv-rotate do not depend on each other's internals. sv-auth and sv-rotate take storage through small traits they define themselves; sv-server implements the adapters.

## 3. Cryptography
- Provider: aws-lc-rs. AES-256-GCM, HKDF-SHA-256, HMAC-SHA-256, Ed25519, SHA-256. Argon2id (m=64 MiB, t=3, p=1) for local passwords.
- One exception, ADR 0010: the SSH client that changes passwords of Linux servers uses the Rust crates of russh for key exchange, host keys and hashes.
- Root key (32 random bytes) is held only in memory (zeroize; process has mlockall, no core dumps, no swap). At rest it is wrapped by the unseal key (Shamir) and, if enabled, by a TPM-sealed key.
- Subkeys by HKDF with fixed labels: `sv/v1/kek`, `sv/v1/meta`, `sv/v1/audit`, `sv/v1/session`, `sv/v1/backup`, `sv/v1/state`.
- Each secret version has its own random DEK, used once; DEK wrapped by the KEK. AAD = table | record id | version | schema version, so records cannot be swapped.
- Metadata records are encrypted under the meta key. redb keys are UUIDs or counters; names never appear on disk in clear. Name lookup is an in-memory index built at unseal.
- Root key rotation rewraps DEKs and re-encrypts metadata in one resumable job.
- Shares are given out in two phases. After setup and after a change of shares, enough of the new ones must be entered back before they count; until then the old set stays valid, also over a restart, and at first setup no secret can be stored. When new shares count, the root key is rotated in the same job: old shares with an old backup open only that backup.
- Shares are collected per session, so a forged share spoils only the set of whoever gave it. Open sets are limited (4 per address, 64 in all; the console always gets a place) and end after 15 minutes.
- State proof: every row of settings, secrets, versions, grants and approvals has an HMAC-SHA-256 proof (key `sv/v1/state`) over table, key and stored bytes. The proofs are the leaves of a Merkle tree with 4096 slots and domain separation between leaf, slot and node; its root is in the encrypted head row of the audit chain and changes in the same transaction. It is checked at unseal and when a row is read. A row that was put back, removed, added or changed is not used and is recorded with table and id; the other rows keep working.
- If the tree, the head row or the audit key row itself does not fit, the vault opens in a recovery state: only audit, seal and the console work, until the console accepts it with recovery shares. Nothing from the file is trusted then, whatever its head or audit chain say: all grants are switched off, all secrets ask for a reason and an approval and give programs nothing, all lasting rows of the collection (settings, accounts, machines) are switched off, requests, releases and sessions are removed, automatic unseal and shares that wait are dropped. The people with the shares always name an owner; without one the accept is refused. Each row is named in the answer and the audit chain, and an owner confirms or removes it. Every record of a change of such a row carries an HMAC of the new row (key `sv/v1/audit/row`, one per audit key); it only tells the owner what the chain holds about the row and gives no right. ADR 0005.
- An older copy of the WHOLE file is consistent in itself. Only a record that was kept outside can show it (section 4); status and verification say when no such comparison was made.
- A panic of the storage library on damaged pages, a failed write or a hanging disk ends in the failed state: keys wiped, no answers until the process is started again. Sealing wipes the keys within 10 seconds, whatever else is broken.
- Time never goes back: end dates follow the newest time seen, also over a restart. Only during the setup, while there is no secret, the time begins again when the clock is set.

## 4. Audit (NIST SP 800-53 r5 AU-2,3,5,6,8,9,10,11,12; SP 800-92)
Record: seq, time (UTC, ms), actor (kind, id, display, auth method), source IP, session id, request id, action, target id + name, outcome, reason, details (never secret values, never TOTP codes, never passwords, never a submitted user name that failed: hash it), prev_hash, hash.
hash = HMAC-SHA-256(audit key, prev_hash || canonical JSON). Every 1000 records or 5 minutes an Ed25519 signed checkpoint is written. Verify detects change, removal, reorder and tail truncation (compared with the latest checkpoint and the forwarded copy). The answer says whether it was compared with a record kept outside; the server passes the last forwarded one. The signing key is random, stored encrypted, and new after each root key rotation; every archive carries the public keys of all checkpoints.
Every reveal, change, sign-in, denial, policy change, rotation, seal, network change, backup, update and export is recorded. The record is durable before the response is sent (group commit).
Forwarding: RFC 5424 syslog over TLS, with a durable cursor. Default retention 7 years (2555 days) online, then a signed archive export; never silent deletion. In v0.1.0 one export file holds at most 256 MiB (half of `temp_bytes`) and records are not removed yet: a longer log is exported with a filter, without a signature, and stays complete in every backup; signed parts come with the removal. Export and removal check the whole chain first and refuse a broken one. A damaged part can be accepted on the console with recovery shares; it is never repaired, and every later verification and archive names it (ADR 0005). Disk at 80% warns. The data directory needs a file system of its own with sparse files (ext4, XFS), because the database file grows by doubling. A reserve file (64 MiB) lies beside the database. With less free space than its size, changes are refused; with less than a quarter, only unseal, seal, export and removal of exported records work, so there is a way out. Removing a grant and refusing or taking back an approval always work, also when changes are switched off. The reserve is given up right before the first write of this work, not earlier: room that is only free can be taken by anything else on the machine. It helps once, until there is room for a new one: nothing else may write to the file system of the database. If something takes that room too, everything is refused with `disk_full` before anything is written, and nothing is lost until somebody frees space. Sealing wipes the keys in any case; its record is tried even without room, and an error says when it could not be written. A disk that says "no space" in the middle of a write ends in the failed state (section 3). Opening the database writes nothing.
Refusals of one actor are recorded one by one up to 20 in a minute; the others are merged into one record with their number. The same holds for the refusals of the HTTP layer; there a caller who has not proved an identity is its address (IPv6: its /64). The same holds for events while sealed. An administrative change of an account, a machine, a link or a second factor has its success record in the transaction of exactly the write that makes it true; a change that needed no write says `nothing_changed`, one that failed half way has a success record and a failure record with `changed: partly`. A record that had to be cut says so.
Events while sealed go to a plain spool (no secrets in it) and enter the chain at unseal. The record of a restore is written into the chain itself.

## 5. Access control
Deny by default. A grant binds a subject (SAML group/role, LDAP group DN, user, machine identity) to a folder prefix, or with `#` before a name to this one secret and nothing below it, with capabilities: list, reveal, use, write, rotate, manage. System roles: owner, admin (configures, cannot reveal unless granted), auditor (reads audit only), operator.
A secret can demand a reason and/or approval by a second person (never the requester), with a time-limited release. One request or release per person and secret at a time; taking it back ends the right.
Less protection (a switch off, a lower sensitivity, a protected secret into another folder, or a new name at which somebody else has a right) needs a second person too, or recovery shares on the console: ADR 0003.
Versions: at most 100 per secret. Versions with a label, younger than 24 hours or belonging to a rotation in progress are never removed; if all are, the write is refused. A removed version is named in the record. A request token may be repeated only by its creator with the same value and labels; every other use gets the same answer, is recorded, and 10 in 10 minutes block the actor's tokens for that time.
An owner can require the order's first step of everybody (setting `sign_in`, off by default): only the identity provider, with the local accounts of the Owner role left as the emergency accounts, and a second factor that the signed answer proves or else the vault's own TOTP code.

Browser sessions: opaque 256-bit token in a __Host- cookie, Secure, HttpOnly, SameSite=Lax (the browser does not send it with the form post of the identity provider, so the SAML request has a cookie of its own: `__Host-sv-saml`, SameSite=None, Secure, HttpOnly, 10 min; its hash is part of the request state beside RelayState and InResponseTo, and an answer from another browser is refused before anything is opened). 15 min idle, 8 h absolute. CSRF token header on every write. Step-up (fresh sign-in or TOTP within 5 min) for reveal of critical secrets, policy, network, backup and break-glass changes. A SAML sign-in is fresh only if the identity provider asked the person after the request began, with a tolerance for its clock (setting, 60 s, at most 120 s); the measured clock difference goes to the log. A Microsoft sign-in through OpenID Connect is never a step-up: that needs the TOTP of the vault (docs/adr/0001-oidc-existing-app-registration.md). A step-up is good for the purpose it was made for: one for critical actions does not allow an enrolment, and the other way round. After a seal by hand no session from before is good again; only where the disk refused the mark for it and the whole machine starts again, they last until their own end.
Persons: an identity is its source and an id that never changes (OpenID Connect: tenant and object id; SAML: issuer and object id; directory: domain and objectGUID; local: account id). Names are for the screen only. Two identities are one person through a claim with the objectGUID, through a link that an administrator makes with step-up, or, for a Microsoft account and a directory account, only through a link that the person makes once with a full directory sign-in, password and TOTP; never by name. If the name at Microsoft is not the one in the directory, a second person, an administrator with a TOTP code, has to confirm this link (docs/adr/0001-oidc-existing-app-registration.md). "Never the requester" is decided per person: two accounts are different people only if both belong to the same directory or identity provider, themselves or through its claim. Everything else cannot be proved different and the approval is refused: different methods without a link, two break-glass accounts (one administrator can make both), and accounts that only a link by hand would tell apart. A link by hand proves "same", never "different". Removing a link closes the sessions and resets the second factor that was enrolled through it.
A second factor is blocked after 50 wrong codes in a row (setting) until an administrator resets it; a break-glass account is never blocked and never waits at this step, because somebody with its password could then keep the owner out: it asks for two codes from two time steps in a row instead, and does not say which one was wrong. Wrong passwords of a break-glass account count per address and never for the name alone, so a stranger who knows the name cannot make the owner wait at another address; 10 of them over all addresses raise an alert, and again each time the number has doubled. At most 4 password hashes run at the same time. 10 wrong codes in a row (setting) raise an alert, and the next sign-in tells the person how many wrong codes there were.
Who may change what somebody proves an identity with: only an owner makes an enrolment code for, links or unlinks an account that is, or could be, the account of an owner; that goes for all accounts of the same person. A group can be joined after the last sign-in, so the directory is asked at that moment, and its answer counts together with the groups of the last sign-in. Groups that nobody can tell count as every group that a grant names: those of a directory that gives no answer, and always those of a SAML account, because an identity provider answers only for somebody who is there. So as long as the owner role is granted to a SAML group, only an owner does this for SAML accounts.
Setting up first, then strict (docs/adr/0006-setting-up-first-then-strict.md): the vault is in its setup from the first start until its first owner finishes it, without a time limit. During the setup it holds nothing but the setup; every other route answers `setup_not_finished`. The setup code on the console is the guard: it can be used again and opens the enrolment of the owner's second factor, a new owner account, the clock, a restart of the machine and a new start of the setup. A password alone never sets up a second factor. The finish asks for the shares given back, a second factor, a restart and a sign-in after it, names the step that is missing, and ends the setup code for good. The vault counts as in its setup only when its record says so and it holds nothing else; every doubt means finished. A restored vault is finished.
After the setup: a new local account gets its enrolment code (24 hours) in the answer of its creation. The last owner who can sign in cannot be switched off, removed, limited in time or lose the role or the second factor; an owner of a directory or an identity provider does not count, because the vault cannot know that somebody there can still sign in. When the only owner lost password or phone, enough shares on the console give the emergency account of an owner a new password and an enrolment code; rights, accounts, machines, settings and secrets stay as they are.
Second factor again (step-up): revealing, changing, deleting and restoring a critical secret. Sealing asks for none: it takes access away and has to work in an emergency, and opening again needs the recovery shares. A machine has no second factor, so restoring over the AWS interface follows its grant alone, as every other write of a machine does.
Sign-in of machines: a rate for each address, and after 20 wrong tries from an address growing waits for that address, up to 60 seconds. They count for the address and never for the role, so nobody can keep an application out by its name; an address from which somebody signed in during the last 30 days does not wait, only the rate holds for it. This list is in memory: after a restart an application behind an address that also sends wrong tries can wait once.
Machines: renewing the credentials ends the tokens and temporary keys made with the old ones; temporary keys cannot make temporary keys. A repeated SigV4 signature is refused, except for reads inside the time window.

## 6. SAML rules
Assertion signature required, RSA-SHA256 or stronger or ECDSA; SHA-1 refused. Only the signed element is read (signature wrapping). DTD/entities refused. Check Destination, Audience, Recipient, InResponseTo (one use), NotBefore/NotOnOrAfter (skew 120 s), Issuer; assertion ids remembered until expiry. Several IdP certificates at once, for rollover, with a warning 60 days before expiry. Entra: use app roles or "groups assigned to the application" (over 150 groups Entra sends a Graph link instead, which this server cannot follow): detect that case and tell the user plainly.

## 7. LDAP rules
LDAPS or StartTLS only, chain checked against imported CAs, host name checked. Service account search, then bind as the user. Empty passwords refused before bind (unauthenticated bind). Filter input escaped. Nested groups through LDAP_MATCHING_RULE_IN_CHAIN. Disabled, locked and expired AD accounts refused. Several servers with failover, 5 s timeout. TOTP is enrolled in the vault: the first enrolment needs an admin-issued one-time code or a SAML session with a step-up made for the enrolment, so a stolen AD password alone cannot enrol.

## 8. Rotation
States: pending -> set -> tested -> finished, persisted before each step, so a crash resumes. The new value is stored as AWSPENDING before the target is touched. After "set" the new value is tested by a real login; only then it becomes AWSCURRENT and the old one AWSPREVIOUS. If the outcome of "set" is unknown, both values are tried and the one that works wins. A failed rotation never drops a value that may be live, and raises an alert.
Strategies: single user; two alternating users (no downtime).
Drivers v1: mssql (ALTER LOGIN, own or admin login; quoting with proven escaping since DDL takes no parameters), postgres, mysql, ad (unicodePwd over LDAPS), linux (SSH, host key pinned), webhook (HTTPS, HMAC signed). Generic trait for more.
Triggers: interval, window, manual, after reveal (check-in/check-out).
Several instances: a target may list more servers that hold the same account (replicas of an availability group). All are looked at first; the new value is set and tested on every one before it becomes AWSCURRENT. The state per instance is saved. If one fails, the changed ones are put back; what cannot be put back is a critical alert, and the next run brings all to one new value.
SQL Server principals: SQL logins and contained database users. sa and other sysadmin logins only with an explicit flag on the target.
Deny list: account names per installation (default empty) that every driver refuses in set() itself.
Pre-check before each rotation, read-only: reachable, encrypted, right present, account exists and is enabled, open sessions. Discovery, read-only: list the accounts of an instance to take them under management.
Trust in targets: own CA or pinned fingerprint (host key for SSH); no setting accepts any certificate. Options, rights and limits: docs/rotation.md.

Services: an administrator registers each system, prepares it with a guided script and passes a check and a trial rotation; only then may rotation be switched on for its credentials, and only for credentials that passed a real sign-in. Details: docs/services.md.

Readiness: the vault checks its environment first, recommends the fitting options with the reason and keeps checking. Details: docs/readiness.md.

## 9. Defence in depth
Kernel: nftables default drop, SYN cookies, per-source connection and new-connection limits, dynamic ban set with expiry, optional allow list of client subnets. v0.1.0 has one list for the vault and its administration; a different list of administration networks is refused (a separate list is not built yet).
TLS: handshake timeout 5 s, limited concurrent handshakes, total and per IP.
HTTP: header timeout 5 s, body 1 MiB (update upload is streamed separately), request timeout, HTTP/2 stream and reset limits, per-IP and per-identity token buckets; separate concurrency pools for UI, machine API and sign-in, so a flood of one leaves the others working. Overload answers 503 at once.
Sign-in: exponential delay per account and per IP, no permanent lock from outside (it would itself be a denial of service), identical answers and similar timing for unknown accounts.
Process: sr-vaultd runs unprivileged under systemd hardening (NoNewPrivileges, ProtectSystem=strict, SystemCallFilter, MemoryDenyWriteExecute, private tmp/devices); only sv-sysd is root, and takes typed commands on a unix socket after SO_PEERCRED.
Browser: CSP default-src 'none' with script-src 'self' 'wasm-unsafe-eval', no inline script, frame-ancestors 'none', HSTS, COOP/CORP, no-store on every API answer.
Limit stated to customers: a flood that fills the VM's network link must be stopped at the switch or firewall. No product is absolutely unattackable.

## 10. Network settings
IPv4 static or DHCP, IPv6 optional, DNS, gateway, VLAN id, NTP, host name. Set in the installer, on the console, or in the UI. A change from the UI is applied with commit-confirm: without confirmation from the new address within 120 s the old settings return. Written as systemd-networkd files by sv-sysd.

## 11. TLS certificate
At install: self-signed internal CA + server certificate with the host name and IP. Later: CSR for the company CA (AD CS), or PEM/PFX import. Or ACME (tls-alpn-01 on port 443): the vault orders and renews by itself. Hot reload. Changing IP or name reissues the internal certificate. Warnings at 60/30/7 days.

## 12. Backup and update
Backup: consistent snapshot, encrypted (streaming AES-256-GCM) with a key wrapped for the recovery shares; schedule to SMB-free targets: local download, SFTP. Restore on a fresh VM needs the shares that were valid at the time of the backup. A backup, export or verification ends when the vault is sealed, and after one hour. Update: signed bundle (Ed25519) uploaded in the UI, written to the idle slot, boots with automatic return to the old slot if health fails; downgrade refused unless an owner confirms on the console.

## 13. HTTP API (prefix /api/v1, JSON, errors `{code,message,request_id}`)
| Method and path | Purpose |
|---|---|
| GET /health, GET /status | Liveness; sealed / initialised / version |
| POST /init, POST /unseal, POST /seal | First setup (allowed once, with the setup code shown on the console), shares one at a time, seal |
| GET /setup/progress | What of the setup is done and what comes next |
| POST /setup/owner, /setup/clock, /setup/again, /setup/restart | During the setup, each with the setup code: the owner anew, the clock, start again from nothing (the old vault stays beside), restart of the machine |
| POST /setup/finish | The owner ends the setup, with a fresh second factor |
| GET /auth/methods; GET /auth/saml/start; POST /auth/saml/acs; GET /auth/saml/metadata | SAML |
| POST /auth/ldap; POST /auth/local; POST /auth/totp; POST /auth/totp/enrol; POST /auth/step-up; POST /auth/logout; GET /auth/me | Sign-in |
| POST /auth/machine | role_id + secret_id, or client certificate -> short token |
| GET/POST /secrets; GET/PUT/DELETE /secrets/{id} | Metadata list (q, folder, kind, cursor), create, edit, soft delete |
| POST /secrets/{id}/reveal | Body {fields, reason}; the only call returning values to people |
| GET /secrets/{id}/versions; POST /secrets/{id}/versions; POST /secrets/{id}/restore | Versions |
| GET /app/secrets/{name} | Machine read of the current value (ETag, If-None-Match) |
| GET/PUT /secrets/{id}/rotation; POST /secrets/{id}/rotate | Rotation |
| GET/POST /approvals; POST /approvals/{id}/decide | Second person |
| CRUD /grants, /machines, /services, /local-accounts | Administration |
| GET /audit; GET /audit/verify; POST /audit/export | Audit |
| GET /dashboard | Counters and warnings |
| GET/PUT /settings/{saml,ldap,syslog,session,network,ntp,firewall}; POST /settings/network/confirm; POST /settings/{saml,ldap,syslog}/test | Settings |
| GET /tls; GET, PUT /tls/address; GET, PUT, DELETE /tls/acme; POST /tls/csr; POST /tls/import | Certificate |
| POST /backup; GET /backups; POST /restore; POST /restore/reviewed | Backup |
| POST /update; GET /update | Update |
AWS endpoint: POST / with X-Amz-Target secretsmanager.{GetSecretValue, BatchGetSecretValue, DescribeSecret, ListSecrets, CreateSecret, PutSecretValue, UpdateSecret, DeleteSecret, RestoreSecret, RotateSecret, ListSecretVersionIds, GetRandomPassword}.

## 14. UI
Vietnamese by default, English switch. Light and dark. System font stack or a bundled font (no external request of any kind). WCAG 2.2 AA, keyboard first, Ctrl+K search. Values are masked, shown for 30 s, copied with clipboard clearing after 30 s where the browser allows. Screens: setup, unseal, sign-in, dashboard, secrets (folder tree + list + detail drawer), approvals, machines, services (guided registration, check, trial), "use in code" for every secret in ten languages, rotation, audit (filters, chain status), access, settings, system.

## 15. Not in v1 (say so to users)
High availability cluster, Oracle driver, gMSA/Windows service password push, HSM through PKCS#11, passkeys. A build with a FIPS 140-3 validated module: there is none, see [fips.md](fips.md).
