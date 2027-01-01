# Services, checked credentials and code for every secret

## 1. Services
A service is a system whose passwords the vault may change: SQL Server, PostgreSQL, MySQL, Active Directory, Linux over SSH, own service (webhook). Only administrators register one. Everybody else picks from the registered ones, so nobody can make the vault connect to an address of their choice.

What runs today: SQL Server, PostgreSQL, MySQL, MariaDB, Active Directory and local accounts of Linux servers over SSH, each changed by a separate admin account (versions and proof in `docs/rotation.md`; Active Directory ran against Samba only, not against Windows Server). For Linux the vault sends the new password to `chpasswd` on standard input over SSH, not a `chpasswd -e` script; register one service per server. The other kinds, and an account that changes its own password, have not run against a real server and cannot be chosen. For PostgreSQL the form shows the statements for the rotation and the trial account; the vault sends a SCRAM verifier, never the password. For Active Directory it shows PowerShell and `dsacls` commands that make the two accounts and delegate "Reset password" on one organizational unit (no undo script); LDAPS on port 636, and the vault never changes its own rotation account there. For MySQL and MariaDB the form shows the statements for the rotation and the trial account; port 3306, TLS required, an account is written as `user` or `user@host`. The vault sends MariaDB the hash only; MySQL takes the password and hides it in its logs. Ran against MySQL 8.0 and 8.4 and MariaDB 10.11 and 11.4 in containers; the recipe is in `docs/rotation.md`.

States: `draft` -> `reachable` -> `prepared` -> `ready`; `needs_check` after a change. The server holds and enforces the state, not only the UI. **Rotation can be switched on only for a service that is `ready`.**

| Step | What happens | Leads to |
|---|---|---|
| 1 Type and address | Type, version, one or several instances, port or named instance, how passwords are changed (each account its own, or a rotation account) | draft |
| 2 Trust and network | The vault opens the outbound rule for exactly this address and port, connects, shows the certificate or host key with its fingerprint; the administrator confirms it or gives a CA | reachable |
| 3 Prepare the server | A guide for this type, version and way, with a script to copy or download, an explanation of every right it gives, and a script that undoes it | |
| 4 Check | A read-only checklist per instance: version, encryption, sign-in mode, rights, policy, clock. Every red line says what is wrong and gives the command that repairs it | prepared |
| 5 Trial | A real rotation of the trial account on every instance: sign in, change, sign in with the new password, the old one is refused, change again. The result is kept as a report with time, version and duration per instance | ready |

- The prepare script makes two accounts: the rotation account with the smallest rights (left out when each account changes its own password) and a trial account with no rights at all. The trial never touches an account in use.
- **No script contains a password.** The vault generates it and writes only a verifier into the script where the system takes one: SQL Server `PASSWORD = 0x... HASHED`, PostgreSQL SCRAM verifier, MySQL `IDENTIFIED WITH caching_sha2_password AS`, Linux a public key and `chpasswd -e`. Active Directory has no such way: the PowerShell script asks for the password. After a passed trial the vault rotates its own rotation account at once.
- SQL Server guide: 2016, 2017, 2019, 2022, 2025; Windows and Linux; TCP enabled, fixed port or named instance, mixed sign-in mode, firewall rule, certificate and encryption, single server or availability group, sysadmin accounts only with an explicit choice. State which versions the project itself tests; for the others the trial on that server is the proof.
- `ready` becomes `needs_check` when the address, the instances, the certificate or host key, the rotation account or the major version changes. Then no password is changed until the check and trial pass again, and an alert says how many credentials wait. Storing and reading secrets goes on.
- Audit: every step, script download, trial and state change.

## 2. Credentials
1. Choose a service, or "store only" (no service, no rotation).
2. Enter account, current password and the options of the type (database, connection string form).
3. "Check": one real sign-in per instance with exactly these values, then read-only facts: exists, enabled, locked, privileged, open sessions, several MySQL hosts, already held by another secret, on the deny list.
4. Valid: saved as checked with the time, and rotation is offered as a switch, **off by default**. Not valid: the reason in plain words; the secret can still be saved as "not checked", without rotation.
5. Switching rotation on: single user or alternating users, interval, window, and a warning when sessions are open. The next time is shown. "Rotate now" is separate.

- An existing secret is attached to a service the same way, with its stored value; nobody types it again.
- The check needs the capability write on the folder, is audited and limited: one sign-in per click and instance, at most 3 failed checks per account in 15 minutes over all users, so that it neither guesses passwords nor locks the account.
- The value under check is never logged or returned.

## 3. Use in code
Every secret has a tab "Use in code".
- Languages: C# (.NET 8+), C# (.NET Framework 4.8), Java, Python, TypeScript/Node, Go, PHP, Rust, PowerShell, Bash. Two ways where a maintained SDK exists: AWS SDK with the address of the vault, and REST. Where there is none, REST only.
- The sample fits the secret: a database account opens a connection with the usual driver of the language; a connection string is used as it is; an API key goes into a header; a certificate or SSH key is loaded from memory; other types return the fields by name.
- Samples for a secret under rotation keep the value for a short time only and read it again once after a refused sign-in, so that a rotation needs no restart.
- No sample contains a value, key or token. Names are escaped per language. The trust in the certificate of the vault is explained, never switched off.
- Beside the code: which applications may read the secret, a button to give one access, and per application the time of the last read and whether it has read the newest version. After a rotation this shows who still uses the old one.
- Look: language tabs with the last choice remembered, syntax colours in both themes, line numbers, copy and download, install command, keyboard use, readable at 390 px.
- **Every sample runs in CI** against a test server, in a container of its language, before and after a rotation.

## 4. HTTP
| Method and path | Purpose |
|---|---|
| GET/POST /services; GET/PUT/DELETE /services/{id} | Services; delete is refused while credentials use it |
| POST /services/{id}/probe; POST /services/{id}/trust | Read and confirm the certificate or host key |
| GET /services/{id}/guide | Steps, scripts, undo script |
| POST /services/{id}/check; POST /services/{id}/trial; GET /services/{id}/reports | Checklist, trial, history |
| POST /credentials/check | Check values before saving; answers a one-time ticket |
| POST /secrets with ticket; POST /secrets/{id}/service | Save as checked; attach an existing secret |
| GET/PUT /secrets/{id}/rotation; POST /secrets/{id}/rotate | As before; PUT is refused unless the service is ready and the credential checked. POST goes on with a run that failed; `{"repair": true}` (administrator) sets a new password |
| GET /secrets/{id}/consumers | Applications with access, last read, version read |

/rotation-targets is replaced by /services.

## 5. Test cases
Rotation refused for each state other than ready, also by direct API call and through the AWS endpoint (RotateSecret); trial stopped after each step and resumed; certificate changed after ready; a second instance added after ready; script contains no password; undo script leaves nothing behind; a ticket used twice, by another user, for other values or after its time; check limit across users; non-administrator registers or probes an address; account already held by another secret; deny list; hostile account and secret names in every script and sample language; consumer has the old, new and no version.
