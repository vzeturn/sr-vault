# What was tried for 0.2701.12

On 1 and 2 January 2027, with made-up data on throw-away machines. The vault ran as a release build on one computer, its directory (Samba) and its servers in containers. Two browsers: Chrome and Firefox. 0.2701.12 adds the check of the environment, the network in the browser and the warnings to the log server; the results of 0.2701.10 and 0.2701.11 stand for the rest.

## Results

| Part | What was done | Result |
|---|---|---|
| Every page | Opened as owner, administrator, auditor, approver and as a person without a role, light and dark, Vietnamese and English, 1440 and 390 px wide; each button pressed once | 2 x 336 views and about 290 buttons: no crash, no error of the page, nothing wider than the window. A page that is not for a role says so |
| Seal and start | Start sealed, unseal on the page with as many shares as are needed, seal on the page | Works. Found here and repaired: a session from before the seal was good again after the vault was opened |
| Sign-in | Local account with TOTP; directory account with the first enrolment; sign-out ends the session | Works |
| Directory, on the ISO | Samba as the directory, over LDAPS, in a virtual machine: right password and code; wrong password; wrong code; an account that the directory locked, and one that it switched off | The first is let in; the others get the same answer, and the audit has the reason |
| Secret | Create, show, hide, copy, change, label, use an older version, rules for machines, who has rights as CSV, remove, take back | Works |
| Secret with approval | One person asks, another approves, the first one reads | Works |
| Two local accounts as the two people | Refused: they prove nothing about two people | As designed |
| Right for a limited time | A person asks for a folder, another approves, the folder opens | Works |
| Accounts and rights | Add, switch off, remove; rights and roles for a person and for a directory group | Works |
| Machines | Add, keys shown once, switch off, change | Works |
| Settings | Change, wrong value, put back, directory with its connection test | Works |
| Second person for settings | Refused while two people cannot be proven; then the change waits, another person approves or refuses it; a change that is out of date is refused | Works |
| Backup | Now, download, list | Works |
| Copies outside | Against OpenSSH: host key, write, read back, wrong key, broken transfer | 11 of 11 cases |
| Console | Each of the 13 commands of the menu, once, on the ISO in a virtual machine (docs/tests/xtask.md): refresh, unseal, network, clients, password, restart, power off, update, older version, version before, unlock with the recovery key, new password for the owner, new owner | Works. Found here and repaired in 0.2701.11: an update file that was refused was answered with "OK, restart" |
| Network in the browser | The server with a stand-in for the machine: rights, second factor, wrong values, two changes at once, a late or false confirmation, a machine that does not answer (docs/tests/sv-server.md, NW1 to NW15) | Works |
| Warnings with nobody signed in | A certificate near its end, a log server over TLS, no session | One record a day reaches the log server |
| Check of the environment | docs/tests/sv-readiness.md, with stand-ins and with a directory, a log server and SFTP servers in containers; on the ISO in a virtual machine, with a directory and a log server in its network | What was not checked is never shown as good. Found here and repaired: on the installed machine the service was not allowed to ask for its own addresses, so every check of a server was refused; and the vault asked Microsoft once a day by itself. No real Microsoft tenant was asked |
| Power cut | The virtual machine is killed five times while three programs write secrets, and once while another version is written to the disk | All 1,163 secrets that the vault had acknowledged are there with their values, the audit chain is whole; the version of before starts |
| New machine | The backup goes into a new, empty virtual machine with another TPM | The same secrets, program, owner and settings. A wrong setup code and a file without its end are refused |
| AWS clients | docs/aws-parity.md | See there |
| Rotation | docs/rotation.md | See there |

## Security check

Against the running vault, over HTTPS:

| Check | Result |
|---|---|
| Each of the 165 routes that are not open, as nobody, five roles and a machine; each change also without the CSRF token | 1,376 calls, each answered as docs/tests/rights.md says |
| Security headers on page and API; no CORS; TLS 1.0 and 1.1 | Present; none; refused |
| Cookie flags, CSRF token, session after sign-out | Right; needed; dead |
| A secret of another folder, guessed or listed | 404, not in the list |
| Names with path, quote, null and script characters; path traversal; very deep JSON; a body of 30 MB | Refused |
| Script text in name fields and values | Shown as text |
| A TOTP code used twice; guessing of passwords | Refused; slowed down from the 5th try |
| Secret values in the data file, the log and the temporary folder | None found |

## Numbers

A small desktop computer (Apple M4), release build, the core without HTTP. Every change is on the disk before the answer.

| | 1,000 secrets: median / 99 % / longest | 10,000 secrets: median / 99 % / longest |
|---|---|---|
| Create | 4.1 / 9.7 / 19 ms | 5.9 / 17 / 134 ms |
| Read a value by name | 4.0 / 7.0 / 15 ms | 5.4 / 23 / 101 ms |
| First 100 of the list | 0.09 / 0.19 / 0.34 ms | 0.11 / 0.21 / 0.51 ms |
| Search with many hits | 0.14 / 0.36 / 0.69 ms | 1.3 / 2.8 / 7.9 ms |
| Search without a hit | 0.12 / 0.12 / 0.12 ms | 1.5 / 3.3 / 3.4 ms |
| Backup | 12 ms, 2.7 MiB | 23 ms, 16.7 MiB |
| Database file | 4.3 MiB | 34 MiB |
| Open and unseal | 23 ms | 83 ms |

Again with `cargo run --release -p sv-core --example many_secrets -- DIR 1000 10000`. Another disk gives other numbers.

## Not tried
- A disk that loses what it has in its own cache when the power goes.
- VMware ESXi, Hyper-V, Proxmox and real hardware; a real Microsoft Entra tenant; a real Windows domain controller (Samba stood in for it).
- More than 10,000 secrets; many people at the same time; a run over days.
- Sign-in through SAML and Microsoft in these browsers: the pages of the settings were opened, the sign-in itself ran only in the tests against stand-in providers.
- Safari and telephones (only the narrow width in the two browsers).
- A penetration test by somebody from outside. These checks were made by the makers.
