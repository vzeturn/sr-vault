# Readiness: check first, then recommend

The vault finds out what the environment allows, recommends the fitting options with the reason, and prepares the settings. The administrator confirms; nothing is switched on by itself. The same checks run in the installer, in the first setup, on the page "Readiness" and in the background, so a lost requirement is noticed before it hurts.

## Rules
1. Every check has a state: ok, warning, failed, not tested, not needed. "Not tested" is never shown as ok. Each result says what was tested, from where, when, what it means and how to repair it.
2. Two viewpoints that are never mixed: **the vault** and **this browser**. Microsoft sign-in needs the browser to reach Microsoft, not the vault. One browser speaks only for its own network: the result says so, and results of other administrators' browsers are added.
3. No scanning. The vault contacts only addresses that an administrator entered or that the DNS of the entered domain names, after a click that shows the addresses. The outbound rule is opened for exactly this check and closed again unless the option is chosen.
4. A check sends no password, unless it is the sign-in test the administrator started. No result contains a secret. Checks need the administrator role, are limited and audited.
5. A recommendation follows from fixed, tested rules (facts in, options out), never from a guess. The reason names the facts. Whoever chooses otherwise sees the consequence and can go on, except where security forbids it.

## Checks
| Area | From | What | Used for |
|---|---|---|---|
| Machine | installer, vault | CPU with AES, cores, memory, disk size and write delay, UEFI, Secure Boot, virtual TPM, hypervisor | minimum size, automatic unseal or key shares at each start, ARM or x86 |
| Network | installer, vault | link, address already in use, gateway, DNS forward and reverse, name of the vault, MTU | static address, name for the certificate |
| Time | vault | deviation against the domain controller (LDAPS only) and Microsoft; NTP servers not built | TOTP, tokens, audit |
| Microsoft | browser | sign-in address and keys reachable, tenant exists, clock difference, then a real test sign-in that proves client id, redirect address, consent and assignment | OIDC sign-in, automatic sign-in |
| Microsoft | vault, only on request | direct or through a proxy | fetching signing keys itself, or renewal through administrators |
| Directory | vault | domain controllers from DNS, LDAPS and StartTLS, certificate chain, service account, groups, nested groups, more than one controller | directory sign-in, rights from groups, failover |
| Certificate | vault, browser | name, chain, expiry, trusted by this browser | internal CA, own certificate, import |
| Log target | vault | TLS syslog reachable, test message accepted | outside copy of the audit log |
| Backup | vault | SFTP target reachable, writable, space, last restore test | schedule |
| Rotation services | vault | see docs/services.md | which passwords can be changed |
| People | vault | two administrators, two approvers, break-glass enrolled, the needed number of key shares entered back (who holds the others is not known to the vault) | second person, way back |

## Recommendations (examples of the rules)
| Facts | Recommendation |
|---|---|
| Browser reaches Microsoft, tenant found, test sign-in passed | Microsoft sign-in first, automatic; directory as the second way |
| Browser does not reach Microsoft | directory sign-in with TOTP first; Microsoft hidden, not half switched on |
| Microsoft works, vault may fetch keys | keys fetched by the vault |
| Microsoft works, vault may not | renewal by administrators; warning if there are fewer than two |
| No directory answers on LDAPS | how to give a domain controller a certificate; never plain LDAP |
| One domain controller only | works, with a warning about failover |
| TPM present | automatic unseal offered, with its risk; otherwise key shares, and how to add a virtual TPM |
| Clock more than 30 s off | repair time first; sign-in with TOTP and Microsoft is held back |
| No outside log target or no restore test | the vault runs, the page keeps the point open |

## Blocking and not blocking
Blocking for going live: machine below the minimum, no certificate for the name, time wrong, key shares not confirmed, no enrolled break-glass account, no way in for people besides it. Everything else is a warning with a consequence.

## Screens
- Setup: after the network step one page runs the checks side by side with live progress, then shows "Recommended for your environment": a few cards with the choice, the reason and "Use this". Failed points open to the repair, with a command to copy where there is one, and "Check again" for the one point.
- Later: page "Readiness" with the state per area, what changed since the last time, and a report to download without secrets. The dashboard shows only what needs action.
- Before a setting is saved, its check runs first; the result is shown beside the button.
- Installer: the same rules for machine and network in the text screens.

## In the background
Local and already configured targets: every 15 minutes with a random offset. Certificates: daily. An alert comes after two failures in a row and once when it is well again. A failed check never switches a way in off by itself.

## HTTP
| Method and path | Purpose |
|---|---|
| GET /readiness | Last results and recommendations |
| POST /readiness/run | Run all or some checks; progress by GET /readiness/runs/{id} |
| POST /readiness/browser | Results of the browser, marked as such and never used for a security decision |
| POST /readiness/apply | Fill in the settings of one recommendation; saving follows the usual rules for changes |

## Test cases
Every rule with its facts, each fact also as "not tested"; contradicting browser results; browser result that lies; a target that answers slowly, never, with a huge answer or a wrong certificate; an address inside the vault itself, link-local or metadata addresses as a target; ordinary user starts a check; two runs at once; outbound rule closed after an aborted check; results without secrets; state change alert only once.

## Not built yet
- Checks in the installer's text screens.
- Machine and network checks of the installer (CPU, disk, gateway, address in use, MTU) and NTP servers: the running vault has no source for them, so they stay "not tested". The same holds for free space on the backup target.
- Alerts (after two failures, once when well again), the list of changes since the last time, and a check before a setting is saved.

## As built
- In the background: local and configured targets every 15 to 20 minutes. The vault never asks Microsoft by itself (D2), only in a run in which a person allowed the address; certificate and machine run with the others, not only daily. The record of such a run is written when it has an address the last record did not name, and once a day.
- Copies outside, restore drill, rotation services and people are read from the vault's own state when the page is read; nothing is asked a second time. Approvers are counted over the whole vault, and a grant to a group counts as one.
- The way out is added to the machine's list for the time of one check. Sealing waits for no check: the ways of checks close right after the vault has sealed, and the start of the server sends the list again, which covers a killed vault. A check looks up no names in its turn; it uses the ones already known.
- Domain controllers found only over SRV records are counted and never contacted; only configured servers are. One run takes all configured directory servers (at most 10).
- Time: without an LDAPS server in an enabled directory and without Microsoft reachable by the vault itself, the clock cannot be compared. The page says "not tested" with what to do; this does not block going live.
- Service account: the result of the last connection test of the directory settings, as long as the saved settings are the tested ones.
- A proof of a Microsoft test sign-in counts for 24 hours and only while Microsoft is switched on.
