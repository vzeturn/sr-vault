# Test cases: sv-readiness

Written before the code. R and B run everywhere, also without the feature `checks`. H uses made-up servers on this machine and a wire that maps made-up addresses to them, so the address rules stay fully on. C uses real servers in containers and needs Linux; `crates/sv-readiness/tests/containers.rs` says how to start it.

## Rules and results (tests/rules.rs, tests/watch.rs, tests/texts.rs)
| # | Case | Expected |
|---|---|---|
| R1 | No fact at all | every check "not tested", nothing ok, no setting recommended, every blocking point open |
| R2 | Every row of the table in docs/readiness.md with its facts | the named recommendation |
| R3 | Every combination of the facts behind sign-in, keys, directory, unseal and time, each also "not tested" and contradicting | exactly one answer per topic, no panic, Microsoft automatic only when page, tenant, test and time are all proved |
| R4 | One fact of a good environment missing, for each fact | no result ok for it; the blocking points it belongs to open again |
| R5 | Time servers: all wrong, one of three wrong, one of two wrong, none answers, only the controller answers, extreme numbers | wrong, right, disagree, not tested, from the controller, no overflow |
| R6 | Directory: untrusted CA, wrong name, nothing on LDAPS, StartTLS only, one controller, two controllers of which one answers, account refused | repair named; never plain LDAP, no "choose otherwise" |
| R7 | Fact older than its limit, from the future, of a source that cannot know it, fact of another check | "not tested", with the reason |
| R8 | Order of the observations changed; an old and a new one for one point | same answer; the newer one counts |
| R9 | StartTLS closed on a server that answers on LDAPS | not needed; on another server failed |
| R10 | Alert: failure once, twice, three times, well, well; "not tested" in between; two results of one target in one run; saved and loaded | one alert after the second failure, one when well, none else |
| R11 | Changes between two runs: point added, gone, changed, same | only the first three |
| R12 | Next run | 15 minutes to 20 minutes, or a day to a day and an hour |
| R13 | Texts: every key that code can give out exists in both languages with the same placeholders; no key twice; no text unused; every placeholder is filled by the result that uses it | |
| R14 | Hostile values in texts and commands | commands keep only plain names; a value with braces is not read again |

## Browser (tests/browser.rs)
| # | Case | Expected |
|---|---|---|
| B1 | Report claims the test sign-in passed, claims a source, a state or a text, unknown fields | refused when it is read |
| B2 | Any report on top of any facts | blocking points and the time decision do not change |
| B3 | Two administrators: one reaches Microsoft, one does not | Microsoft offered, not automatic; both results are shown apart |
| B4 | A browser reports a failure after the vault proved a sign-in | the proof stands |
| B5 | Number of keys and clock beyond all sense | limited or dropped |

## Safe targets and runs (tests/targets.rs, tests/runs.rs)
| # | Case | Expected |
|---|---|---|
| T1 | Loopback, unspecified, link-local, metadata addresses, multicast, broadcast, reserved, own addresses; each also as IPv4 in IPv6 (mapped, compatible, NAT64, 6to4) | refused before anything is opened or sent |
| T2 | A name that resolves to such an address; to a good and a bad one; to nothing | refused; only the good one is used; "name not found" |
| T3 | The name resolves to another address after the plan was shown | only the shown address is contacted |
| T4 | Odd spellings: 127.1, 0x7f.1, 2130706433, localhost, trailing dot, spaces, user@host, line break, very long | refused |
| T5 | Own addresses cannot be read | everything refused |
| T6 | Ordinary user, auditor, operator; administrator; background | refused; allowed; allowed |
| T7 | Two runs at once; a plan used after its time | the second is refused; refused |
| T8 | Too many plans of people in a short time; too many targets | refused |
| T9 | The rule is opened for exactly the shown address and port, closed after success, failure, time-out, panic, cancel, drop of the run, and when opening itself fails or hangs | every rule closed |
| T10 | Closing fails twice | tried again; a rule that stays open is reported |
| T11 | Many targets | at most four at once |
| T12 | A step without a limit of its own never ends: the network hands out no socket; the disk does not answer | time-out after 30 seconds, not earlier; the rule is closed, the place is free again |

## Hostile servers (tests/hostile.rs, tests/hostile_ssh.rs, tests/local.rs)
| # | Case | Expected |
|---|---|---|
| H1 | Every kind of check against a server that accepts and says nothing | time-out within the limit |
| H2 | ... that sends one byte per second | time-out within the limit |
| H3 | ... that sends without end | "too much data" or "not the protocol", memory bounded |
| H4 | ... that closes at once, or answers with noise | closed or "not the protocol" |
| H5 | TLS: other CA, wrong name, expired, not yet valid, no CA given, CA text that is no certificate | the right fault; fingerprint shown; nothing sent after the handshake |
| H6 | LDAP: StartTLS refused; plain text after the StartTLS answer; deep nesting; length of 4 GB; no rootDSE | fault, no crash |
| H7 | NTP: answer from another address, wrong origin time, not synchronised, kiss of death, short packet, one hour off | fault or offset; forged answers are never used |
| H8 | Syslog server that closes after the message | not accepted |
| H9 | Microsoft: no keys, HTML, 400, redirect, body without end; proxy refuses, wants a sign-in, answers with a flood | the right fault; redirect is not followed; no password is sent |
| H10 | SSH: unknown host key, other host key, key refused | no user name sent before the key is confirmed |
| H11 | All results of these runs as text | no key, no password, no text of the other side except the certificate, cleaned |
| H12 | Certificate with control characters and very long names | cleaned and cut |
| H13 | Own certificate: right, wrong name, expired, chain missing, self-signed, not a certificate | state per point |
| H14 | Machine and network facts from made-up /proc and /sys trees, also empty and broken | right values, or "not tested" |

## Real servers (tests/containers.rs)
| # | Case | Expected |
|---|---|---|
| C1 | Samba domain controller: SRV records, LDAPS, StartTLS, right CA, no CA, clock | controllers 1, both ok, offset near 0; "not trusted" without CA |
| C2 | Chrony as time server | offset near 0 |
| C3 | rsyslog with TLS | the message with the shown id is in its file |
| C4 | OpenSSH with SFTP only | write, read back and remove; no file left; space; folder without rights; folder missing; key refused |
| C5 | Machine facts and neighbours in a Linux container | values; address of a running container is taken, a free one is free; about a minute after a container stopped, its address is free |

## In the server (crates/sv-server/tests/it/readiness.rs)
| # | Case | Expected |
|---|---|---|
| S1 | Before any run | nothing of the surroundings passed; a look contacts nothing |
| S2 | Targets in the request that are not configured; none given | nothing of them contacted; only what is configured |
| S3 | A setting changed after a run; restart | the old result of that area is gone; results of unchanged settings stay |
| S4 | Two runs at once; a run that has not ended; unknown run; unknown check; empty list of checks | 409; passes nothing; 404; 400; all checks |
| S5 | Run twice | one result per check and target, the newer one |
| S6 | Ordinary user, auditor, no session | 403; may read, not run or apply; 401 |
| S7 | Way out (firewall): during a run, after it, machine that refuses | only the planned address; gone after the run; the check is not passed |
| S8 | Way out that is never closed (vault killed, sealed) | gone by itself after its time, or at the first turn after a restart |
| S9 | Outside copies: not set up, switched off, never copied, last copy well, copy older than 3 days, last copy failed, another target | not tested, not tested, not tested, ok, not tested, failed, not tested |
| S10 | Restore drill: never, passed, passed too long ago, newest one failed | warning, ok, warning, failed |
| S11 | Rotation services: none, ready, changed after the check, needs a check, draft | not needed, ok, warning, warning, counted as prepared |
| S12 | Approvers: owner alone; with a second person who may manage a folder; a machine; an expired grant | few; ok; not counted; not counted |
| S13 | Background: sealed; first time; again within 15 minutes; after 20; Microsoft configured, three days long | nothing; configured targets only; nothing; again; never asked, only in a run in which a person allowed it |
| S14 | Record of background runs | one when the addresses change and one a day, not one every 15 minutes |
| S15 | Stored results damaged or unreadable | counts as nothing checked |
| S16 | Directory password, outside password, answers of other servers | in no answer, stored result or record |
| S18 | No break-glass account; one that is disabled, without the role, without TOTP or never signed in; disabled people as managers or approvers | not counted |
| S19 | Microsoft test sign-in proven, then Microsoft switched off; a proof older than 24 hours | no way in; no longer shown as passed |
| S20 | Directory test: none, passed, failed, then settings changed | service account not tested, ok, failed, not tested |
| S21 | No time source that this version can use | time "not tested" as a warning, does not block; a failed or not yet made check still does |
| S22 | Ten directory servers configured | the run takes them all |
| S23 | The machine's network (name service) changes between two runs | the second run sees the new one |
| S24 | A check's turn on the way-out list with a saved name not yet looked up | nothing looked up |
| S25 | Vault sealed during a check; server started again after a kill | the way of the check is closed right after sealing; the list is sent at start |
| S26 | A saved address that cannot be opened beside a good one | only the check of the bad one fails |
| S27 | SRV records name hosts that are not configured | counted, not contacted |
| S28 | "Check again" on a line that names no configured address | the list of addresses is shown first |
| S29 | The machine hangs or refuses the list while the vault seals | sealed at once; the way of the check closes when the machine answers again |
| S30 | The server starts open, its list of services is damaged | no list is sent, the saved ways stay; sealed: an empty list |
| S31 | The server stops during a run | the run ends, its ways close, the results of before stay; the next start opens the vault file at once (auto_unseal.rs) |
| S17 | On the appliance without internet (xtask vm-test, group CONSOLE), no address allowed | TPM, UEFI and Secure Boot good; Microsoft, directory, log server and MTU never good |
| S32 | On the appliance, directory and log server configured and allowed (xtask vm-test, group next) | both are reached and good: the service may ask for its own addresses, and the machine opens the ways |

## In the browser (crates/sv-ui)
| # | Case | Expected |
|---|---|---|
| U1 | Calls of the page against the routes of the server | every call has its route |
| U2 | Part switched on | menu, page, dashboard line, and the way to the page after the setup |
