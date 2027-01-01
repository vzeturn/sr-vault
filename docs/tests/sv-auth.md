# Test cases: sv-auth

Written before the code. The container tests (LDAP, V9) and V1 are ignored in a normal run; their files say how to start them. "Refused" always means: no principal, no session, generic public answer, a reason code for the audit.

## SAML (tests/saml/, fixtures signed in the test by an own signer, not by samael)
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

## Password of a local account (sv-types/src/password.rs)
| # | Case | Expected |
|---|---|---|
| PW1 | 14 and more characters made of common words (also with signs for letters, Vietnamese ones, the product), rows of keys or numbers, one character, a part that repeats | refused as easy to guess |
| PW2 | A sentence of several words, random text, Vietnamese with accents | accepted |
| PW3 | An account that has such a password from before | still signs in; the rule is asked when a password is set |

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

## Throttle, tickets, sessions, TOTP, local accounts, machines (unit tests beside the code, flows in tests/signin/)
- Throttle: delay doubles and has a ceiling; account and IP apart; success clears; memory bounded under 1 000 000 names; IPv6 counted per /64; parallel guesses cannot pass together; a known good address is not slowed by strangers; a clock that is put right (hours back) keeps the ordinary wait and the failures, and never a wait of those hours (name, known address, address, starts of a sign-in through Microsoft or SAML).
- Ticket: one use, expires, 5 tries, purpose bound, two at once give one winner.
- Session: idle, absolute, unknown, CSRF, step-up window, revoke one and all of a user, token never in the store.
- TOTP: RFC 6238 vectors, +-1 step, same code twice, older step, two at once, enrolment needs a proof, enrolled user cannot enrol again.
- Local: Argon2id parameters of the SPEC, wrong password and unknown name cost one hash each, long input, name rules.
- Machine: wrong secret, unknown role, disabled, outside CIDR, IPv4-mapped address, certificate fingerprint, certificate out of date, delete removes every way in.
- Secrets have no Debug output; every error text is free of them.
- Setup (tests/signin/setting_up.rs): an enrolment that the server has proved needs the ticket of a password, once, and ends the factor and the sessions before; digits of another time tell the difference up to a day only to the ticket that has just been shown the secret, never for a factor in use, and open nothing (A); after the clock was set back the next digits work, the same digits never twice (A); an owner reset at the console raises an alert.

## After the independent review (each case fails on the code before it)
| # | Case | Expected | Test |
|---|---|---|---|
| R1 | Answer posted by another browser: no cookie, wrong cookie, for sign-in and step-up; the owner posts afterwards | refused; the owner still gets in | saml/browser.rs |
| R2 | Second tab with the cookie of the first; a cookie value this server cannot have made | both tabs work; replaced | saml/browser.rs |
| R3 | Step-up with an AuthnInstant 61 s before the request; 59 s before; sign-in with one from the morning | refused; accepted; session without step-up | saml/browser.rs |
| R4 | Step-up and factor of another identity with the same name (SAML and SAML, SAML and directory) | refused, own factor | saml/identity.rs, signin/main.rs |
| R5 | Name with the Kelvin sign, other non-ASCII letters: SAML name, principal name, typed name, machine | refused | saml/identity.rs, ldap, machine.rs |
| R6 | Subject is an e-mail address, unspecified or transient | refused; persistent accepted | saml/main.rs |
| R7 | GUID claim as text, in braces, as base64; two values, unreadable, nil, missing | one person; refused; no link | saml/identity.rs |
| R8 | Claim that disagrees with the stored link | refused until an administrator removes the link | saml/identity.rs |
| R9 | Link by hand: without step-up, on oneself, two accounts of one source, machine, twice, two at once | refused; one link | person.rs, signin/main.rs |
| R10 | Approval: same identity, linked, two of one directory or identity provider, different sources without a link, machine | same; same; different; not proved; not proved | person.rs |
| R11 | Wrong codes over days with new tickets and addresses | blocked after the limit, one alert; the right code too; reset and unblock help | totp/tests.rs, signin/main.rs |
| R12 | The same for a break-glass account | never blocked and no wait: two codes from two time steps in a row; one alert | totp/tests.rs |
| R13 | Wrong codes at the same time | every one is counted | totp/tests.rs |
| R14 | Break-glass account disabled, password changed, deleted, deleted and made again, between the factors | the ticket opens nothing; sessions end | signin/main.rs |
| R15 | Factor reset between the factors | the ticket opens nothing | signin/main.rs |
| R16 | Temporary key and token after renewal, switching off and on, removal of a certificate | refused | machine.rs |
| R17 | Temporary key or token used to make a longer one | refused, or not longer than the first | machine.rs |
| R18 | One directory account under many spellings | one count; same answer as a wrong password | signin/main.rs |
| R19 | Try while the person has to wait | the ticket loses no try | signin/main.rs |
| R20 | Undecided attempt after wrong ones, known and unknown address | the earlier failures still count | throttle.rs |
| R21 | Break-glass account made again under the old name | the old second factor is not used | signin/main.rs |
| R22 | Enrolment code from before a reset | refused | totp/tests.rs |
| R22a | Enrolment code typed in small letters, with spaces instead of lines; one letter wrong, only the first groups, nothing; used twice; a code given out by the version before | good once; refused; refused; good | signin/main.rs |
| R23 | Enrolment from a new SAML session without a step-up | refused; with one made for it, it works and an alert goes out | saml/flow.rs |
| R24 | Break-glass sign-in while strangers fill all hash places | waits and gets in; more than the line holds: "overloaded" | local.rs |
| R25 | Many SAML starts from one address, from one /64, while sessions step up | the limits are apart | saml/browser.rs |
| R26 | Debug output of every type that carries a secret | no secret in it | sv-types, saml/browser.rs |
| R27 | Same read twice in one second; same change twice; unknown action; class and target disagree | accepted; refused | sigv4/tests.rs |

## After the second review
| # | Case | Expected | Test |
|---|---|---|---|
| R28 | Approval between two break-glass accounts, two machines | not proved different, refused | person.rs, signin/codes_and_links.rs |
| R29 | An administrator links their own break-glass or SAML account to somebody else and approves with it | the link proves "same", never "different" | person.rs, signin/codes_and_links.rs |
| R30 | A thief with the break-glass password tries single codes and pairs every 5 s for 12 h; the owner comes from a known and from new addresses | the owner gets in every time, at the latest with two codes | signin/codes_and_links.rs |
| R31 | Two codes: right; first wrong; second wrong; swapped; not in a row; the same twice; used before; too old; first one step older than a single code may be; at the same time | one step in a row only, once, one winner; always the same answer | totp/tests.rs |
| R32 | Try that is never checked (two codes needed, factor blocked) | the ticket loses no try, the count does not grow | signin/codes_and_links.rs |
| R33 | One code for a slowed account, right and wrong | the same answer "two_codes_needed"; without the password nobody sees it | signin/codes_and_links.rs |
| R34 | 9 and 10 wrong codes in a row, then more; a good code between | one alert at 10; the next sign-in says how many there were, a step-up does not hide them | totp/tests.rs, signin/codes_and_links.rs |
| R35 | Enrolment after a normal step-up; critical action after a step-up for the enrolment | refused, both | session.rs, saml/flow.rs |
| R36 | Link removed: factor enrolled through it, factor enrolled by the directory account itself, enrolment under way, confirmation that arrives after the removal | gone; stays; ended; leaves no factor. Sessions closed | saml/identity.rs, signin/codes_and_links.rs |
| R37 | Step-up tolerance: default, 0, 120 s, 120 s + 1 ms, negative | 60 s; accepted; accepted; refused; refused | saml/browser.rs |
| R38 | Clock of the identity provider ahead or behind, sign-in accepted and step-up refused | the caller gets the measured difference | saml/browser.rs |
| R39 | A stranger who knows only the name of a break-glass account tries wrong passwords for 12 h from 3, 20 and 200 addresses; the owner comes every half hour from a new address | the owner gets in at the first try with one code; the address of the stranger waits, also for the owner; few hashes per address | signin/codes_and_links.rs, throttle.rs |
| R40 | 10 and more wrong passwords of a break-glass account over all addresses; a name that does not exist; a directory account; a day without one | alert at 10 and each time the number has doubled; none; none; the number starts again. The caller always gets the same answer | signin/codes_and_links.rs, throttle.rs |

## Microsoft sign-in with an existing app registration (ADR 0001)
Made-up issuer keys, fake clock. "Test" names the file in tests/oidc/, if nothing else is written.

| # | Case | Expected | Test |
|---|---|---|---|
| O1 | Tenant is `common`, `organizations`, a domain, nil; client id no GUID; redirect address without https, with another path, with a query | settings refused | flow.rs |
| O2 | Address of the start | tenant's own endpoint, code, S256, `openid profile`, nothing else; the verifier goes to no address | flow.rs |
| O3 | The page asks for the verifier: right cookie, no cookie, other browser, unknown state | given; refused | flow.rs |
| O4 | Good token | signed in, no step-up, the key is noted | token.rs |
| O5 | alg none, HS256 with the public key, RS384, PS256, `crit`; key inside the header | refused | token.rs |
| O6 | Claims or signature changed, signature of another key with a known key id, four parts, padding, 40 KB, no JSON, a claim twice | refused | token.rs |
| O7 | Other application, `aud` as a list, other tenant in `tid`, in `iss`, in both, issuer `common`, version 1.0, a claim missing | refused | token.rs |
| O8 | Expired, not yet valid, issued in the future, issued long before the request; Microsoft dates tokens back by 5 minutes | refused; accepted | token.rs |
| O9 | Nonce missing, of another request, token used a second time, second post with the same state, two posts at once | refused; one winner | token.rs |
| O10 | State of another browser, two states swapped, no cookie, request older than 10 minutes | refused; a wrong browser leaves the request to its owner | flow.rs |
| O11 | Same name and mail address with another `oid` | another person | flow.rs |
| O12 | Return path: `//host`, `/\\host`, `https:`, `/.//host`, control characters, too long, none | `/` instead | flow.rs |
| O13 | Error from Microsoft: consent missing, not assigned, declined, address not of the type single-page application, unknown code, text of a stranger | plain words of our own, the text of the address is never shown; request used up; needs the cookie | flow.rs |
| O14 | Starts and open requests are limited like those of SAML | refused with a waiting time | flow.rs |
| K1 | Key list: no JSON, empty, too long, no usable key, one key id with two keys; elliptic key, short key, other exponent, for encryption, of another tenant or another Microsoft cloud | refused; left out | keys.rs |
| K2 | Unknown, reported and removed key at a sign-in | refused, own public code, alert; many tries raise one alert | keys.rs |
| K3 | Setup: administrator without a code, with a code, ordinary user, a fingerprint that is in no list | refused; accepted with alert | keys.rs |
| K4 | New key reported by one administrator twice, by an ordinary user, by a machine, by two accounts of one person, by two break-glass accounts | not accepted | keys.rs |
| K5 | New key reported by two administrators, one of them an owner; by two of whom one rests on that key; reports a week apart; the first took it back | accepted; not accepted | keys.rs |
| K6 | Key no longer listed: one administrator, two, a list without usable keys | stays; removed; refused | keys.rs |
| K7 | One administrator removes a key: without a code, with | refused; gone at once, its sessions and tickets are closed, reports do not bring it back, a confirmation with TOTP does | keys.rs |
| K8 | Two reports, and a report and a removal, at the same moment | nothing is lost | keys.rs |
| K9 | Other client or tenant in the settings | no key of the old one counts | keys.rs |
| K10 | Report of an administrator who came through Microsoft, or with a step-up through SAML, without the TOTP of the vault; with a TOTP code of a while ago; confirmation with a step-up through SAML and no code | refused and not noted, not for a key and not against one; counts; refused | keys.rs, saml/flow.rs, session.rs |
| K11 | A reports a new key, then: loses the role, factor reset, account disabled, link removed, break-glass account disabled or deleted or with a new password, all of it; six days later B reports. The same with a key that is not listed any more | the word of A is gone; B alone brings nothing in and removes nothing; a third administrator does | keys_now.rs |
| K12 | Directory silent while B reports; silent for the reporter; B reported before; the directory answers again | not counted and not lost; counts at the next report. A key that is accepted already stays when A is withdrawn later | keys_now.rs |
| K13 | A is withdrawn in the middle of the report of A, or of the report of B | no report of A stays, nothing accepted through it | keys_now.rs |
| K14 | Accept or remove a key: right after the sign-in without a code, wrong code, the code of the sign-in again, many wrong codes one after the other, right code; ordinary user with a right code | refused, and slowed down like every guess, the key unchanged, the code of an ordinary user not used up; accepted; refused | keys_now.rs |
| K15 | Key removed through two reports | sessions, tickets, waiting links and reports that rest on it are over | keys_now.rs |
| K16 | Made-up key ids every few minutes beside a real new one; more ids than the table holds; one id many times | each id is told once in ten minutes; one alert for "too many ids"; the table stays small | keys_now.rs |
| K17 | List of keys and reading of a list by an ordinary user, a machine, without a session | refused | keys_now.rs |
| K18 | A change stands still after its first write, with the sessions and reports of the person still there: factor reset, signing key removed, break-glass account switched off or deleted; session ended before the report is written, or just after it | the report does not count and stays only while its author is an administrator with an open session; no key is accepted | half_way.rs |
| K19 | Every call about keys and waiting links by an ordinary directory account, a machine that the policy calls an administrator, and a SAML identity with the claim of a directory account, with a right code | refused: not an administrator | half_way.rs |
| K20 | (A) An administrator who is no owner accepts a key by hand: a reported one, one with the list, one that is accepted already; then removes one; a break-glass owner accepts while the directory is silent | refused as `not_owner`, the code not used up; removed; accepted | keys_owner.rs |
| K21 | (A) Two administrators, none an owner, report a new key, again and again; they report a list without a key | stays reported and is named as waiting for an owner; removed | keys_owner.rs |
| K22 | An administrator and an owner report, in both orders; two administrators and then an owner | accepted | keys_owner.rs |
| K23 | (A) The owner who reported first loses that role, every role, is withdrawn, is disabled; then an administrator reports. The other way round: becomes an owner after the report | not accepted; accepted | keys_owner.rs |
| P1 | First sign-in with a directory; link with password and code | no session, a ticket for the link; a session of the directory account, and later Microsoft sign-ins without a step-up | person.rs |
| P2 | Link with a wrong password, unknown name, disabled account, directory down, five wrong passwords | refused; a try that was not checked costs nothing | person.rs |
| P3 | Link to an account that another Microsoft account has; two at once; an identity that is linked already | refused; at most one | person.rs |
| P4 | Later sign-ins | groups as they are now in the directory, not those of before, not those of the token | person.rs |
| P5 | Linked, then: account disabled, gone, directory down, directory switched off, other directory | refused, no cached rights | person.rs |
| P6 | Link removed by an administrator | sessions closed, factor enrolled through it gone, one of the directory account itself stays, next sign-in asks for the link again | person.rs |
| P7 | No directory: own identity, app roles of the token | signed in without groups | person.rs |
| P8 | Critical action after a Microsoft sign-in; TOTP; a second Microsoft sign-in | refused; accepted; does not count | person.rs |
| P9 | Enrolment from a Microsoft session: without a code of an administrator, with it, account disabled meanwhile | refused; accepted; refused | person.rs |
| P10 | Approval: Microsoft account and its directory account; two linked people | same person; different people | person.rs |
| P11 | SAML and OIDC both switched on | neither signs in; keys can be prepared while OIDC is off | flow.rs |
| P12 | Link, sign-in, groups, disabled account against a real directory | as P1 to P5 | ldap_ad.rs |
| P13 | Link with the right password and: no factor, wrong code of an administrator, enrolment begun and not confirmed, wrong TOTP code | no link, no session, no alert; then with the right code both | person.rs |
| P14 | Between password and code: Microsoft sign-in switched off, its key removed, factor reset, another Microsoft account was faster | no link, no session | person.rs |
| P15 | An administrator links a Microsoft and a directory account by hand | refused in both orders; a break-glass account may be linked to the Microsoft account | person.rs |
| P16 | The same while the link is being made: factor reset, key removed, another Microsoft account linked | no session, and the new link is gone again | person.rs |
| P17 | Key removed while the directory answers; the directory answers about somebody else; key gone between password and code | no session, no link, no alert about a link | person.rs |
| P18 | Microsoft name and directory name: equal, other case, equal to the mail; other person; missing; not ASCII, look-alike letters, two "@", empty part, dot at the end; other suffix with and without a pair, a pair the other way round, two pairs in a chain, a pair for "x.example" and a name in "a.x.example"; a pair that is no pair of domains | links at once; everything else waits for an administrator; pairs do not chain; bad settings refused | names.rs, waiting.rs |
| P19 | Names differ: password and code are right; only the password | no link, session of the directory account, request with an end, alert, both names shown before the code; no request | waiting.rs |
| P20 | Confirm: ordinary user, the person, a break-glass account, without or with a wrong code, other pair, twice, two at once, after the end, after a newer request, right | refused; linked once, by the administrator, the person can come through Microsoft | waiting.rs |
| P21 | Before or during the confirmation: factor reset, account disabled, directory silent, key removed, Microsoft switched off, other Microsoft account linked meanwhile, administrator withdrawn | no link; a silent directory loses nothing | waiting.rs |
| P22 | Request refused by an administrator | gone, audit, the person can ask again | waiting.rs |
| P23 | Attacker with the token of another person and the own directory account; wrong account on a shared computer | no link, the other person does not work as somebody else | waiting.rs |
| P24 | Start with "use another account"; ordinary start | `prompt=select_account`; no prompt | flow.rs |
| P25 | Ticket for the link with no cookie, with the cookie of another browser; 9 minutes after the start | refused without a lost try; the cookie is renewed with the ticket | waiting.rs |
| P26 | Microsoft sign-in switched off, other client or tenant, also with the same key accepted there, back again | sessions through Microsoft are closed, others stay; a ticket from before opens nothing | person_ends.rs |
| P27 | Wrong codes in Microsoft sessions: five; right one in between; until the next one has to wait, and at that moment the directory sign-in; fifty over many sessions; then directory sign-in, unblock, reset | session ends at the fifth in a row; step-up through Microsoft closed; the directory sign-in never waits or closes; works again | person_ends.rs |
| P28 | Sign-in or link refused after the token was good; before that; link undone | identity for the audit; none; "unlinked" follows "linked" | person_ends.rs |
| P29 | The same for links: factor of the person gone, session refused just after the request was written, Microsoft account linked to the administrator while it waits | no link and no alert about one; no request stays; refused as the requester | half_way.rs |

## Lost records
A lasting record that is damaged or gone answers for its name and for the list of its group with an error,
never with "there is none". One lost record must refuse what needs it, and must not close the vault: a
break-glass account gets in with password and second factor, and an owner takes the record out.

| No. | Case | Expected | Test |
|---|---|---|---|
| L1 | Link of a break-glass account lost; its password alone, with a wrong and with a right code | gets in as itself with both factors, never with one | lost.rs |
| L2 | Link of a directory or Microsoft account lost, before the first factor and between the factors; taken out | refused as damaged; another way in of the person that does not need the link works | lost.rs |
| L3 | Second factor lost: password alone, code of an administrator, first enrolment, right code of the app; taken out | refused, never "not enrolled"; after that the enrolment with a new code of an administrator | lost.rs |
| L4 | A new link by hand, through a proof or by Microsoft while the list of links is not whole; the same link once more | refused, nothing is written; the one that is there stays | lost.rs |
| L5 | List of links lost between the check and the write of a link through Microsoft | the new link does not stay | lost.rs |
| L6 | Record of the signing keys lost: start of the service, sign-in through Microsoft, page of the keys, sign-in with a password | starts; Microsoft sign-in is off with its reason; damaged; works | lost.rs |
| L7 | Record of the signing keys lost while an account is withdrawn, its factor reset or its link removed | all of it is done, no session stays | lost.rs |
| L8 | Local account lost: right password, wrong password, other local account | refused with one hash like any other, no alert about a wrong password; the other one gets in | lost.rs |
| L9 | Another local account lost while an administrator accepts keys | works: only the own record counts | lost.rs |
| L10 | The author of a report cannot be looked up because a record is lost | the report does not count and is not thrown away | lost.rs |
| L11 | Lists of local accounts, machines, links and link requests with one lost record | damaged, never the rest as if it were whole | lost.rs |
| L12 | Machine deleted while an index or a key of another machine is lost | its own credentials are gone, the token is refused | lost.rs |
| L13 | Two persons with a lost link: may the one approve for the other | refused | lost.rs |

The same with a wrong bit in the file of a running server (crates/sv-server/tests/it/lost_auth.rs):

| No. | Case | Expected | Test |
|---|---|---|---|
| S1 | Second factor of a person lost: right password, wrong password, code of an administrator; then removed by an owner | damaged; refused as always; no code; then a new enrolment with a code | lost_auth.rs |
| S2 | A local account, a machine and a link lost: their pages, the first page; then removed by an owner | damaged, never the rest of the list; opens without the number and says why; as before | lost_auth.rs |
| S3 | Note about the last sign-in of a break-glass account lost | the core leaves a damaged row with an end out, so this is a first sign-in; if it ever gives the error, the sign-in goes on and nothing is written in its place | not reachable |

## Limits on the secret id of a machine (src/machine/tests.rs)
| No. | Case | Expected |
|---|---|---|
| M1 | New machine, no days given; days 0 written out; days above 3650 | ends after 90 days; no end; config error |
| M2 | Sign-in one millisecond before the end and at the end | in; refused `secret_expired` |
| M3 | Limit of 2: three sign-ins; 16 at once against a limit of 3 | third refused `secret_used_up`; exactly 3 get in |
| M4 | Wrong secret, wrong address, switched off, with a limit | refused, no use is counted |
| M5 | Stored record without the new fields (old data) | signs in as before, no end, no limit |
| M6 | New secret with an overlap of 1 hour | new and old get in until the hour ends, then only the new one; tokens go on |
| M7 | Overlap 0; overlap 25 h; a second new secret while the old one still works | old one and tokens end at once; config error; conflict and nothing changes, unless overlap 0 is asked, which ends every old one |
| M8 | Overlap longer than the life of the old secret; old secret already used up | ends with its own end date; stays used up |
| M9 | New secret while the machine is unknown; full new credentials or switching off during an overlap | refused; the old secret is dead |
| M10 | Days changed; other settings saved without days | end counted from the day the secret was made; unchanged |
| M11 | The access key after the end of the secret, after a new secret with overlap 0, after a new secret made in time | refused `secret_expired`; refused at once and until full new credentials; goes on until the end of the new secret |
| M12 | New secret asked by eight at once with an overlap | one is made, the others get a conflict; the first and the new one work |
| M13 | New secret with an overlap for a disabled machine | the old one and the access key end at once |
| M14 | Which stored records an older version must not open: end, limit, trust, overlap, ended access key, unreadable; none of them | yes; no |

## Token sign-in of a machine (src/machine/jwt_tests.rs)
| Case | Expected |
|---|---|
| J1 RS256, ES256 and EdDSA keys; machine given by id or name | Signs in like with a secret; no use of the secret is counted |
| J2 Other issuer, audience not exact, claim missing, of another kind or other value, look-alike beginning | Refused |
| J3 alg none or HMAC, alg not that of the key, "crit", unknown key id, other key, changed claims, key in the header | Refused |
| J4 exp, nbf, iat at 60 s of difference; life over 24 h; missing exp or iat | Accepted only inside the limits |
| J5 No token, too long, a claim twice, no key id | Refused |
| J6 Address outside the range, disabled, unknown machine | Refused |
| J7 Trust changed between the reading of the keys and the sign-in | Refused |
| J8 No claim rule on who runs, a beginning everybody has, no or two key sources, private or HMAC key, address not https, no usable CA | Not saved |
| J9 Trust changed or removed | Tokens given before end; absent in an edit means unchanged |
| J10 Record from before, without the field | No token sign-in |
| J11 Address outside the range, or disabled, before anything is read from the issuer | Refused with the trust not given out |
| J12 A beginning that names no owner or repository (`repository_owner:*`, `environment:*`, `repo:/*`), or a subject that names only a branch, an environment, a run or a commit, also in capitals or after a space; whole values and `repo:owner/*` | Not saved; saved |


## Only the identity provider, and a second factor that is seen

Tests: `tests/policy/`. The made-up providers sign real SAML responses and Microsoft tokens. (A) is an attack.

| # | Case | Expected |
|---|------|----------|
| SP1 | Nothing is set | password, SAML and Microsoft sign-in open a session as before; no second code after the provider |
| SP2 | (A) Passwords only for emergency accounts: a directory person, and a local account without the Owner role, with the right password | the same generic refusal as a wrong password; audit reason `password_sign_in_off`; no ticket |
| SP3 | The same with a local account that holds the Owner role | password and code, session as before |
| SP4 | (A) A ticket of a refused way, given out before the switch | the code opens nothing; the code of the app is not spent |
| SP5 | Switched on with open sessions | sessions of refused ways end; SSO sessions, the emergency account's and the one that switched it on stay; a kept one ends at the next switch-on |
| SP6 | Proof asked, SAML attribute holds `multipleauthn`, or the class is `https://refeds.org/profile/mfa` | session at once |
| SP7 | Proof asked, Microsoft `amr` holds `mfa`, or `acr` / `acrs` holds a value that the owner named | session at once |
| SP8 | (A) Proof missing, of another type, oversized, too many values, or the attribute or statement twice | no session; a ticket for the code of the vault's own app |
| SP9 | (A) A Microsoft claim that comes twice | the token is refused |
| SP10 | (A) Proof written into the unsigned part of a SAML response, or into a token that was changed after signing | no session |
| SP11 | No proof, not enrolled | the ticket needs the one-time code of an administrator, then a code of the new app, then the session |
| SP12 | (A) The ticket used a second time | refused |
| SP13 | (A) Wrong codes on one ticket | the ticket ends after five; the throttle counts |
| SP14 | (A) SAML switched off between the sign-in and the code | the ticket opens nothing |
| SP15 | (A) Only the provider: names differ at the link, with an enrolment and with a code | the link waits, no session opens, the app stays; names that agree open one |
| SP16 | (A) Only the provider: the right directory password, many times | throttled like a wrong one |
| SP17 | (A) Proved: step-up by the provider without proof; a session from before the switch | both purposes refused; the old session keeps no provider step-up, one from an app code stays |
