# Test cases: sv-server

Written before the code. "Refused" always means: a fixed code and sentence, no value, no name, and a record or a counted
refusal in the audit chain. The tests talk to a server in the same process over real TLS connections
(crates/sv-server/tests/it); small parts have unit tests next to the code.

## Start and life cycle (foundation.rs, setup.rs, tls.rs, config.rs)
- F1 First start: CA and certificate are made, setup code exists, health works, status says "not set up", placeholder page.
- F2 Second start: same CA and certificate. New name: new certificate of the same CA.
- F2a First start with a clock that was two days ahead, then a start with the right time: the self-made certificate and its CA are
  dated anew, with the same key and name of the CA. Not in the running server. A stop between the two files: the next start does the rest.
  A certificate that was brought in stays, also when it is not valid yet.
- F3 Key file readable for others, broken configuration, limit of 0: no start.
- F4 Setup: wrong or empty code, bad share numbers, weak password, name in the password, TPM asked for but missing: refused, and
  nothing is left over that stops the next try.
- F5 Setup twice, two setups at once: one vault, the last one; the shares of the others are worth nothing.
- F6 Until enough shares came back no secret can be stored, the setup code stays and the setup may be repeated: after a lost
  answer, a crash half way or a restart. Then the code is gone and the setup is closed. Shares that open the vault after a
  restart are confirmed by that. The server never deletes a vault file.
- F7 After a restart the vault is sealed; bad, repeated and cut shares are refused; enough shares open it.
- F8 New certificate at run time; one without its key, with a foreign key or rubbish changes nothing.
- F9 Every answer, also a refusal, has the safety headers, no-store and an id made by the server, not by the caller.
- F10 Files only by exact name: no way out of the folder.
- F11 X-Forwarded-For counts only from a configured proxy and only its last unknown address.

## Connections (connections.rs, activity.rs, limits.rs)
- C1 Headers sent byte by byte: cut off after the header limit, also when bytes keep coming.
- C2 Body sent slowly: 408, and it holds no place of the pool meanwhile.
- C3 Idle connections up to the cap: the next one is refused, all are closed in time, no place is lost.
- C4 TCP connection without a handshake: closed, limited per address.
- C5 Too many connections or requests: refused at once with Retry-After, never queued.
- C6 HTTP/2 rapid reset: connection closed, address waits, then may come back.
- C7 200 requests at once on one connection: 200 or 503, no waiting.
- C8 Stop of the server: running requests end, idle connections are closed.
- C9 The listener for client certificates serves only application calls.
- C10 Invented addresses do not grow the tables of the limits; a flood of refusals becomes few audit records.
- C12 Strangers hold every connection, handshake, place, body and all memory for bodies: each of them alone keeps an unknown
  address out, and all together do not keep out a person who signed in from the same address before.
- C13 Guesses from a new address each time, and tables of the rates full of such addresses: a known address still signs in,
  an unknown one is refused.
- C11 Body too large, by length or while it arrives: 413. Wrong Content-Type: 415.

## Every route of the table (table.rs)
- T1 Every route has a sample call; the walk fails for a new route without one.
- T2 Without a session: 401, unless the table gives a reason. With a token of the other kind: 401.
- T3 With a session but without, or with a wrong, CSRF token: every change is refused and recorded.
- T4 With every role that the table does not name: 403 and recorded.
- T5 Without a fresh second factor where the table asks for one: step_up_required.
- T6 Sealed: 503 for all but the calls that work while sealed. Not set up: 503.
- T7 Every success leaves the audit record that the table promises, with the request id of the answer.
- T8 Storage fails: no route answers with a value and no change is reported as done.
- T9 Planted values (secrets, passwords, codes, shares, tokens, cookies) are in no log line at the most talkative level and in no
  answer except the one that has to show them.

## Sign-in (auth.rs)
- A1 Owner after the setup: password, setup code as enrolment code, TOTP, session cookie with all its attributes.
- A2 Wrong password, unknown account, switched-off account: same status, code and form.
- A3 Ticket used twice, code used twice, code of another person: refused.
- A4 Setup code works for no other person, and not a second time.
- A5 Directory sign-in through a directory made for the test; both ways in are one person.
- A6 Logout, seal, disabled account, password change, TOTP reset: the old session is dead at once.
- A17 (A) Sealed by hand, then opened with the shares, or by the TPM after a restart of the machine: no session from before is
  good again. A restart without a seal by hand ends none.
  Also when the data folder took no mark at the seal and the server alone started again.
- A7 Step-up lasts for its time and not longer.
- A8 SAML: start sets the browser cookie, the answer without it is refused. A step-up starts only with a POST and the CSRF
  token; a link cannot start it.
- A11 A confirmation at the identity provider is good for its purpose only: critical actions or the enrolment (confirm.rs).
- A12 The identity provider asked the person too long ago: refused with its own code; the tolerance is a setting, 0 to 120 s.
- A16 Wrong passwords of a break-glass account from many addresses, too few each for any limit: one alert in the audit at 10
  and again at 20, with the name of the account and the number; none for a name that does not exist.
- A14 After the identity provider a person lands on the page asked for: only a path of our own, bound to the state of that
  one sign-in, once. Hostile paths: other hosts, two slashes, backslash, control characters, encoded slashes, our API.
- A15 Automatic sign-in is a setting (on), shown with the ways in, and never counts as a confirmation.
- A13 Many wrong codes on a break-glass account: alert, then two codes in a row let the owner in, who is told the number.
- A9 Machine: secret, client certificate, wrong address, switched off, renewed credentials.
- A10 A failed user name is in the audit only as a fingerprint.

## Roles of a person (owners.rs)
- W1 The role of an owner through a grant to the person, an LDAP group or a SAML group: an administrator gets no enrolment code for
  the account, links it to no other and unlinks it from none.
- W2 The same for the other account of the person, which shares the second factor.
- W3 The groups of an account are not known (stored by an older version) and a group holds the role: an owner is needed. No group
  holds it: an administrator is enough.
- W4 The person joined the group after the last sign-in. A directory account: the directory is asked again, and what it says now
  counts together with what the last sign-in said. The directory does not answer, refuses the account or is switched off: as W3.
- W5 A SAML account: nobody can be asked, so its groups count as not known, whatever the last sign-in said.
- W6 A Microsoft account has the groups of the directory account behind it, never those of a SAML grant; alone it has none.

## Refusals and records (denials.rs, refusals.rs, authstore.rs)
- R1 4000 wrong sign-ins of a machine from one address: at most 25 records, and their numbers together are 4000. The right machine
  at the same address, known from before, still gets in.
- R2 The same for a missing CSRF token, an unknown AWS operation, a missing step-up, a machine that is not allowed any more, a
  decision about one's own request, a machine that somebody may not manage, and a failed administrative change.
- R3 Many addresses, or many actors: fixed memory, a fixed number of records, no refusal without a count. IPv6 counts as /64.
- R4 One actor does not hide another: each has 20 records of its own in a minute.
- R5 The record cannot be written: the refusal stays counted and is written later. Before the seal and at the stop it is written.
- R6 Wrong sign-ins of machines are slowed down per address; a sign-in too much is refused before its body is read.
- R7 Enrolment from a session without the CSRF token: refused and recorded.
- R8 The success record of an administrative change goes into the transaction of this very change. A write of another table (the
  "last seen" of the session), another change of the same table (the old code that is removed), a change that is refused half way
  and a change that stopped with a panic never carry it.
- R9 Every caller of `audited` names its write: no success record says that the write did not happen.
- R10 A new factor code for somebody who has a factor: the end of the old factor has a record of its own.

## Guards that must not go unnoticed (guards.rs)
- G1 Restoring a deleted critical secret needs a fresh second factor; a normal one does not.
- G2 The seal needs no fresh second factor: closing the vault must be possible at once.
- G3 A body without an announced length is cut off at the limit of the route.
- G4 The audit cannot be written: the new session of a person and of a machine is closed again; no session is left.
- G5 Types with secrets are wiped when they are dropped, and none of them can be added without that.

## Microsoft (microsoft.rs, unit tests in state.rs and authstore.rs)
The server never contacts Microsoft. In the tests a stand-in signs the ID tokens with a key made in the test, and hands its
key list to the same requests that the browser of an administrator uses. The address of Microsoft is a constant of sv-auth, so
there is nothing to override, in tests or in production.

Settings
- MS1 The whole way: ids typed, redirect address copied, keys reported and accepted with a code, test sign-in, switched on, a
  person signs in and links, comes in without a password the next time.
- MS2 Tenant and client must be GUIDs: "common", "organizations", "consumers", a domain, an empty one, the nil GUID and a GUID with
  something behind it are refused, also while switched off, and nothing is saved.
- MS3 The redirect address comes from the configured name. A Host header, X-Forwarded-Host and an address in the body change nothing.
- MS4 Switching on is refused without a passed test; with a test of another tenant or another client; with a test older than a day;
  after a test that failed. A label may change later without a new test. New ids for a sign-in that is on need a new test.
- MS5 Switching on is refused without a way back: no emergency account with a second factor that has signed in. Counted is none that
  is switched off, has no role of an administrator, or has only typed its password.
- MS6 Only one of SAML and Microsoft: neither can be switched on while the other is; two at the same time cannot get past this.
- MS7 "The vault fetches the keys itself" does not exist yet and is refused, not silently ignored.
- MS8 Reading and changing: owner and administrator change, the auditor reads (table.rs walks this). A key is accepted only by an
  owner (MS31), a link of an owner confirmed only by an owner (MS28a); the route asks this after the body is read. A change needs a fresh code.
- MS9 Switching off, another tenant and another client end the Microsoft sessions at once; emergency and directory sessions go on.
- MS10 A stored setting that is broken switches off this way in only: the emergency account comes in. One that cannot be read counts as off until an owner has looked at it (503 `off_after_recovery`).

Test sign-in
- MS10a A directory that is wanted but cannot be used switches Microsoft off too: without a directory an account would come in
  without the link.
- MS11 A passed test makes no session, no cookie of a session, no link, no person in the list, and is recorded with who did it.
- MS12 The state of a test is refused at the real sign-in, and the state of a real sign-in at the test.
- MS13 The test of one administrator is refused in the session of another one, and with another browser cookie.
- MS14 A failed test (wrong tenant, unknown key, refused by Microsoft) says why, is recorded and does not count.
- MS15 A test that was started before the ids changed does not count for the new ones.

Sign-in
- MS16 Refused, one answer for all, the reason in the audit only: wrong tenant, audience, issuer, nonce, version, expired, not yet
  valid, algorithm "none", HS256 with the public key, changed body.
- MS17 Replay: the same token and state a second time. Another browser. No cookie. State of nobody.
- MS18 A key that is not accepted: refused with its own text, an alert in the audit. A removed key ends the sessions it made.
- MS19 While Microsoft is off: start, redeem, finish and link are refused, also for a sign-in that began before.
- MS19a Switched off, the open route for a token answers before it reads the body, as the one of SAML does.
- MS20 While Microsoft is broken (no key, wrong ids): the emergency account and the directory come in.
- MS21 What Microsoft answered instead of a code comes back as a text a person can act on; an unknown one as a general text, and
  nothing of what the address held is in the answer or in the audit.
- MS22 The address given to the browser belongs to Microsoft and to the tenant; the page to return to is one of our own.
- MS23 The code verifier is given only to the browser that started, and no more once the request is used up.
- MS23a The tenant of personal accounts is refused like "common". SAML and Microsoft both stored as on (an old copy): Microsoft stays off, the rest works.
- MS24 The cookie: __Host-, Secure, HttpOnly, SameSite=Lax, Path=/. State and nonce are not in the audit or the log.
- MS25 Starting without signing in writes nothing to the disk.

Link
- MS26 Equal names: password and code of the directory account link at once. The next sign-in needs neither.
- MS27 Different names: waits for another administrator, says until when, and opens the directory session only.
- MS28 Confirmation: not by the person who asked, not by an emergency account, not without a code, not by an operator. By another
  administrator it links. Refused: nothing is linked, the person can ask again.
- MS28a (A) One of the two names is an owner or an emergency account: an administrator is refused (403, with the reason), an owner
  of the directory confirms. An administrator still refuses such a link.
- MS29 The ticket of the link: refused in another browser, a second time, with a wrong password (recorded, never the name typed).
- MS30 Wrong code after the right password: not linked.
- MS30a The first enrolment of a session of Microsoft without the token of the page: refused, and on record under its name.
- MS30b The decisions on links and keys have their record in the same transaction, a refused one a single record with its reason.

Keys
- MS31 Reported by one administrator: opens nothing. Reported by a second one, one of the two an owner, or
  accepted by an owner with a code: opens. An administrator who accepts: refused, on record, the key unchanged. Two administrators:
  still reported, and the list says `needs_owner`. An operator, a session
  without the code of the vault and a wrong code change nothing.
- MS32 The decision names the fingerprint that was on the screen and the id of the key: they must belong together.
- MS31b An administrator who saves other ids: 403, only an owner may do this; label, on and off stay with the administrators. A registration
  without an accepted key: the reports of an administrator and of an owner leave the key reported, an owner has to type a code.
- MS31a The daily report of a page that is open (quiet=1) counts and keeps no session alive: after the idle time it is over.
- MS33 A list that is too long, holds no usable key or two keys with one id is refused.

Rights that end
- MS34 A role is taken away (grant to the person, grant to a group, role of an emergency account, grant changed to another role): the
  open sessions of the person end, reports of keys and waiting links of theirs do not count any more. A grant without a role: the
  session goes on. A refused change ends nothing.

Browser
- MS35 login.microsoftonline.com is allowed on /signin/microsoft, for connections only, and on no other answer: every other page, the
  API, files, refusals and addresses that only look alike.
- MS36 /signin/microsoft is the page of the vault, also while the vault is sealed, and never for the listener of applications.
- MS37 /signin, /signin?manual=1 and an address like /secrets/s-1 are the page of the vault with the usual rule for connections, also while
  the vault is sealed. This is the way in with a password when the identity provider is down.
- MS38 Nothing under /api, no name with a dot, no address with an escape or an empty part, no other method, and nothing on the listener of
  applications answers with the page.

Alerts
- MS37 Every alert of the sign-in part leaves a record with who, what and by whom, and a line in the system log without names.

Races and stops
- MS38 The disk fails at any of these calls: no session, no link, nothing half done (table.rs walks this).
- MS39 Two times "on" at the same time, and "on" at the same time as SAML "on": exactly one is on.
- MS40 The vault is sealed between start and finish: refused, a new start works.

## Secrets, approvals, administration (secrets.rs, admin.rs)
- S1 Create, list, edit, versions, delete, restore; answers never hold values; only reveal does.
- S2 Reveal: reason, approval by a second person, never by the same person, step-up for critical ones.
- S3 Lowering the protection of a secret needs a fresh second factor and a second person, for this one change and one time.
- S4 Edit with an old revision: conflict, nothing is lost.
- S5 Machine read: only with "use", ETag and 304 without opening the value.
- S6 Grants: nobody gives more than they have; the last owner stays.
- S6a The last enabled emergency owner stays also through the grants: an end date, another role, another person and a
  deletion are refused, also when the other emergency owner is disabled. While another one stays, all of them work.
- S7 Machines: credentials shown once; an administrator cannot take over a machine that can read more than they can.
- S8 Audit: filters, pages, export verifies, change of a byte is found.

## AWS endpoint (aws.rs, aws_sdk.rs)
- W1 Every operation through the AWS CLI and through boto3 in containers (run by hand).
- W2 Wrong key, changed body, old date, repeated request, missing token: the names of AWS errors.
- W3 Unknown operation, wrong content type, broken JSON.
- W4 Names, stages, version ids, binary values, page tokens like AWS.
- W5 Every operation without a grant: refused and recorded. With one: recorded as the table says. Storage fails: no value.
- W6 Machine switched off, moved to another address, or with renewed credentials: nothing opens.
- W7 A write that was accepted, also one signed a little ahead, is refused after a seal and unseal, and so is one whose body was on its
  way meanwhile. Writes wait 30 s after the unseal, reads do not.

## Look, dashboard, settings (brand.rs, dashboard.rs, settings.rs)
- N1 Without a session the page gets names, colours and which files exist, sealed or not; nothing else about the installation.
- N2 A logo is SVG without script, event attribute, foreign content, link to another place or entity; a favicon is ICO, PNG or
  such an SVG; a font is WOFF2. Anything else, and more than 1 MB, is refused and the old file stays. Files are served with
  their fixed type, never with one from the upload, and with a content policy that runs nothing.
- N3 A colour is "#rrggbb". Every change raises the revision; the reset does too, so no browser keeps an old file.
- D1 Every number is counted from the vault. A number that is not known (no rotation part yet, more audit records than are
  counted) is null, never 0.
- D2 A person without a role sees the numbers of what they may list, no audit record and no warning.
- D3 Warnings: certificate of the server or identity provider ends, no backup or an old one, forwarding off, behind or
  unconfirmed, storage low, clock behind, chain damaged or different from the copy outside, new shares not confirmed, a service
  that needs a check. Each one is there when its cause is there and gone when it is gone.
- E1 Only the roles of the table change a setting, with a fresh second factor; every change is one transaction with its audit
  record, which names the changed fields, never their secret values.
- E2 A wrong setting is refused before it is stored; the sign-in goes on with the old one.
- E3 The password of the directory account is never sent back. An edit without it keeps it only as long as address, CA and
  account stay the same: else a new address would receive the old password. The same holds for the test.
- E4 A test changes nothing, says what is wrong in plain words and nothing about the password.
- E5 Session times take effect at once, inside their limits.
- E6 A test opens one connection to the address in the request of an owner and says nothing of what the other side answered: no banner,
  no text, no name from its certificate. An incomplete setting opens none.
- E7 The roles of every route for settings, backup, restore and certificate are written down in the test. A new one without a line fails.

## Servers that the vault contacts (outbound.rs)
- OUT1 Directory and log server of the saved settings are told to the machine at the change and every minute; switched off they are closed.
- OUT2 A test tells the machine the typed servers before it connects, and saves nothing. They are closed with the first minute turn after two
  minutes; while the vault is sealed no turn runs. Refused values open nothing (A). No answer: the page names the server, the port and what to check.
- OUT3 A name that is not found for a moment keeps its last address; a new address takes the place of the old one.
- OUT4 A name that points to the machine itself, or to very many addresses, opens nothing more (A).
- OUT5 A machine that does not do it: the settings are saved, and it is asked again a minute later. A sealed vault changes nothing.
- OUT6 After a restore the servers of the restored settings are told, not the ones of before.
- OUT7 Every instance of a service for rotation is told with exactly its port, before the vault connects to it for the first time.
- OUT8 Another address of a service takes the place of the old one; after the service is deleted nothing stays open.
- OUT9 A refused service, such as one at the address of the vault itself, opens nothing (A).
- OUT10 A service of a type that this version does not know is still let out; a damaged row shuts out only itself and is told in the log.

## Forwarding of the audit (syslog.rs)
- Y1 RFC 5424 over TLS, framed as in RFC 5425; every record once and in order, with its number and hash.
- Y2 A server with a certificate of another CA or for another name gets nothing.
- Y3 Server away, slow, or closing in the middle: the audit chain takes records at the same speed; afterwards everything arrives.
- Y4 A batch counts as forwarded only when the server closed its side after ours. Without that it is sent again.
- Y5 Restart in the middle: it goes on at the record after the last confirmed one.
- Y6 GET /audit/verify compares with the last confirmed record, also after a restart; an older copy of the database file is found.
- Y7 Text of a person in a record cannot end the frame or start a second message.
- Y8 The forwarding writes no audit records of its own per batch: no loop.
- Y9 An exchanged database stays found: the forwarding goes on with the chain that is there, and "different" is shown until a restore or
  somebody at the console ends it.

## Rows of the collection (authstore.rs, split.rs, people.rs, settings.rs, brand.rs, setup.rs, syslog.rs)
A row without an end is a lasting row: the core writes a record with its collection, its key and a mark of its content into
the audit chain, and a recovery switches it off until an owner confirms it, also when the mark fits. A row with an end is in no
record and is removed by a recovery. So everything short-lived or often changed gets an end, and lasting rows are few.

| Collection | Key | End | Written |
|---|---|---|---|
| auth/Session | hash of the token's hash | yes | every use (last seen) |
| auth/Totp | hash of the person | no | enrolment, reset |
| auth/Totp.use | the same | 400 days, renewed | every code: last step, wrong and unseen codes |
| auth/TotpPending, auth/EnrolCode, auth/LinkRequest | hash | yes | enrolment, link |
| auth/LocalAccount | hash of the user name | no | an administrator changes it |
| auth/Machine | hash of the id | no | an administrator changes it |
| auth/Machine.use | the same | 400 days, renewed | at most once a minute per machine in use: last used |
| auth/MachineIndex | hash of role id or fingerprint | no | with the machine |
| auth/AwsKey | hash of the key id | no; a session key: yes | a permanent key: rare; a session key: every AssumeRole |
| auth/PersonLink | hash of the account | no | an administrator links accounts |
| auth/OidcKeys | hash of the app registration | no | new signing keys of Microsoft, a report of an administrator about them, a decision |
| people | hash of the account | 400 days, renewed | every sign-in |
| settings | saml, sso, ldap, microsoft, session, syslog, backup | no | an administrator changes it |
| settings | microsoft-test | no | an administrator tests the settings with success |
| brand | look and names of the files | no | an administrator changes it |
| setup | owner_code | yes | once |
| withdrawals | hash of the content | no; removed at once when all is done | rights are taken away from an account, a machine or a grant |
| forwarding | syslog | ten years, renewed | every batch of the forwarding |
| SamlRequest, SamlAssertion, OidcRequest, Ticket, AwsReplay | - | in memory only | every sign-in, every signed write |

- R1 Every collection and key of a lasting row is a fixed name or a SHA-256 value; no user name, key id, token or code is in one.
- R2 Ordinary use (sign-ins with wrong and right passwords and codes, machine and AWS requests, step-up) writes no record
  `collection.write`: the chain does not grow with it. Checked over all tables, so a new table that forgets its end is seen.
- R3 A code works once, also with the count in a row of its own: two at once, a restart in between, a changed count while the
  person gets a new factor. A failed write of the count accepts nothing.
- R4 The count is gone (a recovery removed it): no code of a time step before the store was opened is accepted, the numbers of
  wrong codes begin again. Rows of an older version, which hold the count inside, go on with it. Bytes that are no JSON object
  are kept as they are.
- R5 Taking a record away takes both rows; a second factor that is enrolled again begins without the old count.
- R6 A signed AWS write from before a recovery is refused after it: the acceptance gives new sign-in services with a new store,
  and nothing signed before a store was opened is a write.

## Recovery (recovery.rs, console.rs, routes/recovery.rs)
After the step nothing from the file counts by itself: every grant, account, second factor, link, machine, key and setting is off,
and every secret has the full protection. It does not matter what the audit chain says about a row.
- V1 In the recovery state GET /status names the reason in `recovery`, and every sign-in and every session answers 503 `recovery`, not
  "sealed".
- V2 The console step: shares, a user name and a password. After it the vault works, the account exists with the role owner and
  its one-time enrolment code is in the answer. With password and code the first sign-in sets up TOTP and works.
- V3 Wrong, foreign, repeated or too few shares, a bad name or a bad password: nothing is accepted and no account is made. Sealed: the
  answer says that the vault has to be opened first.
- V4 The step again after a stop at any write: it finishes, and only its last code counts. Without a recovery state, and with an owner
  who can sign in, it is refused, so it is no way round the sign-in.
- V5 An account of the old file, also the owner's: no sign-in and no session. One with the name of the new owner gives nothing to him; it
  stays in the list and can only be removed.
- V6 The socket of the console has mode 0600 in a private folder, and is there when the server says that it runs. The user of the
  server and root get an answer, nobody else. A request that is too long, no JSON, or slow ends with an error and stops nothing.
  Nothing of it is in the log. The socket of a server that was stopped hard is replaced; another file of that name is not touched.
- V7 GET /recovery/unproven: grants, secrets, settings, accounts, second factors, links, machines, keys, colours, each with name,
  kind and what the audit chain says. Password hashes, seeds, keys and passwords are never in it. Unknown rows are listed too.
- V8 Confirm and remove take a list of ids from the list shown: only an owner, with a fresh second factor for the call. An empty list or
  more than 500: refused, nothing changes. An id named twice is done once. Each row has its own result and its own audit record, the call
  has one before them (without the audit nothing is decided), and a row that is not found or in conflict stops no other. What is confirmed cannot be removed here.
- V9 A confirmed setting works at once. A removed one is as if it was never set.
- V10 SAML, LDAP and Microsoft settings that are off: the sign-in with them says 503 `off_after_recovery`, the sign-in page gets their
  names, and the emergency account works. After confirming or removing it the state is gone. Microsoft stays off as long as the
  directory is off: without its settings every account of the tenant would come in.
- V12 Without its head the chain cannot say that nothing else is gone. So after each step the list has one entry more, which can only be
  removed: until then a setting that is not there counts as damaged (V10: all three ways in, also the ones that were never set), and a
  session has the shortest times.
- V11 A write that a machine signed before the step is refused after it, also when its machine and key are confirmed.

## Backup and restore (backup.rs)
- K1 A backup is made, listed with time, size, checksum and person, and downloaded unchanged. No value is readable in it.
- K2 Restore on a new machine with the setup code: the shares of the backup open it; secrets, grants, accounts and the audit chain
  are those of the time of the backup.
- K3 Restore over a vault in use: only an owner with a fresh second factor; until enough right shares were given, nothing changes.
  The old database stays beside the new one.
- K4 Wrong setup code: refused before a byte of the file is taken. A file that is no backup, is cut or changed: refused, the vault in
  use goes on.
- K5 Shares of another set: refused. A stranger cannot spoil the shares of others.
- K6 Stopped between each two steps of the exchange of the files: the next start opens the old or the new vault, never none.
- K7 Old backups beyond the number to keep are removed, and that is recorded. A backup that breaks off leaves no file.
- K8 A name of a backup from outside never leaves its folder.
- K9 The daily backup (schedule.rs) comes by itself, once a day, from the first day on, and is recorded with "schedule" as its author. A
  sealed or replaced vault makes none.
- K10 It keeps the number of the settings. A backup that a person made does not count for that and is not removed by it, and the other way
  round.
- K11 A failure is recorded, is on the dashboard until the next good one, and is tried again after an hour, not every minute. "Off" is on
  the dashboard.
- K12 Room on the disk (space.rs): backup, upload and restore stop before the reserve is touched and leave no file; the vault goes on.
- K13 The right to restore is asked for again with every share: a role that was taken away, or a setup that somebody finished meanwhile,
  ends the restore.
- K14 After the exchange nobody can set up or open the vault of this process. After the restart the dashboard says that old rights and
  accounts are back (K20).
- K15 Shares of strangers: one address loses only its own sets, and many addresses never push out a set that is there.
- K16 The old vault gets a second name before the exchange, also when a file with that name exists. A file that cannot be looked at stops
  the start; it does not count as "no restore".

### What a restore needs, and what it leaves (restored.rs, backup.rs)
- K17 Over a vault in use the shares have to open that vault too. A backup of another vault, and one from before a change of shares, is
  refused with a text that names the new machine; nothing waits then, and the audit says why. After the change a new backup and the new
  shares are enough. A restore on a new machine asks for the shares of the backup alone, as before.
- K18 The head of a file is anybody's text. Our vault id alone, and our vault id with our share set, prove nothing: the shares are tried
  on the seal record in use (S11 in core.md).
- K19 The shares are changed between the upload and the last share: refused, the file is dropped, the vault goes on.
- K20 After every restore, also on a new machine, a notice names people, rights, machine credentials, approvals and releases, and the setup
  code. It is there after 25 hours and after a restart, and only an owner with a fresh second factor ends it. An administrator does not.
- K21 The confirmation is in the audit chain. The storage fails at each write of it in turn: after the start the notice is gone exactly
  when the record is there. A second confirmation finds nothing to confirm and records nothing as done.
- K22 The next restore opens the notice again, also from a backup whose own notice was confirmed.
- K23 A download of a backup needs a fresh second factor.
- K24 On a new machine a second file is taken while one waits, so a person who sent the wrong file is not held for the hour. It takes
  the place of the first: the shares given so far are gone, and the shares of the second file open the machine. A file that is not a
  backup changes nothing, the first one stays.

## Certificate of the server (certificate.rs, routes/tls.rs)
- Q1 The internal certificate, its names and end, and the CA to install are shown. No private key is in any answer, record or log.
- Q2 A request has a new key that stays on the machine (0600). The answer of the CA fits only the last request, takes effect for the next
  connection, and the key of the request is then gone from its place. It is there after a restart, and the daily look leaves it.
- Q3 Refused, and nothing changes: ended, not valid yet, of a CA, without a name, not for servers, with SHA-1, with a key that does not
  belong to it, with a locked key, rubbish, too many, two forms at once.
- Q4 A refused import leaves no success in the audit.
- Q5 PFX with its password, wrong password, rubbish. The chain is sent with the server first, whatever the order in the file was;
  certificates that do not belong to it are left out.
- Q6 The daily look and an import at the same moment: the import stays.
- Q7 Request and import: owner or administrator with a fresh second factor.
- Q8 The owner tells the address people open (a forwarded port, a name in the DNS): the next connection has a certificate for it, and
  the addresses given to an identity provider begin with it. It is on record. It holds after a restart with a sealed vault.
- Q9 Refused, and nothing changes: no https, a path, a name of a person in it, port 0, a star, half an address, too many names; an
  administrator who is not an owner.
- Q10 The network of the machine changes while the server runs: the certificate follows within a minute, without a restart.
- Q11 With DHCP the address in use is in the certificate; while there is none, nothing is taken out.
- Q12 A certificate from outside stays, whatever the address is.

## Who reads a secret (consumers.rs)
- V1 An application with the right to use is listed with the folder of the grant, before and after its first read.
- V2 The last read has the time by the minute and the version, through both interfaces, also when the answer was "not changed".
- V3 A hundred reads write nothing for this list; it is written once a minute and is there after a restart.
- V4 After a new version it shows who still has the old one.
- V5 Without a right on the secret: not found. An application that lost its right is not listed.

## Known addresses (limits.rs, flood.rs)
- X1 An address that signed in before a restart has its reserve after the unseal; the 30 days go on from the last sign-in.
- X2 At most as many as before; an entry that is over, from the future or damaged is left out.
- X3 A sealed vault knows none: the list is only in the encrypted part.

- X4 An attacker in the same /64 network uses up every place, rate and penalty of strangers: a known address has its own of each, and
  the other way round. Strangers of one /64 count as one.
- X5 One network cannot fill the list with its addresses, nor take the whole reserve with them.
- X6 X4 over the wire: after guesses of a neighbour until 429 the known address signs in, and the neighbour is not known.

## Identity before the body (attacks.rs, aws/early.rs)
- H1 16 unfinished bodies of two addresses, without a signature, with the id of a real key, and as sign-in of a machine: those
  without a signature are refused at once, signed calls and sign-ins of machines work, no memory is lost.
- H2 Strangers hold every place, all work and all memory of the machine pool: an address that was here before gets its answers,
  another one 503.
- H3 No, broken or incomplete signature, unknown key, wrong time, a write from the future: refused with the name that AWS uses before
  the body came, also when the head names a hash of the body. A good head with another body is refused in the end.
- H4 The answer of an identity provider that is not set up is not read.
- H5 A body for the AWS endpoint: 256 KiB, not a byte more.
- H6 The table: a route that takes a body from somebody unknown has a small one or looks at the head first, and a reserve; only signed
  calls use the places of the applications.

## Files on their way (attacks.rs, temp.rs, wipe.rs)
- M1 An export that nobody reads keeps its place in the pool, its space and its person; they are free when the caller goes away.
- M2 A second export of the same person: refused. Another person gets the whole file meanwhile.
- M3 An export ends at its time, also when nobody reads, and does not look complete then.
- M4 Not enough space: refused, nothing is left over, a smaller export works.
- M5 One upload for a person; it holds no place in the pool while it comes.
- M6 No start with a directory on the disk of the database, one that others can open, a link or a file.
- M7 Files that a crash left are removed at the start, others stay.
- M8 Four exports and four uploads at once, one for a person; every end gives the place back.
- M9 The space is counted while a file grows. One export gets half. The time counts while it is written.
- M10 Files of 0, 1, 65,536 and 200,001 bytes arrive unchanged and give everything back at the last byte.
- M11 Read too slowly: an error and not an end.
- M12 A download of a backup that nobody reads: its place in the pool stays taken, a second one of the same person is refused, and the end
  of the connection gives both back.
- M13 A backup that is brought back waits on the disk of the vault, because it stays there: one for a person, not counted among the
  temporary bytes, never into the reserve, and gone with a connection that breaks off.

## Services and checked credentials (services.rs)
The systems are made-up drivers behind the interface that the rotation part will fill.
- C1 Only administrators register, probe, trust, check and try; everybody else sees id, name, kind and state.
- C2 draft, reachable, prepared, ready: each step only after the one before; a failed step leaves the state.
- C3 After "ready": another address, instance, certificate, rotation account or major version gives needs_check with its reason and an
  alert with the number of secrets that wait. A new name does not.
- C4 Trust is given for a fingerprint that the last probe saw, or for a CA; for another one it is refused.
- C5 An edit during a check or trial: the result does not count.
- C6 A trial that broke off is kept and goes on at the next call; the state stays.
- C7 Rotation is refused with its reason (no_service, not_ready, not_checked, denied) in every other state, by PUT, by POST and
  through RotateSecret.
- C8 A ticket is good once, for the same person, name, account, password and service, for ten minutes, and dies with the revision of the
  service.
- C9 At most 3 failed checks of an account in 15 minutes over all people, also for two at the same moment, and also when an existing
  secret is attached. Refusals of the target that say nothing about the password (not reachable) do not count.
- C10 The check needs "write" on the folder. The value is in no answer, log or audit record.
- C11 An account held by another secret: said, with the name only for who may see it.
- C12 Delete is refused while secrets use the service.
- C13 Without the rotation part every step that needs it says "not available"; nothing counts as checked.

## Withdrawals (withdrawals.rs)
The change and the end of the sessions are two writes. The storage fails at each write of the change in turn; the server starts
again and the administrator tries a second time. After that no session is open, whatever the second answer says.
- WD1 A role is taken away.
- WD2 The link between a Microsoft account and a directory account is removed.
- WD3 An emergency account is deleted.
- WD4 The second factor is replaced with a new one-time code.
- WD5 Nobody tries again: the work of every minute ends the sessions.
- WD6 A Microsoft sign-in that runs while Microsoft is switched off: its session ends before its answer is sent.
- WD7 A change that is refused ends nothing, and a change that came to its end is not repeated.

## Lost rows (lost.rs)
A lasting row is damaged in the file or taken out of it while the server is off. The core says so instead of "not there". One
such row never closes the vault for its owner, and it never counts as "not set", "not enrolled" or "nothing to do". Each case
is a file that was really damaged.
- LR1 SAML settings: the vault opens, an emergency account signs in with password and second factor, SAML is off and named as off,
  the page of the settings opens. Saving them again repairs it. Damaged and gone behave the same.
- LR2 LDAP settings: the directory is off and named, and Microsoft stays off with it. The stored password is not guessed.
- LR3 Microsoft settings: Microsoft is off and named. While the SAML settings are lost Microsoft cannot be switched on.
- LR4 SSO settings: nobody is sent on without a click; everything else works.
- LR5 Session settings: the strictest times hold until they are saved again, not the defaults, which may be longer than the lost ones.
- LR6 Syslog settings: the first page says that they are damaged, not that the forwarding is off.
- LR7 Settings of the backup: a backup is made every day and as few as possible are removed.
- LR8 Row of the brand: the look of before stays and the server starts.
- LR9 The recovery list shows a lost row by its name as lost. It cannot be confirmed, only removed; then it is gone from the list.
- LR10 Lost account or machine: the recovery list and the first page still open, and the first page says that records are lost.
- LR11 Console: an owner whose own account or second factor is lost cannot sign in, so the shares open the way back. A lost record
  of somebody else does not: the owner is found by name and the step stays closed. An owner whose way to sign in is not set up any
  more cannot sign in either and does not close the step.
- LR12 Note of a withdrawal: nobody knows whose sessions had to end, so all end, once per lost note; later sign-ins stay.
- LR13 Link of a person: a role is taken away and nobody knows what belongs to that person, so all sessions end.
- LR14 Second factor: the right password alone does not get in and cannot enrol a new factor.
- LR15 A damaged row whose name nobody knows, because its audit records were exported and removed: ways that were never set up are
  named as off, "not there" is an error in each collection of lasting rows, also in one that never had a row, an owner still signs
  in with password and second factor, sees it, removes it, and everything is as before.
- LR16 Recovery with shares while the account of the same name is lost, or a row without a name: the new owner enrols and gets in.
- LR17 After LR16 with a row without a name: the list and the dashboard still say that a record is gone, a setting that is not there
  counts as damaged, the entry cannot be confirmed, and after the owner removes it a setting that is not there was never set.
- Reader tests: a lost setting leaves the break-glass way and the recovery; an only owner without account or factor needs the shares.

## Which way back is open (ways_back.rs, console.rs; tests ways_back.rs)
One rule says it. The two steps ask it before they accept, and the answer on the socket of the console carries it in `ways`
(`recover`, `reset_owner`), so the console offers what the server accepts. "Step" below: tried with enough shares.
- WB1 For each state of the vault: `ways` says what the two steps then do, and outside the setup at least one of them is accepted.
  States: nothing wrong; second factor gone, never set up; account of the only owner damaged; its second factor damaged; both;
  name of the person damaged; account switched off; role with an end date (P12); no emergency owner but one who comes from
  elsewhere; a second emergency owner beside a damaged one; the vault names a recovery; the recovery stopped at each disk write.
- WB2 The state changes between the answer and the step: the step asks the rule again itself and refuses.
- WB3 Setup open: the owner step is closed (the setup code is the way). Not set up or sealed: both are false.
- WB4 The vault was replaced and waits for the restart (start again, restore): both are false, nothing of the error is in the answer.
- WB5 GET /status and /health have the same fields as before and no word about the ways.
- WB6 Asking changes nothing: no audit record, the same answer again.
- WB7 A name that is no usable owner, among them an owner whose own record is damaged: the one refusal of PA8, no second wording.

## Browser (browser.rs, run by hand)
The built interface in a Chromium against `sr-vaultd` as a process of its own:
`SV_UI_DIST=<dist> SV_TEST_BROWSER=<chromium> cargo test -p sv-server --test it browser:: -- --ignored --nocapture`.
The guide is walked in Vietnamese, the language of a new browser; after the finish the walk goes on in English.
- B1 Guide, steps 1 and 2: a wrong setup code creates nothing; five shares shown once; a wrong share typed back is refused;
  three of them are accepted.
- B2 Guide, steps 3 and 4: the owner sets up the six-digit code, the setup code stays on the console; the restart is done at the
  machine (no helper here: the page says so and goes on by itself when the server is back), sealed, three shares open it.
- B3 Guide, steps 5 and 6: signed in again with password and code, no setup code asked for; a wrong six-digit code is refused;
  "Hoàn tất cài đặt" closes the setup, the setup code is gone from the console and none comes back, also not after a restore.
- B4 The owner has no right on a folder until one is given, and gives it on the page for access.
- B5 Secret made; its value is not on the page before it is asked for with a reason, then it is shown unchanged.
- B6 Both are in the audit log with person, name and reason, without the value.
- B7 No request to another host, no break of the content policy, no exception, no error answer that is not known here.
- B8 A backup is made on the page of the system; the page of the daily backup shows the stored settings.
- B9 The backup is put back over the vault in use with its shares; the server comes back sealed, the secret is there, and an owner
  confirms the warning about the restore.
- B10 The browser is closed and opened anew (empty profile) after step 1, after step 3, while the server is sealed in step 4,
  after the shares of step 4 and after step 5: the guide goes on at that step each time and ends. The restart button of step 4
  asks the root helper (a stand-in on a socket here) for the restart.
- B11 "Làm lại từ đầu": browser closed with the shares on the screen, and a second time in step 3. A new setup code each time,
  the old one is refused, the walk ends.
  The page goes on by itself once the server is back. The walk presses nothing meanwhile, and fails when the page "cannot
  reach the server" is shown.
- B12 Phone lost before the finish (step 5): the owner is made anew with the setup code; the old password and the old key give
  nothing, a new key is shown, the walk ends.
- B13 After the finish a person is made on the page: the enrolment code is there at once. The password alone is answered with what
  to do; the old setup code is refused; with the enrolment code the person sets up the six-digit code and is signed in; the next
  sign-in asks for password and code only.

B1 to B13 are one test with three walks side by side (own server, data folder and browser each).

## Load (flood.rs, run by hand)
An application reads its secret from a second address, with a token over an open connection and as an AWS client with a new
connection each time; a person signs in. n >= 30 each, median and p95, before, during and after. The server is a process of
its own on real files with the limits of an installation.
- L1 Sign-in flood from one address.
- L2 Sign-in flood from a new address with every request.
- L3 L1 with idle connections, slow headers and slow bodies.
- L4 HTTP/2 streams that are reset at once.

## Setting up first, then strict (ADR 0006; first_owner.rs, phase.rs)
Way on:
- P1 Setup, shares back, owner with password and setup code, second factor, restart, sign-in, finish: each step appears in GET /setup/progress as done, in this order, and no code of an administrator is asked for.
- P2 The setup code opens the second factor after 25 hours, after 30 days, after a restart and a second time.
- P3 Browser closed at each step: the progress names the next step, and it can be done from another browser.
- P4 Forgotten password, lost phone or a wrong name in phase 1: POST /setup/owner makes the owner anew; the old account, its factor and its sessions give nothing any more. Exactly one owner stays.
- P5 Start again from nothing, open and sealed: the old file stays beside, a new setup code is there, the setup works. A stop at any write leaves the old vault or an empty one, never none.
- P6 A clock that is hours wrong: the right six digits of the phone answer `clock_differs` with the difference, never a session, but only in the call that completes an enrolment; every other wrong code, single or as a pair, gets the plain refusal, and for the honest case the pages compare the time of GET /status with the clock of the browser. POST /setup/clock repairs it, forwards and backwards, and the next digits work.
- P7 Finish with a missing step: refused with its name. Finish twice: the second is refused and changes nothing.
- P8 After the finish: code file gone, progress says closed, a further account gets its enrolment code in the answer of its creation.
- P9 Vault of 0.1.0-rc.2 with an owner who never signed in, 1 hour and 25 hours old: the setup code is on the console again and opens the way; nothing is lost. After an update of a vault in use nothing changes.
- P10 Only owner with a lost phone or password in phase 2: shares on the console, new password, code, sign-in. Grants, accounts, machines, settings and secrets stay on.
- P11 A new account: the code is in the answer; a second code ends the first one.
- P12 Only owner whose role has an end date (possible in an earlier version): does not count as somebody who can sign in, so the shares
  open the way of P10 and the full recovery.
- P13 A vault that was put aside comes back as the manual says: under the name `vault.redb.restored`, with its own shares, closed.

Attacks:
- PA1 The password of the owner alone, in both phases: no second factor, no session.
- PA2 A wrong, empty, old or shortened setup code at every route of the setup: refused, counted, nothing changed. The code of before a new start: refused.
- PA3 Every route that is not part of the setup, in phase 1, as owner, as machine and over the AWS endpoint: `setup_not_finished`. The list of routes comes from the router, so a new route is in the test by itself.
- PA4 The setup code after the finish at every route: refused, also when somebody puts the file back while the server runs, open or sealed.
- PA5 The row of the phase removed, damaged, exchanged for an older one or switched off by a recovery: phase 2.
- PA6 A row that says phase 1 in a vault with one secret, one further grant, account, machine or setting: phase 2.
- PA7 Vault of an earlier version with a secret, or whose owner once had a second factor: no setup code.
- PA8 Step for the owner on the console: too few, wrong, foreign or repeated shares, the name of an administrator, of a directory person, of nobody: refused with the same words, recorded, nothing changed. Sealed: says that it has to be opened first.
- PA9 Two calls at once: finish and new owner, finish and start again, two new owners: one wins, the state fits.
- PA10 Setup code, password, shares and enrolment code are in no log, audit record, error or Debug text.
- PA11 Finish without a fresh second factor, without the token of the page, with a session from before the restart only: refused.
- PA12 The last owner who can sign in: switching off, removing, taking the role, an end date, taking the second factor: refused.
- PA13 POST /setup/clock in phase 2, or with an absurd time: refused.
- PA14 A backup restored in place of a vault in phase 1: no setup code of the machine works on it.
- PA15 Somebody with the password of an enrolled owner guesses single codes and pairs that fit another hour, in both phases: never
  `clock_differs`, and the same answer in every byte as for a code that fits no hour. A ticket for an enrolment gets it only while the setup is open.
- PA16 The last owner with a second factor goes, while another owner has none: refused. An owner without a second factor is no way in.
- PA17 The code file cannot be removed at the finish: it is emptied, the setup is closed in this process whatever the file says then,
  and an empty file opens nothing in the next process.
- PA18 A new account whose roles, display name or code cannot be written: no account, no grant and no code stay, and the name is free.
- PA19 Wrong setup codes at POST /init and at the other calls of the setup from one network (IPv6 /64): counted together.
- PA20 The clock was hours ahead after the finish and a time server puts it right: a session or a token of a program made after that lasts
  as long as it should, no longer; what had ended before does not live again (authstore_tests.rs, secrets.rs, VM group clock).

## AWS parity (tests/it/aws.rs; runs with the genuine AWS CLI and boto3 are in docs/aws-parity.md)
- AP1 Every operation and parameter: success and the error name; the same call twice gives the same answer or ResourceExistsException.
- AP2 Version stages: a move without RemoveFromVersionId, a wrong one, AWSCURRENT removed, an unknown version: all refused.
- AP3 (A) A resource policy with Deny is enforced over the AWS endpoint (also by ARN, partial ARN, batch) and the API for applications, also its "not modified" answer. The denied machine is refused after a rename, and so is a new machine with the old name. Reading and writing the policy needs `manage`. A `Deny` with a condition on a tag holds once the secret has the tag.
- AP4 (A) A write signed in the first 30 s after the vault was opened is answered ThrottlingException, a read is answered. The TLS key exchange is X25519MLKEM768.
- AP5 (real, ignored; tests/it/aws_clients) Every SDK of AWS in a container against this server with its own CA: create, get, by version and stage, describe, list with pages and filter, put, update stage, tags, delete with window, restore, batch get, a wrong right, not found, throttling answered by a retry of the SDK.
- AP6 (real) The caching libraries of AWS: the second read makes no request to the server; a new version is seen within the time of the cache.
- AP7 (real) Secrets Manager Agent, the JDBC wrapper with PostgreSQL, Terraform and External Secrets Operator in k3s, each with a changed value.
- AP8 (A, real) The agent refuses a read without its token. A machine without the write right gets AccessDeniedException in every SDK.

## Address of the vault (address.rs)
- AD1 The owner tells an address and further names: the certificate of the vault's own CA holds them at once, the SAML and Microsoft
  pages show them, and the next daily look writes nothing new.
- AD2 No https, a path, a user, port 0, a wildcard, half an IP address, more than 20 names, and hosts that a browser writes in another
  way or refuses ("0x7f.1", "vault.10"): 400, and the certificate stays. Somebody who is not an owner: 403.
- AD3 The network of the machine changes while the server runs: names and the flag for the own address come from the same look at the
  file; a broken or missing file leaves those of the start.
- AD4 Microsoft is on and the address changes: people go on with the tested redirect address, also after another save and after new
  services; the test tries the new one; a save moves people only after that test has passed. The certificate holds the host of every
  sign-in address in use (Microsoft, SAML) as long as it is in use.
- AD5 The address cannot be written: 500, the old one stays, and the audit has a record of the failure.

## Secret of a machine (tests/it/machine_identity.rs)
| No. | Case | Expected |
|---|---|---|
| MI1 | `POST /machines/{id}/secret` as auditor, without CSRF token, without step-up | refused, the secret stays |
| MI2 | Right call with overlap; the list of machines | old and new secret sign in; the list says when it ends and how many sign-ins were used |
| MI3 | Secret past its limit at the sign-in route | the same 401 `bad_credentials`; the audit has the reason |

## Token sign-in of a machine

- MI4 (tests/it/machine_identity.rs): pasted keys; by name and by role id; both or none, a wrong audience, a machine without trust and an unknown machine are all `401 bad_credentials`; the audit has the reason and not the token.
- MI5: a machine without an end, a limit and a trust, its sign-in and a stranger with a token leave the schema of the file; the first machine with one of them raises it to 3.
- MI6: the audit has the claim rules as `name=value`, and the SHA-256 of all rules, of the pasted keys and of the CA. Long rules are cut in the text; the hash still changes with the last one.
- MI7: a second new secret while the old one works is 409 and changes nothing; with overlap 0 it ends every old one.
- MI8: the first page names the machines in use whose secret ends within 30 days; not disabled ones, not those without an end, and after the end not those that sign in with tokens.
- MI9 (tests/it/token_real.rs, `.github/workflows/real-tokens.yml`, started by hand): a token that the real GitHub gave to a job, and one that a real Kubernetes gave to a pod: `200` with the right rules; `401 bad_credentials` with another issuer or audience, one wrong rule of several, a changed signature, a day later; the audit does not hold the token.
- K1 (src/issuer_keys/tests.rs): the list at an address is read over TLS with the pasted CA and kept; no second reading within the hour.
- K2: an unknown key id reads again, at most once a minute.
- K3: another CA, plain HTTP, a redirect, more than 256 KiB and a body that is no key list are refused.
- K4: a list older than an hour is not used when the address fails (fail closed); another address or CA forgets the list.
- K6 (src/issuer_keys/tests.rs): from a wrong address, or for a disabled machine, the key address is not asked at all.
- K5 (src/outbound.rs): the server of a key address is one of the servers the firewall lets the vault reach; pasted keys add none.
- U1 (crates/sv-ui/tests/claim_rules.rs): the claim rules of the form are one per line, `name = value`; reading what the form shows gives the same rules.
- U2: a line that is no rule stops the form.

## ACME (acme/, routes/tls.rs; tests acme.rs)
An ACME server of the test stands in: it checks the signature of the external account binding, asks the vault on its own port with the
ALPN "acme-tls/1" and issues from a CA of the test. acme_real.rs does the same against a real ACME server in a container.
- AC1 The owner saves directory, e-mail and the CA of the ACME server: an account is made, the certificate is ordered and used from the
  next connection on. It holds the host of the address and the further names, not "localhost" or names of the machine. The key is new.
- AC2 At two thirds of the life time, and 30 days before the end when it lives 90 days or more, a new certificate comes by itself; a
  moment before that nothing is ordered. A second look right after an order orders nothing.
- AC3 The server refuses the order, or cannot validate: the old certificate stays, the audit has the reason without secrets, the next
  attempt is 1 h later, then 2 h, 4 h, up to 24 h; a success ends the count.
- AC4 Nobody listens at the directory address, or the connection ends without an answer: the same, reason "unreachable".
- AC5 The certificate of the ACME server is not from the pasted CA: nothing is sent to it, reason "trust". There is no switch against it.
- AC6 The answer of the server names another host: it is not contacted. A certificate without all names, for another key or already ended
  is not used.
- AC7 The certificate of the challenge is given only for the ALPN "acme-tls/1", the asked name and while the order is open. Every other
  connection gets the certificate of the vault, also during an order. After the order "acme-tls/1" gets nothing.
- AC8 External account binding: the right key makes the account, a wrong one is refused with reason "account". A key id without key,
  a key without id, a key that is not base64: 400. An empty key with the same key id keeps the stored one.
- AC9 Stopped in the middle of an order and started again: the old certificate is served, no challenge is answered, the next look orders.
  A state file that is broken counts as nothing known; broken settings order nothing and warn.
- AC10 Two looks at the same time order once. Settings saved again, ACME turned off or a certificate imported while an order runs: the
  certificate of that order is not used. An imported certificate turns ACME off.
- AC11 The address changes: the next look orders for the new names at once, also in the pause after a failure; until then the old
  certificate stays.
- AC12 Owner with a fresh code only for PUT and DELETE; owner, admin and auditor read; nothing without the CSRF token. No http, no
  user in the URL, no CA, no address told: 400 and nothing changes.
- AC13 No key (account, binding, certificate) in any answer, in the audit or in the files of the database; the files of the keys are
  private.
- AC14 Failing for 3 days, or 7 days before the end: a warning on the dashboard and one record "tls.acme.alert". A short-lived
  certificate that ACME renews in time gives no warning that it ends soon.
- AC15 The firewall of the appliance lets out to the host and port of the directory, only while ACME is on.

## The TPM opens the vault (docs/adr/0009)
Tests: crates/sv-server/tests/it/auto_unseal.rs with a made-up TPM; crates/sv-appliance/src/sysd/root_key.rs. The real TPM: by hand on a virtual machine with a vTPM.
- AU1 Switched on by the owner: after a restart the vault is open without shares.
- AU2 (A) Without a fresh second factor nothing is switched.
- AU3 (A) Another machine, or a TPM that refuses: the vault stays sealed.
- AU4 (A) A machine without a TPM opens nothing and says that it cannot.
- AU5 Chosen in the setup: on with a TPM, refused with a reason without one.
- AU7 (A) The helper: after the recovery key opened the data partition, it does not open the root key until the next start.
- AU8 (A) Sealed by hand, then the server alone starts again: it stays sealed. After a restart of the machine it opens.
- AU6 (A) The helper: the key is never on a command line, the console cannot ask for it, a machine with a key file is refused, a strange answer gives no key.

## The setting "sign_in"

Tests: `tests/it/sign_in_rules.rs`. (A) is an attack.

- SR1 A vault without the row, as after an upgrade: both rules are off, the password sign-in works.
- SR2 (A) Without the Owner role (also an Admin), or without a fresh code: refused, nothing changes.
- SR3 Passwords only for emergency accounts cannot be switched on while neither Microsoft nor SAML is on, nor before an Admin or Owner has signed in through the provider that is on now; the answer says what is missing, and GET says it before.
- SR4 Switched on: the switching session stays, other sessions of refused ways end, a directory person and a local account without the Owner role get the generic refusal, the audit record names the reason, the local owner gets in.
- SR5 The last provider cannot be switched off while it is on; the refusal gives the reason.
- SR6 Each change is on record as `settings.sign_in` with before and after.
- SR7 (A) A damaged or lost row, and one that a recovery left unconfirmed, holds both rules, so nothing is looser than what may have been set.
- SR8 Twice the same change: no session more ends, the time of the switch stays.
- SR9 A value for `acr` that is empty, too long, has control characters, or more than ten values: refused.

## Periodic review of the access rights (tests/it/reviews.rs)

| Id | Case |
|---|---|
| RV1 | A review holds every grant; only an owner starts, decides, finishes and sets the interval; a second open one is refused |
| RV2 | "Remove" takes the right away at once; the last way in stays (same function as the page of the grants) |
| RV3 | Attack: an owner decides about a right of their own, direct or through a group, while there is another owner. Refused. Alone it works and is marked |
| RV4 | A right that changed since the review began is asked again, also after "keep"; the same old request twice is refused twice. Attack: taken away and given again, wider: the new one is asked too |
| RV5 | Not finished while a line is open; finished is final; the dashboard says when the next one is due |
| RV6 | Attack: a formula in a note or name. The table for a spreadsheet holds it as text |

## Description and tags, version labels, deletion in the console (tests/it/secret_labels.rs)

| Id | Case |
|---|---|
| SL1 | The list is narrowed by a tag (key, or key=value) and by words of the description; without a right nothing shows |
| SL2 | "Use this version again" moves AWSCURRENT, the old one gets AWSPREVIOUS. Attack: without the fresh code nothing changes; an unknown version is not found |
| SL3 | Own labels are put and taken. Attack: AWS labels, HTML and unknown keys are refused; a label is not taken from a version that does not have it. HTML in a tag comes back as the text that was sent |
| SL4 | Attack: no sign-in, no right, "reveal" only and "list" only change nothing, on each new route |
| SL5 | Attack: during a rotation AWSCURRENT does not move and the versions of the run are not touched (409 with a sentence) |
| SL6 | Deletion with a waiting time of 7 to 30 days: the day is in the answer, restore clears it. Attack: 6, 31, a word; "write" without "manage" |
| SL7 | Attack: "use again", a label put or taken and removal on top of another person's change get 409 and change nothing; the two version routes without If-Match are refused; removal without If-Match works as before |
## Requests for access (tests/it/access_requests.rs)

(A) is an attack.

- AR1 A person asks for a right on a folder for some hours with a reason; another owner or administrator approves with fewer hours: one grant for that person, it ends at now + hours, the audit record has the ids of the request and the ticket, the list shows the grant and the ticket. After the end the right is gone.
- AR2 (A) Own request, and a second identity of the same person: refused, no grant.
- AR3 (A) A machine cannot ask; a person without a role cannot decide; longer hours than asked; a system role or any unknown field in the request: refused, nothing is kept.
- AR4 (A) Decided twice, also two at once: one grant.
- AR5 Hours outside 1 to 720, a reason outside 5 to 500 signs, a ticket over 60 signs, no right, a folder with a bad form: refused. A folder that does not exist answers like one that does. The eleventh open request is refused.
- AR6 Withdrawn by the requester only; a request nobody decided ends after 7 days and cannot be approved. Others see only their own.
- AR7 The setting "a ticket is required": off at first; on, a request without a ticket is refused. A damaged row of it requires the ticket.
- AR8 (A) More than 20 requests of one person in 24 hours are refused, withdrawn ones included; in a full list the withdrawn and ended ones go first. A request of a local account that is switched off is not approved.

## Changes of settings (tests/it/config_changes.rs)

- CC1 Every PUT of a setting keeps {what, who, when, before, after, ticket, reason; the last two come as ?ticket= and ?reason=}; the audit record has its id; the same value again keeps nothing.
- CC2 (A) A secret is only "changed": a made-up password word is in no answer and not in the stored bytes.
- CC3 "Put back" applies "before" through the checked function of the PUT and is a change itself; refused (409) after a newer change and when the secret of "before" is no longer known.
- CC4 (A) Who reads (owner, administrator, auditor) and who puts back (owner, administrator, fresh code); a setting of an owner is not put back by an administrator.
- CC5 At most 1,000 records are kept, the newest.
- CC6 (A) A record that this version cannot read is left out of the list with a line in the log, and the next change is saved and recorded. Where the file itself is damaged a change is saved without the older records, and nothing is put back.
- CC11 (A) One damaged change that waits: the front page of an owner opens without its number and names the damage.
- CC7 A value over 64 KiB (metadata of a provider) is kept as its SHA-256; such a record is not put back.
- CC9 (A) No PUT below /settings goes past the record and the second person: every one is in the list, a new one too. The restore drill, the time the audit is kept and the numbers for a monitoring system wait for the second person like the others. A new token for the numbers is no setting: it is in the audit only.
- CC10 (A) The server for the copies outside and the interval of the group check are kept and wait like the settings below /settings. The SFTP password is in no record and no answer. A new key of the vault for that server is in the audit only.
- CC8 A new service, its trust and the pictures of the look are in the list, but cannot be put back: nothing of them can be saved again. The answer says what to do.

## Second person for settings (tests/it/config_changes.rs)

- SP1 Only an owner switches it, and only on while two people may decide, one of them an owner (A: two administrators alone could never ask to switch it off). Local accounts count only while they are enabled.
- SP2 With it a PUT answers 202 and changes nothing; another owner or administrator approves, then it is applied. The requester, and a second identity of the same person, cannot approve (A). Refuse and withdraw drop it.
- SP3 (A) The switch cannot be switched off by one person. An emergency account of an owner is not excepted.
- SP4 (A) Approved twice, also two at once: applied once. A waiting change whose setting changed since, or older than 7 days, is not applied.
- SP5 A restore under the switch waits too. A damaged row of the switch counts as on.
- SP6 (A) At the decision the person who asked must still have the role: groups as the directory gives them now, never the stored ones. A group of an identity provider, which nobody can ask, and a directory that does not answer give nothing. A local account that is switched off gives nothing.
- SP7 (A) A new service, the trust in its server and the accounts that are never changed wait too. An update that waited is applied although a check has made a new revision of the service.
- SP8 (A) A picture waits with its bytes: what is approved is what was uploaded; the decision and the refusal both wipe the copy. "Back to the delivered look" shows the pictures that go, and is not applied when one of them has changed since.
- SP9 (A) What nobody decided in 7 days is wiped from the store, with the password or picture in it.
- SP10 (A) Tenant and client id at Microsoft: an owner has to ask; an administrator can be the second person.
- SP11 A put back that only waits is not recorded as done.
- SP12 (A) A new address of a service needs a new check unless the person who asked is an owner; who approves does not count.

Not covered by the switch, one person is enough: the address, the network and the certificate of the vault (ACME, CSR, import), automatic unseal, to restore a backup, to confirm or remove what a recovery switched off, to delete a service, to probe or check one, the links and keys of Microsoft sign-in, rights and accounts (they have rules of their own).

## Network settings in the browser (routes/network.rs; tests/it/network.rs)

- NW1 An owner changes the address: the answer with the token comes before the machine changes anything; old and new settings are shown;
  a browser without a session confirms with the token and the machine is told on which address it arrived. Both steps are recorded.
- NW2 Nobody confirms: the settings before are shown again, and the token is worth nothing.
- NW3 Attack: an empty, wrong, cut or longer token, the token of an earlier change, the same token twice: refused with the same words, the
  change goes on waiting.
- NW4 Attack: the confirmation comes over the old address: refused, the change goes on waiting.
- NW13 Attack: the address stays and the gateway is wrong, and the confirmation comes over a connection from before the change, which still
  works while nobody can open a new one: refused, the change goes on waiting. Over a new connection it holds.
- NW14 A change of the network ends every open connection gently, so that the browser comes back over a new one.
- NW15 A network with DHCP, new or as before: refused, no record, with the way over the console. The form does not offer it.
- NW5 Everybody but an owner, and an owner without a fresh second factor: refused.
- NW6 Another change while one waits, also one of the console: refused. The change of the console cannot be confirmed here.
- NW7 An address in use by another machine, another network card, a value that the machine refuses, no change at all: refused, no record.
- NW8 A server without the helper of the appliance says so.
- NW9 The second person for settings is on: refused, with the way over the console. The switch is not passed by.
- NW10 The machine cannot use the settings: nothing waits, the token is worth nothing.
- NW11 The token is in no record.
- NW12 On the appliance (xtask vm-test, group CONSOLE): changed in the web, taken back without a confirmation, kept after it over the new
  address; the allowed networks stay as they were.

## Warnings that nobody is there to see (alarm.rs; tests/it/alarm.rs)
Every ten minutes the server looks at the warnings of the front page, without the ones that are only for a person.
- WA1 The certificate comes near its end and nobody signs in: the log server gets exactly one record `system.warning` with its code.
- WA2 The next looks write nothing, also when only the number in the text changes (days, percent, times). One that becomes
  critical is told once more. Machines whose names are numbers are told apart.
- WA3 A warning that goes away and comes back within a day is not told again; after more than a day it is.
- WA4 A sealed vault, one whose first shares are not confirmed, and one in a recovery (the list of what was told cannot be read, an owner
  has to be there) write nothing.
- WA5 The record and the list of what was told are one write: a warning is never noted as told without its record.
- WA6 `copy_off`: a vault with confirmed shares and no copy outside says so on the front page; with one set it is gone; switched off it is back.

## Control evidence (controls.rs, drill.rs, separation.rs, evidence.rs)
- V1 The chain is checked by the schedule once a day: result and time are kept, shown on the audit page and the first page, and
  are an audit record. A second look within the day does nothing. A sealed vault is left alone.
- V2 A broken chain, no check at all, or one older than 48 h (or from the future) is a warning.
- V3 The result of the schedule does not close the setup of an empty vault.
- V4 Drill: owner with step-up; administrator, person without a role and machine are refused. No backup: refused.
- V5 Drill with enough shares: counts of secrets, versions, grants, accounts and audit records; a record and an audit record;
  the vault in use is unchanged; no file of the drill is left.
- V6 Wrong share: refused, the drill still waits. Damaged file: failed record, nothing left. Too little room: failed record.
- V7 A second drill while one waits, and a drill while a restore waits: refused. Vault sealed in the middle: stops, nothing
  left. A stop of the process in the middle: the next start removes what it left.
- V8 Drill schedule 0 (off, default), 30, 90, 180 days; anything else refused; overdue is a warning on the first page.
- V9 Separation: each rule with its person; an administrator is refused; no line for a clean vault with two owners.
- V10 Evidence: owner and auditor with step-up; administrator, person without a role and machine refused; period from the
  future, reversed or over 400 days refused; a name that is a formula is guarded in every table; the SHA-256 list and the
  signature fit; no secret value in the file; an audit record; a table without data says so; a second request while a
  file is being made is refused; a file over the size limit is refused with a sentence; a period that begins before the oldest record says so.
- V11 Retention: default 7 years, 400 days to 10 years; it removes no record; a disk that will not hold it is a warning.
  Only an owner with step-up sets it, owner and auditor read it; a number out of bounds or no number is refused; the same
  number twice changes nothing else.
- V12 (tests evidence_gaps.rs) A damaged part of the audit log, accepted with shares, is named in index.html and its record is
  in chain_checks.csv. Every record of the period is in a table or is counted by its action in index.html.
- V13 The evidence checks the chain against the copy outside before it signs; a log that does not pass gets no file, with a
  sentence. The file says the time and result of that check and of the last one before it, and "not compared" when there is no copy to compare with.
- V14 The vault is sealed while a drill examines the copy: it stops at the next step. A share says whether it is for a drill; one meant for the other is refused before it is looked at; without the word it is meant for a restore.
- V15 A drill has a record when it starts and one when it ends, also when it is cancelled, replaced by a restore or run out. A drill that a restart of the server cut off has only the first one: its files are removed at the start, before the vault is open.
  A copy that cannot be removed is no good drill. The drills of the evidence come from the audit, not from the short list.
- V16 The working files of the evidence count in the temporary space.
