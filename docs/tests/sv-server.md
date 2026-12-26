# Test cases: sv-server

Written before the code. "Refused" always means: a fixed code and sentence, no value, no name, and a record or a counted
refusal in the audit chain. The tests talk to a server in the same process over real TLS connections
(crates/sv-server/tests/it); small parts have unit tests next to the code.

## Start and life cycle (foundation.rs, setup.rs, tls.rs, config.rs)
- F1 First start: CA and certificate are made, setup code exists, health works, status says "not set up", placeholder page.
- F2 Second start: same CA and certificate. New name: new certificate of the same CA.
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
- MS8 Reading and changing: owner and administrator change, the auditor reads (table.rs walks this). A change needs a fresh code.
- MS9 Switching off, another tenant and another client end the Microsoft sessions at once; emergency and directory sessions go on.
- MS10 A stored setting that is broken switches off this way in only: the emergency account comes in.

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
- MS29 The ticket of the link: refused in another browser, a second time, with a wrong password (recorded, never the name typed).
- MS30 Wrong code after the right password: not linked.

Keys
- MS31 Reported by one administrator: opens nothing. Reported by a second one or accepted with a code: opens. An operator, a session
  without the code of the vault and a wrong code change nothing.
- MS32 The decision names the fingerprint that was on the screen and the id of the key: they must belong together.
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
- S7 Machines: credentials shown once; an administrator cannot take over a machine that can read more than they can.
- S8 Audit: filters, pages, export verifies, change of a byte is found.

## AWS endpoint (aws.rs, aws_sdk.rs)
- W1 Every operation through the AWS CLI and through boto3 in containers (run by hand).
- W2 Wrong key, changed body, old date, repeated request, missing token: the names of AWS errors.
- W3 Unknown operation, wrong content type, broken JSON.
- W4 Names, stages, version ids, binary values, page tokens like AWS.
- W5 Every operation without a grant: refused and recorded. With one: recorded as the table says. Storage fails: no value.
- W6 Machine switched off, moved to another address, or with renewed credentials: nothing opens.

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
- K14 After the exchange nobody can set up or open the vault of this process. After the restart the dashboard says for a day that old
  rights and accounts are back.
- K15 Shares of strangers: one address loses only its own sets, and many addresses never push out a set that is there.
- K16 The old vault gets a second name before the exchange, also when a file with that name exists. A file that cannot be looked at stops
  the start; it does not count as "no restore".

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

## Browser (browser.rs, run by hand)
The built interface in a Chromium against `sr-vaultd` as a process of its own:
`SV_UI_DIST=<dist> SV_TEST_BROWSER=<chromium> cargo test -p sv-server --test it browser:: -- --ignored --nocapture`.
- B1 Setup with the code of the console: five shares shown once, three typed back.
- B2 Restart: the vault is sealed, three shares open it.
- B3 Emergency access: the setup code lets the owner enrol TOTP; signed out and in again with password and code, a wrong code is
  refused.
- B4 The owner has no right on a folder until one is given, and gives it on the page for access.
- B5 Secret made; its value is not on the page before it is asked for with a reason, then it is shown unchanged.
- B6 Both are in the audit log with person, name and reason, without the value.
- B7 No request to another host, no break of the content policy, no exception, no error answer that is not known here.

## Load (flood.rs, run by hand)
An application reads its secret from a second address, with a token over an open connection and as an AWS client with a new
connection each time; a person signs in. n >= 30 each, median and p95, before, during and after. The server is a process of
its own on real files with the limits of an installation.
- L1 Sign-in flood from one address.
- L2 Sign-in flood from a new address with every request.
- L3 L1 with idle connections, slow headers and slow bodies.
- L4 HTTP/2 streams that are reset at once.
