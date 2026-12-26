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
