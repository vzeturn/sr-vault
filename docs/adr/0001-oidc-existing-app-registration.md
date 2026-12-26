# ADR 0001: Microsoft sign-in with an existing app registration (OIDC), SAML as an option

Status: accepted. Changes D2 and D3 of docs/SPEC.md. Corrected on 2026-12-25, before the first release: linking needs password and TOTP, and a report of a key needs a session with the TOTP of the vault. After the security review of the same day: the names are compared before a link is made, reporters are looked at again, and accepting or removing a key needs a code in the call.

## Why
Many companies already have one app registration that several applications share, with a client secret in use. They must not have to create another one, change its tokens or touch its secret. SAML needs an enterprise application of its own.

## Decision
OpenID Connect, authorization code flow with PKCE, in the browser, as a single-page application. The administrator enters tenant id and client id. The vault never asks for a client secret.

The only change in Entra: add the redirect URI `https://<vault>/signin/microsoft` of the platform **Single-page application** to the existing registration. Existing redirect URIs, secrets, permissions and token settings stay as they are. The implicit flow is not needed. If the registration requires assignment, the users of the vault must be assigned.

1. The vault makes state, nonce and PKCE verifier, binds them to a browser cookie and sends the browser to the tenant's own authorize endpoint (never `common`). Scope: `openid profile` only. No refresh token, no access to Graph.
2. The page `/signin/microsoft` redeems the code at Microsoft from the browser and posts only the ID token to the vault. Only this page may connect to login.microsoftonline.com (CSP); it loads nothing else from outside.
3. The vault checks: RS256 only, key id known and accepted, issuer and `tid` of the configured tenant, `aud` = client id, version 2.0, exp, nbf, iat, nonce used once, cookie of the same browser. The person is `tid` + `oid`, never name or mail address.

The vault itself never contacts Microsoft.

## Signing keys without internet
Microsoft changes its signing keys without a fixed schedule. The vault cannot fetch them, and a key brought by an ordinary user must not be trusted: whoever can add a key can sign in as anybody.
- Setup: the browser of the administrator reads the keys from Microsoft (address with `appid`, because an application can have keys of its own) and an owner confirms them with a TOTP code of the vault that is typed for this and sent in the same call. A step-up of a few minutes ago is not enough: a stolen session must not leave a key behind.
- An owner chooses the registration: the tenant id and the client id are changed by an owner only, because they decide whose keys count.
- Renewal, only next to a key that an owner has accepted: the browser of every administrator who gave the TOTP of the vault in the open session reads the keys once a day in the background and reports them. A new key is accepted when two different administrators, at least one of them an owner, reported the same key from such sessions, which must not rest on that key, or when an owner confirms it with a TOTP code in the call. Without any accepted key two reports open nothing: the first key, also the first one after all were removed, needs the code of an owner. For a report the code may be older.
- **Why an owner.** Owner and administrator are different ranks (docs/SPEC.md), and whoever brings in a key can sign in as anybody, also as an owner. If administrators alone could accept a key, each of them, or two of them, would be an owner. So two administrators without an owner open nothing: the key stays reported, and the list says that an owner has to accept it. Who is an owner is asked at the moment of the last report, for everybody who reported, and never read from the report.
- A report counts only as long as its author is an administrator. When a report arrives, everybody who reported before is looked at as they are now: role, directory account, factor, link, key of their own sign-in. Whoever lost one of these loses the open reports, and they do not come back with the role. The reports are also dropped at once when access is withdrawn or a factor is reset. While the directory does not answer about a person, the report of that person does not count and is not lost.
- Rights that only a token or a SAML assertion names cannot be looked up later. Reports of such a person count only if the policy names the identity itself.
- A key that is accepted stays when one of its two reporters is withdrawn later. An administrator can remove it.
- Accepting a key also asks the directory whether the owner still is one, and is refused while it is silent. A break-glass owner can accept at any time. Removing a key always works and needs only an administrator, because it closes something and opens nothing.
- Only the TOTP of the vault counts here. A session without it is refused, and nothing of its report is noted. The reason: whoever controls a redirect URI of the shared registration can obtain Microsoft sign-ins of two administrators, report a key of their own with them, and then sign in as anybody. A step-up through SAML does not count either.
- Each acceptance is audited and raises a notice. A key that Microsoft no longer lists is removed when two administrators reported a list without it; one administrator can remove a key at once, with a TOTP code in the call. Either way every session, ticket, waiting link and report that rests on the key ends with it.
- A sign-in with an unknown key is refused, the page offers the directory sign-in, and administrators get an alert, once in ten minutes for each key id. Above 50 different ids in that time there is one alert for all of them.
- Optional, off by default: the vault fetches only the keys itself through a proxy or a firewall rule to login.microsoftonline.com. Upload as a file is always possible.

## Rights without changing the tokens
Groups are not taken from the token, since switching them on would change the tokens of every other application of the registration. At the first Microsoft sign-in a person signs in once to the directory account in full: password over LDAPS **and** the TOTP of the vault. Who has no TOTP yet enrols it with the one-time code that an administrator issues. That links `tid` + `oid` to the objectGUID for good and opens a session of the directory account. From then on Microsoft sign-in is enough, and rights come from the groups in the directory at that moment. A disabled directory account closes the way in, also when Microsoft still accepts it. Without a directory, rights are given to the person by an administrator. App roles in the token are read if present.

A password alone must not link anything: with a stolen one somebody could tie an own Microsoft account to the directory account of another person, come in without a TOTP, and keep that way in after the password was changed. For the same reason an administrator cannot make this link by hand, only remove it: whoever has the Microsoft account gets the rights of the directory account. One directory account has at most one Microsoft account. If the key of the Microsoft sign-in, the factor or the account is taken away between password and code, no link stays.

## Whose Microsoft account it is
The password and the code prove the directory account. They do not prove that the Microsoft account belongs to the same person: somebody else may be signed in at Microsoft on this computer, and through the shared registration a token of another person can be obtained. That other person would then work in the vault under the wrong name. Therefore:

- **People who are signed in at Microsoft get in without a question.** The ordinary sign-in sends no `prompt`. When a link is needed, the page shows the Microsoft name and offers "use another account", which starts again with `prompt=select_account`.
- **The names are compared before the link.** `preferred_username` must be equal to the userPrincipalName or to the mail address of the directory account. Upper and lower case count as equal, nothing else does: only plain ASCII names are compared, so no look-alike letters. An administrator can set pairs of suffixes that count as equal, for example `corp.example` and `example.com`; the part before the @ must still be the same, and pairs do not chain.
- **Other names wait for an administrator.** If the names differ or the one at Microsoft is missing, the person gets the session of the directory account, as password and code were right, but no link. A request waits for 3 days, one for each directory account, and raises an alert. An administrator who is proved to be another person confirms it for exactly this pair of `tid` + `oid` and objectGUID, with a TOTP code in the call. A link hands the rights of one name to the other, so when one of the two is an owner, or an emergency account, only an owner confirms it. Refusing one needs an administrator. A break-glass account cannot confirm, because it proves nobody. Reset factor, removed key, disabled account or a link made meanwhile end it.
- **The name is a brake and never a proof.** It decides only whether a second person has to look. Who somebody is stays `tid` + `oid`, and a changed name changes nothing about an existing link.
- The ticket for the link works only in the browser that came back from Microsoft. Its cookie is renewed with the ticket.

## Guessing codes, and switching off
- Whoever has only the Microsoft account of a person can try TOTP codes in that session. Five wrong codes in a row end the session. These codes are counted apart: after 50 of them the way through Microsoft stops taking codes until an administrator unblocks the factor. The sign-in with the directory account neither waits nor closes because of them.
- When the Microsoft sign-in is switched off or the tenant or client id changes, the sessions that came through it are closed.
- Locking the directory account, also through wrong passwords, closes the way through Microsoft too. That is intended: the directory decides.

## Limits to tell users
- The registration is shared. Whoever controls one of its redirect URIs can obtain ID tokens that are meant for the vault. Therefore a Microsoft sign-in alone never opens critical secrets or settings: step-up uses the TOTP of the vault. The setup screen says so and recommends a registration of its own where that is possible.
- The browser needs internet access to login.microsoftonline.com. Without it: directory sign-in, then break-glass.
- SAML stays available for those who prefer it. Only one of the two is active.

## For the server and the UI
New calls of `sv_auth::signin::SignIn` and the refusals that are new or have a special meaning there. The code is `AuthError::refusal()`, for the audit and the server. The browser gets `AuthError::public_code()`: the same code, but `sign_in_refused` for those with a star, which would tell a stranger too much, and `sign_in_unavailable` for `Unavailable`. "Code" is the TOTP code of the vault in the same request.

| Call | Who | Answer | Refusal code | What the page does |
|---|---|---|---|---|
| `oidc_start(ip, browser, path, account)`, `AccountChoice::SignedIn` or `Ask` | everybody | address and cookie | | `Ask` only behind "use another account" |
| `oidc_finish(state, id_token, browser)` | everybody | session, or `LinkNeeded` with ticket, `set_cookie` and Microsoft name | `oidc_key_unknown` | send `set_cookie` in any case; show the name; on refusal offer the directory sign-in. The error is `OidcRefused`: write its `identity` to the audit |
| `oidc_link(ticket, browser, name, password, ip)` | holder of the ticket | first factor; `link` has the Microsoft name and `needs_administrator` | `oidc_browser_mismatch`*, `ticket_invalid`* | begin again at Microsoft |
| | | | `person_conflict` | an administrator has to remove the old link first |
| `second_factor`, `enrol_confirm` after it | the same | session; `NewSession.link` is `Made` or `Waiting { ends_at }` | `person_conflict`, `ticket_invalid`* | show both names before the code is typed; for `Waiting` say until when |
| `oidc_link_requests(token)` | administrator | waiting links with both names and identities | `not_administrator` | list for administrators |
| `oidc_confirm_link(token, code, microsoft, account, ip)` | another administrator; the server asks for an owner when a name is one | link is made | `approver_is_requester`, `persons_not_linked` | another administrator with a directory account has to do it |
| | | | `link_request_unknown` | over; the person signs in again |
| `oidc_refuse_link(token, microsoft, account)` | administrator | true if it waited | `not_administrator` | |
| `oidc_keys(token)`, `oidc_read_keys(token, list)` | administrator | keys with fingerprint, state, reporters | `not_administrator` | |
| `oidc_report_keys(token, list)`, async | administrator whose session had a code | changes | `vault_totp_required` | silent; send it after the next code |
| | | | `not_administrator`, `totp_not_enrolled`* | silent; the open reports of this person are gone |
| `oidc_accept_keys(token, code, fingerprints, list, ip)`, async | owner (`not_owner`) | keys that are new | `bad_totp`*, `totp_replayed`*, `two_codes_needed` | ask for the code again, for `two_codes_needed` for two in a row |
| | | | `directory_silent` (`Unavailable`) | try later or use a break-glass account |
| `oidc_remove_key(token, code, fingerprint, ip)` | administrator | true if it was there | as above | |
| `step_up_totp` in a Microsoft session | everybody | session | `session_invalid`* after five wrong codes | sign in again |
| | | | `factor_blocked` | sign in with the directory account, or an administrator unblocks |
| `withdraw(identity)` | server | | | call it whenever a role is taken away |
| `close_unbacked_sessions()` | server | number | | `SignIn::new` does it; once more when an instance with the old settings has ended |

New settings: `OidcSettings.equal_suffixes`. New alerts: `link_requested`, `link_refused`, `microsoft_codes_blocked`, `signing_keys_unknown`; `persons_unlinked` without `by` means that the vault undid a link that could not stay.

## Test cases
Token of another application, tenant, version or with `common`; alg none, HS256 with the public key, RS384; unknown, removed and not yet accepted key; key reported by one administrator twice, by an ordinary user, by a session that rests on that key, by an administrator without the TOTP of the vault, by one with a step-up through SAML only, by one who was withdrawn before the second report; acceptance without a code in the call; name at Microsoft different, missing or made of look-alike letters; confirmation by the person, by a break-glass account and for another pair; ticket for the link in another browser; wrong codes in a Microsoft session; nonce missing, reused or from another browser; state swapped; expired and future token; same name with another `oid`; link refused with a wrong password, with the right password and no or a wrong code, by the hand of an administrator, for a linked account, for a disabled account; directory down at a sign-in that is already linked (refused, no cached rights); hostile return path; response with an error from Microsoft; consent or assignment missing shown in plain words.
