# ADR 0001: Microsoft sign-in with an existing app registration (OIDC), SAML as an option

Status: accepted. Changes D2 and D3 of docs/SPEC.md.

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
- Setup: the browser of the administrator reads the keys from Microsoft (address with `appid`, because an application can have keys of its own) and the administrator confirms them with step-up.
- Renewal: the browser of every signed-in administrator reads the keys once a day in the background and reports them. A new key is accepted when two different administrators reported the same key from sessions that do not rest on that key, or when one administrator confirms it with TOTP. Each acceptance is audited and raises a notice. A key that Microsoft no longer lists is removed the same way; one administrator can remove a key at once.
- A sign-in with an unknown key is refused, the page offers the directory sign-in, and administrators get an alert.
- Optional, off by default: the vault fetches only the keys itself through a proxy or a firewall rule to login.microsoftonline.com. Upload as a file is always possible.

## Rights without changing the tokens
Groups are not taken from the token, since switching them on would change the tokens of every other application of the registration. At the first Microsoft sign-in a person proves the directory account once with its password over LDAPS. That links `tid` + `oid` to the objectGUID for good. From then on Microsoft sign-in is enough, and rights come from the groups in the directory at that moment. A disabled directory account closes the way in, also when Microsoft still accepts it. Without a directory, rights are given to the person by an administrator. App roles in the token are read if present.

## Limits to tell users
- The registration is shared. Whoever controls one of its redirect URIs can obtain ID tokens that are meant for the vault. Therefore a Microsoft sign-in alone never opens critical secrets or settings: step-up uses the TOTP of the vault. The setup screen says so and recommends a registration of its own where that is possible.
- The browser needs internet access to login.microsoftonline.com. Without it: directory sign-in, then break-glass.
- SAML stays available for those who prefer it. Only one of the two is active.

## Test cases
Token of another application, tenant, version or with `common`; alg none, HS256 with the public key, RS384; unknown, removed and not yet accepted key; key reported by one administrator twice, by an ordinary user, by a session that rests on that key; nonce missing, reused or from another browser; state swapped; expired and future token; same name with another `oid`; link refused with a wrong password, for a linked account, for a disabled account; directory down at a sign-in that is already linked (refused, no cached rights); hostile return path; response with an error from Microsoft; consent or assignment missing shown in plain words.
