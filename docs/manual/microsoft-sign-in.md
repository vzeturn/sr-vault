# Microsoft sign-in with an existing app registration

For administrators. The rules behind this text are in docs/adr/0001-oidc-existing-app-registration.md.

## Set it up
1. In Entra, open the app registration that you already have. Under Authentication add the platform **Single-page application** with the redirect address `https://YOUR-VAULT/signin/microsoft`. Change nothing else. The vault needs no client secret.
2. In the vault enter the tenant id and the client id. Both are GUIDs. Names such as "common" or a domain are refused.
3. Read the signing keys from Microsoft in your browser, or upload them as a file, and confirm them with your TOTP code.
4. If the names at Microsoft end differently from those in your directory, for example `ann@example.com` and `ann@corp.example`, enter the two endings as a pair that counts as equal. Take only endings that belong to your company.
5. Switch the Microsoft sign-in on. SAML must be off: only one of the two can be on.

If the registration requires assignment, assign the people who use the vault.

The registration is shared. Whoever controls one of its other redirect addresses can get sign-ins that are meant for the vault. That is why a Microsoft sign-in alone never opens critical secrets or settings. A registration that only the vault uses is safer; take one where you can.

## The first sign-in of a person
The person signs in at Microsoft and then once with their directory account: name, password and the TOTP code of the vault. Who has no code yet needs a one-time code from you and sets up the app on the way. From then on the two belong together, and the Microsoft sign-in is enough. The rights come from the directory groups at each sign-in, so a change of a group counts from the next sign-in.

- A directory account belongs to one Microsoft account only. If the person got a new Microsoft account, remove the old link first.
- Before the code is typed the page shows the Microsoft account and the directory account. If the wrong Microsoft account is signed in on this computer, choose "use another account".
- If the two names do not match, nothing is linked yet. The person can work with the directory account, and the link waits for you for 3 days.
- You cannot make this link for somebody else. The person has to do it, because the Microsoft account gets the rights of the directory account.
- If a link looks wrong, remove it. The sessions of both sides are closed.
- A stolen password alone links nothing. If password **and** phone of a person were stolen, look at the link of that person as well: it stays when the password is changed and the code is reset.
- People who have no directory account cannot sign in this way while a directory is set up.

## Links that wait for you
You get an alert when a link waits. It shows two names: who is signed in at Microsoft, and whose password and code were given.

**Ask the person before you confirm, and not by a message that anybody could have sent.** Example: the link says `bob@example.com` at Microsoft and Ann in the directory. If Ann did this on Bob's computer, Bob would from then on work in the vault as Ann. Refuse it, and Ann tries again with her own Microsoft account. If Ann was married last week and Microsoft still has her old name, confirm it with your TOTP code.

You cannot confirm your own link, and a break-glass account cannot confirm any. If one of the two accounts is an owner, only another owner with a directory account can confirm the link. Refusing needs no owner.

## Critical secrets and settings
They ask for the TOTP code of the vault. Who has none yet enrols it with a one-time code from an administrator. In a Microsoft session five wrong codes in a row end the session. After many wrong codes you get an alert: somebody may be using the Microsoft account of that person. The directory sign-in still works; unblock the factor when you know what happened.

## Signing keys
Microsoft changes its signing keys at times that nobody knows before. The vault has no internet, so the browsers of the administrators read the keys once a day and report them. This works only in a session in which the administrator gave the TOTP code of the vault. After a Microsoft sign-in that is not so: confirm something with the code, or sign in with the directory account.

A new key is accepted when two different administrators have reported it within 7 days and at least one of the two is an owner, or when an owner confirms it with a TOTP code. Two administrators without an owner are not enough: the key then waits for an owner. The first key of an app registration always needs an owner who confirms it with a TOTP code, and only an owner can change the tenant ID and the client ID. Both need the code of the vault; a step-up through SAML does not count. A report counts only while its author is an administrator, and not while the directory does not answer. A key that Microsoft no longer lists is removed when two administrators have reported that; this needs no owner. Two break-glass accounts do not count as two administrators.

- **Alert "a new key was reported":** compare the fingerprint with the one that you see at Microsoft, then an owner confirms it.
- **Alert "sign-in with an unknown key":** Microsoft may have changed the key. Open the key page as an administrator and read the keys again. Until then people sign in with the directory account.
- **You do not trust a key:** remove it. Every session that rests on it ends at once. Accepting and removing ask for a TOTP code each time, also right after your sign-in. It comes back only if an owner confirms it with TOTP.

## Require single sign-on and a second factor
An owner finds the two switches under Settings, below the Microsoft or SAML sign-in. They can be switched on once an administrator or an owner has signed in through the provider. "Sign in only through the identity provider" refuses directory and local passwords, except for local accounts with the Owner role: keep one and try it, because it is the way in when the provider does not answer. It signs out the others who used a password, and the last provider cannot be switched off while it is on. "The second factor must be proved" opens a session only when the signed answer of the provider says that a second factor was used (OpenID Connect: `amr` holds `mfa`, or `acr` or `acrs` holds a value that the owner named through `PUT /api/v1/settings/sign-in`; SAML: the multiple authentication value or the REFEDS MFA context). Otherwise the vault asks for the code of its own authenticator app. It does not end sessions that are already open.

A version of the server before 0.2701.9 does not know the two switches: after going back to one, both rules are off without a word. Set them again after the next update.

## When it does not work
- **Microsoft cannot be reached:** the browser needs access to login.microsoftonline.com. Use the directory sign-in, then the break-glass account.
- **The directory cannot be reached:** people with a linked account cannot come in through Microsoft either, because their rights cannot be read. Use the break-glass account.
- **The directory account is disabled, locked or expired:** the Microsoft sign-in is refused too.
- **Microsoft shows an error itself,** for example about a missing assignment or consent: the message stays at Microsoft and the vault does not see it. Assign the person, or give the consent, in Entra.
