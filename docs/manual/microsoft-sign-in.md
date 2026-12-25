# Microsoft sign-in with an existing app registration

For administrators. The rules behind this text are in docs/adr/0001-oidc-existing-app-registration.md.

## Set it up
1. In Entra, open the app registration that you already have. Under Authentication add the platform **Single-page application** with the redirect address `https://YOUR-VAULT/signin/microsoft`. Change nothing else. The vault needs no client secret.
2. In the vault enter the tenant id and the client id. Both are GUIDs. Names such as "common" or a domain are refused.
3. Read the signing keys from Microsoft in your browser, or upload them as a file, and confirm them with your TOTP code.
4. Switch the Microsoft sign-in on. SAML must be off: only one of the two can be on.

If the registration requires assignment, assign the people who use the vault.

The registration is shared. Whoever controls one of its other redirect addresses can get sign-ins that are meant for the vault. That is why a Microsoft sign-in alone never opens critical secrets or settings. A registration that only the vault uses is safer; take one where you can.

## The first sign-in of a person
The person signs in at Microsoft and then once with their directory account: name, password and the TOTP code of the vault. Who has no code yet needs a one-time code from you and sets up the app on the way. From then on the two belong together, and the Microsoft sign-in is enough. The rights come from the directory groups at each sign-in, so a change of a group counts from the next sign-in.

- A directory account belongs to one Microsoft account only. If the person got a new Microsoft account, remove the old link first.
- You cannot make this link for somebody else. The person has to do it, because the Microsoft account gets the rights of the directory account.
- If a link looks wrong, remove it. The sessions of both sides are closed.
- A stolen password alone links nothing. If password **and** phone of a person were stolen, look at the link of that person as well: it stays when the password is changed and the code is reset.
- People who have no directory account cannot sign in this way while a directory is set up.

## Critical secrets and settings
They ask for the TOTP code of the vault. Who has none yet enrols it with a one-time code from an administrator.

## Signing keys
Microsoft changes its signing keys at times that nobody knows before. The vault has no internet, so the browsers of the administrators read the keys once a day and report them. This works only in a session in which the administrator gave the TOTP code of the vault. After a Microsoft sign-in that is not so: confirm something with the code, or sign in with the directory account.

A new key is accepted when two different administrators have reported it within 7 days, or when one administrator confirms it with a TOTP code. Both need the code of the vault; a step-up through SAML does not count. A key that Microsoft no longer lists is removed in the same way. Two break-glass accounts do not count as two administrators.

- **Alert "a new key was reported":** compare the fingerprint with the one that you see at Microsoft, then confirm it.
- **Alert "sign-in with an unknown key":** Microsoft may have changed the key. Open the key page as an administrator and read the keys again. Until then people sign in with the directory account.
- **You do not trust a key:** remove it. Every session that rests on it ends at once. It comes back only if an administrator confirms it with TOTP.

## When it does not work
- **Microsoft cannot be reached:** the browser needs access to login.microsoftonline.com. Use the directory sign-in, then the break-glass account.
- **The directory cannot be reached:** people with a linked account cannot come in through Microsoft either, because their rights cannot be read. Use the break-glass account.
- **The directory account is disabled, locked or expired:** the Microsoft sign-in is refused too.
- **Microsoft shows an error itself,** for example about a missing assignment or consent: the message stays at Microsoft and the vault does not see it. Assign the person, or give the consent, in Entra.
