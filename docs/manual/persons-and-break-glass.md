# People, break-glass accounts and approvals

For administrators. The rules behind this text are in docs/SPEC.md section 5.

## One directory account per person
Give the rights in the vault to exactly one directory account per person. The vault cannot know that two accounts of the same directory belong to one person: it treats them as two people. Somebody who has a normal and an administrator account with vault rights on both could approve their own request. Choose one of the two accounts, and give the other one nothing.

If people sign in through SAML and through the directory, let the identity provider send the objectGUID of the directory account as a claim and enter its name in the settings. The vault then knows that both are one person. Without the claim an administrator can link the two by hand.

## What a link by hand does
A link says "these two are the same person". They share one second factor, and neither can approve what the other requested. A link never proves that somebody is a different person, so it does not make an approval possible that was refused before.

If a link was wrong, remove it. The sessions of both sides are closed. If the second factor was enrolled through the link, it is reset as well: the owner of the account then enrols again with a new one-time code of an administrator.

## Break-glass accounts cannot approve each other
One administrator can make two break-glass accounts alone, so two of them never count as two people. A break-glass account cannot approve the request of any other break-glass account, directory account or SAML account, and they cannot approve its requests.

Plan for this: while the directory and the identity provider are both down, nobody can approve anything. Secrets that you need in such an emergency must not demand an approval, or the people who approve must have directory accounts that work when the identity provider does not.

## When the vault asks a break-glass account for two codes
After 50 wrong codes in a row, or while somebody else is trying codes on the account, one code is not enough. Type the code that the app shows, wait up to 30 seconds for the next one, and type that too. The account is never closed and there is no waiting time, so nobody can keep you out this way. If the vault refuses, it does not say which code was wrong; start again with two new ones.

Being asked for two codes, the alert after 10 wrong codes, or a number of wrong codes at the sign-in that you did not type means: somebody has the password of the account. Change it.

Other accounts are blocked after 50 wrong codes in a row. An administrator unblocks the factor, or resets it if the phone is gone.

## Clock of the identity provider
For a confirmation with SAML the identity provider must have asked the person after the vault sent the request. The vault accepts a difference of 60 seconds between the clocks; the setting goes from 0 to 120 seconds. If confirmations are refused with "step_up_too_old", look at the measured difference in the log and correct the clocks (the same time source for both). Make the setting larger only until that is done.
