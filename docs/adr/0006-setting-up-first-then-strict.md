# ADR 0006: setting up first, then strict

Status: accepted (decision of the owner, 2026-12-28). Extends sections 5 and 13 of the specification. D1 to D10 stay as they are.

## Context
The vault was strict from the first minute. The first owner was asked for a "one-time code of an administrator" where there was no administrator. It was in truth the setup code, no page said so, and it ended after 24 hours. After that only the key shares helped, under a menu line about a lost recovery code. A wrong clock, a closed browser or a lost phone during the setup had no way on. And an only owner who lost the phone later was refused by the recovery on the console, because "an owner can sign in".

## Decision
### Phase 1: setting up
- It lasts from the first start until the owner presses "Finish the setup". It has no time limit.
- The vault holds nothing in this phase: secrets, machines, grants, further accounts, settings, backups and applications answer `setup_not_finished`. So whoever holds the setup code can take over nothing but an empty vault.
- The one guard is the setup code. It stays on the console during the whole phase and may be used again. With it the first owner sets up the second factor, makes the owner account anew (forgotten password, lost phone), sets a wrong clock, or starts again from nothing. How far the clock is off is told only in the call that completes an enrolment, because every other caller could use it to guess a code of a factor in use; for them the pages compare the time of the vault with the clock of the browser. The password alone never sets up a second factor, in this phase neither.
- Starting again puts the old file beside the new one, as a restore does. Nothing is deleted.
- The server keeps the list of steps and shows what is done: key shares typed back, owner signed in with the second factor, vault opened again after a restart, owner signed in once more after it.

### Phase 2: strict
- It begins when the owner, with a fresh second factor, finishes the setup. The server refuses while a step is missing and names it.
- From then on the setup code is gone, only a code of an administrator lets a further person set up a second factor, and secrets can be stored. There is no way back into phase 1.
- A change that would leave no owner who can sign in is refused.

### Where the phase is kept
- In the vault: a lasting row `setup/phase`, in the audit chain. The file of the setup code follows it: at each opening the server makes or removes the file.
- Phase 1 holds only when the row says so AND the vault holds nothing beyond what the setup made. A row that is damaged, switched off by a recovery or in doubt means phase 2.
- A vault of an earlier version has no row. It is in phase 1 only if it holds nothing beyond what the setup made and its owner never had a second factor. Otherwise it is in phase 2. So an installation that is stuck shows its setup code on the console after the update.
- Finishing removes the file first and writes the row after it. If it stops in between, the next opening makes a new code.
- A restored vault brings its own phase; the code file of the machine goes when the restored file is put in place.

### The way back of an owner in phase 2
A new step on the console, "Owner lost the phone or the password": enough key shares, the name of an existing emergency account with the role owner, a new password. The old password, second factor and sessions of this account end; the console shows an enrolment code once. Nothing else is switched off. It is recorded and raises an alert.

## Why this is safe enough
- Whoever has enough shares already has the root key, and thus everything. The step gives them nothing new, but it leaves a record. ADR 0003 uses the same way. That holds only while the people with the shares are there: what they typed is wiped after five minutes without a key and after five refused names.
- The full recovery (ADR 0005) keeps its rule: it is refused when an owner can sign in. One case is added: when no emergency account is left that the owner step could take, it is open, or with a lost record of that account both steps would refuse the people with the shares. One rule in the server decides on both steps, and the console offers what it says.
- In phase 1 there is nothing to steal. What an attacker with the setup code could do is become owner before the owner does. The owner sees it at once: the own sign-in no longer works, and starting again removes the stranger. So the finish asks for a sign-in after the restart.

## Not chosen
- A longer life of the setup code only: it does not help after a lost phone or a wrong clock, and the code would open a vault with secrets in it.
- Printed recovery codes for the second factor: one more secret to lose, and the shares do the same.
- Allowing secrets in phase 1 with a warning: then the setup code would open real secrets.

## Consequences
- Phase 1 needs one restart. Without a TPM the shares are typed again after it; that is the proof that they work.
- An earlier installation that is sealed and whose shares are lost cannot be opened by anybody. It has to be installed again.
