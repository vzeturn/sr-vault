# ADR 0005: a recovery trusts nothing from the file

Status: accepted, changed after the fourth review (R1). Extends sections 3 and 4 of the specification. The name of this file is from the first version, which let the audit chain prove rows.

## Context
Somebody who can write the database file cannot read or make rows, but can put old rows back. Single old rows are found by the state proofs. When the proofs themselves are damaged, the vault opens in the recovery state and people with recovery shares accept what is stored. Until now this took over everything in the file. An attacker only had to remove one proof: a removed grant, a protection that was switched off, an automatic unseal that was disabled or a set of shares of his own came back through the recovery, and nothing named it.

In the same way one damaged audit record stopped export and removal for ever, until the disk was full.

## Decision
**Recovery.** Nothing from the file is trusted, whatever its head or its audit chain say. The recovery shares are the only proof.
- Every grant is switched off and gives nothing. Every secret gets reason, approval and the highest sensitivity, and programs get nothing. Every lasting row of the key-value collection (settings, accounts, machines: every row without an end date) is switched off: nobody finds it until an owner confirms it. Requests, releases and rows with an end (sessions, codes) are removed.
- The people with the shares always name an owner. A call without one is refused and changes nothing.
- Automatic unseal is off, and new shares that wait are dropped. Shares count only when they open the root key of this vault.
- The answer, the list `unproven` and one audit record each name what is off. An owner confirms or removes each one. The protection of a secret stays up after that and goes down only in the usual way (ADR 0003).
- The list also says what the audit chain holds about a row: nothing against it, changed later, removed later. Each record of a change of a grant, a secret or a lasting row holds an HMAC of the row after the change, or says that the row is gone. This helps the owner to find an old row. It gives no right, and "nothing against it" is no proof. Records from the plain spool are not used.
- A lasting row that is known to be gone stays known as lost, with its name or without. When the old proofs cannot be used and the audit chain is not whole, nobody can say whether a row is gone. The accept then says so and leaves one entry without a name. Until an owner has looked the settings through and removes it, a setting that is not there is an error and not "never set". With such an entry in the core nobody could get an account or a second factor. So the step that names the new owner puts a mark into the settings first and then removes the entry; the mark stands on the same list and means the same for the settings. This also covers a collection in which no row and no record is left, because the server tells the core at the opening which of its collections have lasting rows.
- The same holds in every state in which the console accepts, also when it was only a wrong clock.

**Damaged audit records.** The console can accept a damaged part with recovery shares. This gets a record of its own. The part stays in a list in the encrypted head row with a hash over what is stored there, so a later change in it is a new fault. Verification names the parts, and the signed first line of an archive lists them; nothing else may be missing from it. Damaged checkpoints cannot be used one by one: a new row of checkpoints starts.

## Consequences
- After every accept an owner has to go through all grants, secrets, settings, accounts and machines. This is rare, and the alternative is to trust an attacker. A restore of a whole, authentic backup does not need the accept and switches nothing off.
- The owner that the people with the shares name gets in only when the console confirms or makes his way to sign in, because all local accounts and settings are off; the server has to offer this in the same step.
- Programs get nothing after an accept until their grant, their machine and their secrets are confirmed.
- The core writes a record of its own ("collection.write") for a change of a lasting row that comes without an event, so that no change is without a mark. Data that changes often and may be lost needs an end date, otherwise it fills the audit chain. Collection and key come into the audit chain, so a key must not be a secret.
- A copy of the whole file from an earlier time is still consistent in itself. Only the copy of the records that is kept outside shows it.

## Not chosen
- Letting the audit chain prove rows, when it is read to its end and the last record of a row fits (the first version of this decision). Whoever has an older copy of the file has an old head, old records, old checkpoints, old grants and old accounts that are all genuine and fit each other. Put back beside the newer secrets they passed as proven, and an owner who was removed long ago was an owner again. Inside the file nothing can show that a head is the newest one, so no further condition repairs this.
- Taking settings and accounts over and only counting them: an account that was removed or an old password came back, and only a number said so.
- Listing doubtful rows but leaving them on: the attacker has the values before anybody reads the list.
- Closing the vault until every row was looked at: the owner could not turn on the important programs first.
- Restoring rows from the audit chain: it holds no values and no complete rows, on purpose.
