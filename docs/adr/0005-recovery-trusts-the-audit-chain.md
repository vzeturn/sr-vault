# ADR 0005: a recovery trusts only the audit chain

Status: accepted. Extends sections 3 and 4 of the specification.

## Context
Somebody who can write the database file cannot read or make rows, but can put old rows back. Single old rows are found by the state proofs. When the proofs themselves are damaged, the vault opens in the recovery state and people with recovery shares accept what is stored. Until now this took over everything in the file. An attacker only had to remove one proof: a removed grant, a protection that was switched off, an automatic unseal that was disabled or a set of shares of his own came back through the recovery, and nothing named it.

In the same way one damaged audit record stopped export and removal for ever, until the disk was full.

## Decision
**Recovery.** It is a state in which nothing from the file is trusted except what the audit chain proves.
- Each record of a change of a grant, a secret or a lasting row of the key-value collection (settings, accounts, machines: every row without an end date) holds an HMAC of the row after the change, or says that the row is gone. The key belongs to the audit keys. Records from the plain spool prove nothing.
- A row is proven when its last record fits it and no record is missing or damaged from there to the end of the chain. When the head row is lost, the end may be cut off: then nothing is proven, also not by older records in a later recovery.
- Grants without proof give nothing. Secrets without proof get reason, approval and the highest sensitivity, and programs get nothing. Lasting rows of the collection without proof are switched off: nobody finds them until an owner confirms them. Requests, releases and rows with an end (sessions, codes) are removed.
- Automatic unseal is off, and new shares that wait are dropped. Shares count only when they open the root key of this vault.
- The answer, the list `unproven` and one audit record each name what is not proven and why: nothing about it, changed later, removed later. An owner confirms or removes each one. The protection of a secret stays up after that and goes down only in the usual way (ADR 0003).
- Owners come from the people with the shares: when no owner is proven, the call needs the name of one.
- The same rule holds for single damaged rows when the state is accepted because of a wrong clock.

**Damaged audit records.** The console can accept a damaged part with recovery shares. This gets a record of its own. The part stays in a list in the encrypted head row with a hash over what is stored there, so a later change in it is a new fault. Verification names the parts, and the signed first line of an archive lists them; nothing else may be missing from it. Damaged checkpoints cannot be used one by one: a new row of checkpoints starts.

## Consequences
- After a damaged head row an owner has to go through all grants. This is rare, and the alternative is to trust an attacker.
- Grants whose records were exported and removed count as not proven. Exports usually happen after 400 days.
- After a damaged head row all settings, local accounts and machines are off as well. The owner that the people with the shares name gets in only when the console confirms or makes his way to sign in; the server has to offer this in the same step.
- The core writes a record of its own ("collection.write") for a change of a lasting row that comes without an event, so that no change is without a mark. Data that changes often and may be lost needs an end date, otherwise it fills the audit chain. Collection and key come into the audit chain, so a key must not be a secret.
- A copy of the whole file from an earlier time is still consistent in itself. Only the copy of the records that is kept outside shows it.

## Not chosen
- Taking settings and accounts over and only counting them: an account that was removed or an old password came back, and only a number said so.
- Listing doubtful rows but leaving them on: the attacker has the values before anybody reads the list.
- Closing the vault until every row was looked at: programs of proven grants would stop as well.
- Restoring rows from the audit chain: it holds no values and no complete rows, on purpose.
