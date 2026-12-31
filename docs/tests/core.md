# Test cases for sv-core
Written before the code. Attack cases are marked (A). "Where" names the test file in crates/sv-core/tests or the module with unit tests.

## Envelope and store
| # | Case | Where |
|---|---|---|
| E1 | Seal then open gives the same bytes, any length, any AAD (property) | props |
| E2 | (A) Any single changed byte in a sealed box is refused (property) | props |
| E3 | (A) Another table, record id, version or key is refused (property) | props |
| E4 | (A) Two rows of the same table swapped on disk: refused, no value | tamper |
| E5 | (A) Ciphertext of a version edited, or copied over another version: refused | tamper |
| E6 | Names, reasons, field names and values do not occur in the file | tamper |
| E7 | Newer schema on disk is refused; older schema is migrated in one transaction; a failing migration changes nothing | store unit |
| E8 | The database file is readable by the owner only | seal |

## What the setup asks of the core (setting_up.rs)
| # | Case | Where |
|---|---|---|
| U1 | The contents name every grant, every row that has not ended, and count the secrets, deleted ones too; a sealed vault tells nothing | setting_up |
| U2 | (A) The time begins again only for the server itself, with a record in the chain; the chain stays good and the time stays over a restart | setting_up |
| U3 | (A) With one secret, also a deleted one, the time never goes back | setting_up |

## Seal
| # | Case | Where |
|---|---|---|
| S1 | init gives 5 shares, any 3 of them open, init twice is refused | seal |
| S2 | Too few shares: stays sealed, status shows given/needed | seal |
| S3 | (A) Typo in a share is found by the checksum, does not count (property: any one character) | seal, seal unit |
| S4 | Repeated share does not count | seal |
| S5 | (A) Shares of another vault, and forged shares with a good checksum: refused, collected shares dropped | seal, seal unit |
| S6 | Shares left half way are forgotten after 15 minutes | seal |
| S7 | seal() removes access; a sealed vault answers Sealed to every call | seal |
| S8 | Auto-unseal works, failure leaves the shares path, disable removes the blob | seal |
| S9 | New shares after rekey: old ones refused, new ones open, also after reopen | seal |
| S10 | Bad threshold/count (0, 1 of n, threshold above count) refused | seal |
| S11 | (A) Shares of a seal record that carries our vault id and our share set, but another root key: they do not prove the shares of the vault in use; too few of our own do not either | seal unit |

## Policy
| # | Case | Where |
|---|---|---|
| P1 | No grant: denied. Unknown or malformed folder never matches | policy unit |
| P2 | (A) "erp" does not match "erp2", "erpx/a", "ERP/a" | policy unit |
| P3 | Expired grant gives nothing, expiry instant included | policy unit |
| P4 | Owner, admin, operator and auditor roles alone cannot reveal | policy unit, access |
| P5 | (A) A machine whose id equals a user or group name gets nothing from it; a user gets nothing from machine grants | policy unit |
| P6 | Property: allowed exactly when an active matching grant holds the capability on a whole-segment prefix (model check) | props |
| P7 | (A) Admin cannot grant to themself, cannot give system roles, cannot give capabilities on a folder they do not manage | access |
| P8 | The last owner cannot be removed or given an end date | access |
| P9 | (A) Moving a secret to a folder where the mover has more rights is refused | access |

## Secrets
| # | Case | Where |
|---|---|---|
| V1 | Create, read, new version, stages: CURRENT moves, PREVIOUS follows, PENDING does not touch CURRENT | secrets |
| V2 | Same name twice refused, also in the same commit batch and against a deleted secret | secrets |
| V3 | Edit with an old revision refused; two writers at once: one wins, the other gets StaleRevision | secrets |
| V4 | Same client token and same values: same version; other values: conflict | secrets |
| V5 | Delete hides, restore returns, purge only after the waiting time | secrets |
| V6 | A label is on one version only; CURRENT cannot be removed; AWS-prefixed custom labels refused | secrets |
| V7 | Labelled versions are never pruned | secrets |
| V8 | Empty, too long, malformed names, fields and values refused | secrets |
| V9 | Someone without rights gets NotFound, never Denied (no proof that it exists), and the denial is recorded | access |

## Reveal and approvals
| # | Case | Where |
|---|---|---|
| R1 | Every successful reveal has exactly one audit record, durable before the answer | crash |
| R2 | (A) The disk fails while the audit record is written: no value, and every later reveal fails too | crash |
| R3 | Reason required and missing or blank: refused and recorded | access |
| R4 | Approval: needed, waiting, approved, over time, refused, revoked | access |
| R5 | (A) The requester cannot decide their own request; an approval for one person or secret does not serve another | access |
| R6 | Unknown field, unknown version, deleted secret: refused | access |
| R7 | A user cannot use the machine read; a machine cannot use reveal | access |

## Audit
| # | Case | Where |
|---|---|---|
| A1 | (A) Record edited, removed, two exchanged, tail cut: found, with the first bad number | audit |
| A2 | (A) Tail and its head record cut back to an older state: found through the checkpoint or the forwarded copy | audit |
| A3 | (A) Checkpoint removed or edited: found | audit |
| A4 | Checkpoint after n records and after the time limit without new traffic | audit |
| A5 | Events while sealed enter the chain at unseal, once, in order; overflow is counted, not silent | audit |
| A6 | Query filters, cursor pages without gap or repeat | audit |
| A7 | Export verifies; one changed byte is refused; prune only what was exported, and the rest still verifies | audit |
| A8 | Error texts and records never contain values, shares or tokens | tamper |

## Durability
| # | Case | Where |
|---|---|---|
| D1 | Power loss at every sync point: every acknowledged write is there after reopen, the chain verifies | crash |
| D2 | A copy of the open file opens and holds every acknowledged write | crash |
| D3 | Many threads write and reveal at once: numbers without gap, chain verifies | crash |
| D4 | Queue full: Busy at once, nothing half done | crash |

## Root key rotation
| # | Case | Where |
|---|---|---|
| K1 | Rotation, every value still reads, old chain verifies, no row is left under the old key | rotation |
| K2 | Stopped after each step, reopened, unsealed with the same shares, resumed | rotation |
| K3 | Writes and reveals during rotation | rotation |
| K4 | Starting twice refused; wrong shares refused and nothing changed | rotation |

## Backup
| # | Case | Where |
|---|---|---|
| B1 | Restore into an empty directory, unseal, same data, chain verifies, restore recorded | backup |
| B2 | (A) Wrong, too few or repeated shares: refused, no file left | backup |
| B3 | (A) Cut at any chunk, one changed byte, header changed: refused, no file left | backup |
| B4 | An existing vault is never overwritten | backup |
| B5 | Backup during root key rotation restores and resumes | backup |
| B6 | Auto-unseal data is not in the backup | backup |

## Settings collection
| # | Case | Where |
|---|---|---|
| C1 | Put, get, list, delete, revision check, create-only (one winner of many), expiry and purge | collection |
| C2 | Several operations at once are all or nothing, together with their audit records | collection |

## Cases from the independent security review
Written before the fixes. The number is the finding. The review showed the wrong behaviour on the reviewed version; the tests here need the new API and expect the opposite. Where = review_*.rs.
| # | Case | Where |
|---|---|---|
| H1 | (A) An old row put back (removed grant, protection switched off, old value, old setting, old automatic unseal), a row removed or added: not used, recorded with table and id; the other rows keep working. All proofs or the head changed: closed until accepted with shares | review_state |
| H1 | (A) Same after a root key rotation, a restore and a power loss at every sync (state root always fits the rows) | review_state, rotation, backup |
| H2 | (A) A token of another actor: same conflict for the right and for a wrong value, recorded; after 10 conflicts refused without looking | review_versions |
| H3 | (A) 100 writes in a day never remove a version; labelled, younger than 24 h or belonging to a running rotation: kept, the write is refused and recorded; what is pruned is named in the record | review_versions |
| H4 | The answer of init or rekey_shares is lost, before and after a restart: init again, old shares still open, new set can be made again; no secret before the confirmation | review_shares |
| H5 | (A) A damaged page anywhere: no panic leaves the core, seal() always leaves no key, also with a dead or blocked writer and poisoned locks | review_failure |
| H6 | (A) Export and prune refuse a broken chain; an outside copy older than the oldest record is named as not compared | review_audit |
| M1 | (A) Many stages or fields: all are in the record, AWS stages first; repeated stages and more than 20 changes refused; a cut record says so | review_audit |
| M2 | (A) Tail, head and checkpoints put back together: the answer says "not compared", and differs with the outside copy | review_audit |
| M3 | (A) Old shares with an old seal row or an old backup header do not open today's file | review_shares |
| M4 | Disk fills up: changes stop first, then nothing but unseal, seal, export and prune works, with the room of the reserve; opening writes nothing; misses of one caller are merged. Also on a real small file system | review_disk (the last by hand: ignored test, SV_SMALL_DISK, ext4 of 80 and 150 MiB), review_audit (misses) |
| M4a | "No space" at write number n and all after it, for every n, with and without a cache: the first answer is DiskFull, the later ones Storage or Sealed; no key is left; no reveal without its durable record; the file opens again and its chain is whole | review_full |
| M4b | (A) Something else goes on filling the disk: regular work and refusals do not give the reserve up, seal() still gets its record | review_full, review_disk (by hand) |
| M4c | The reserve cannot be removed: refused before anything is counted or written, tried again at the next write | review_full |
| M4d | No reserve and no room: nothing is written and nothing fails; seal() wipes the keys and answers DiskFull; opened again on the full disk it is sealed and whole | review_full |
| M4f | The record of the seal fails with an error of the device: seal() answers Storage, no key is left | review_failure |
| M4e | An encryption that fails leaves no plain text in the buffer | crypto unit |
| M5 | (A) Damaged head or audit key row: opens in the marked recovery state, chain rebuilt, recorded, nothing trusted before the shares accept it | review_state |
| M6 | (A) Manage plus reveal cannot switch protection off alone, by no way (switches, sensitivity, move); approval works once and only for the same change; one person only: refused with explanation; shares on the console work | review_protection |
| M7 | (A) Only one request or approval per person and secret at a time; taking one back leaves none | review_protection |
| M8 | Backup, export and verification stop after seal() and after the time limit | review_failure |
| M9 | Same token with other stages is a conflict | review_versions |
| L1 | (A) Clock set back, also over a restart: ended rights stay ended | review_protection |
| L2 | (A) Junk while sealed is merged, real events stay | review_audit |
| L3 | seal() of the async facade works while all places are taken | review_failure |
| L4 | The signing key does not follow from the audit key or root key; archives carry the public keys | audit unit, review_audit |
| L5 | More waiting bytes than allowed: Busy at once; names, descriptions and tags count too | review_disk |
| L6 | audit_counts looks at a limited number of records and says when it was not all | examples/reveal_rate (needs more than 200,000 records) |
| L7 | Two prunes at once: the base never goes back | review_audit |
| L8 | New automatic unseal data that does not open again: refused before anything changes | review_shares |
| L9 | (A) A forged share spoils only the set of its own session; the number of open sets is limited | review_shares |
| L10 | (A) The record of a restore is in the chain itself, not in the plain spool | review_audit |

## Cases from the third review: recovery
Written before the fixes; where a proof of the review exists it is taken over with the expectation turned round. After the fourth review the chain proves nothing any more: N2 and N3 say what holds now.
| # | Case | Where |
|---|---|---|
| N1a | (A) A share set of somebody else planted as "waiting", one proof removed: gone after the accept, it can not be confirmed, the real shares still open; the same without recovery | review_recovery |
| N1b | (A) A disabled automatic unseal put back, one proof removed: it does not open; still off after the accept and a restart; switching it on again works | review_recovery |
| N1c | (A) A waiting set with a root key of another vault, however it got there: refused, the real shares still open | confirm unit |
| N2a | (A) A removed grant put back: off, marked "removed", named in the answer, in `unproven` and in the audit chain; no reveal; on only through an owner; it can be removed; same after a restart; all other grants are off too until confirmed | review_recovery |
| N2b | (A) An older version of a changed grant: off, marked "changed" | review_recovery |
| N2c | The chain is whole, with a rotation of the root key in it: it gives no right either; every grant and secret is off and named with "nothing against it"; without a named owner refused; twice | review_recovery |
| N2d | (A) The head row is lost: without a named owner refused and nothing changed; with one he gets in and confirms the others; a later recovery starts again, also for what was confirmed | review_recovery |
| N2l | (A) The removal of a grant is cut off with the head and the grant is left away, so the accept names nothing; put back afterwards, in a second recovery its old record does not count: off, "nothing" | review_recovery |
| N2e | (A) An older secret row with less protection: reason, approval and highest sensitivity, nothing for programs; what the row said is listed; after the confirmation programs read, the protection stays | review_recovery |
| N2f | (A) Requests and releases never survive a recovery | review_recovery |
| N2g | (A) One damaged row, no recovery, accept because of a wrong clock: the same rule, for every row; without a named owner refused and nothing changed | review_recovery |
| N2h | (A) A record written into the plain spool with a mark for a removed grant proves nothing | review_recovery |
| N2i | An admin, a user or a stranger cannot confirm; an unknown id is NotFound; the call for the accept takes only an owner without end date | review_recovery |
| N2j | Rows that the chain knows and that are gone are counted | review_recovery |
| N2k | The records of a grant were exported and removed: off like the others, "nothing" | review_recovery |
| N3a | (A) A removed account put back: off, listed with what it says, named in the audit chain; same after a restart; another recovery still says "removed"; only an owner sees the list, confirms or removes; the settings that nothing speaks against are off too | review_collection |
| N3b | (A) An older setting put back: off, "changed"; a newer one under the same name is never replaced (Conflict); after the confirmation it is used, until the next recovery | review_collection |
| N3c | (A) Lost head: every setting and account is off, sessions are gone; a removal that was cut off does not come back later | review_collection |
| N3d | (A) Rows with an end (sessions, codes) do not survive a recovery; a row that lost its end lasts, one that got an end does not; an ended row does not hold the name of one that is off | review_collection |
| N3e | One old setting without a recovery: not used; the accept because of a wrong clock lists all settings and removes the sessions | review_collection |
| N3f | (A) Every change of a lasting row has a record, with or without an event of the caller; an old file with old settings differs from the outside copy | review_collection |
| N3g | A change with an event gets no second record; sessions get none, so signing in does not fill the audit chain | review_collection |
| N3h | A row that is off goes through a rotation of the root key and stays off | review_collection |
| F1a | (A) A record removed or changed, a checkpoint removed: export and prune refuse; not on the console or with too few shares nothing is accepted; accepted, both go on, archive and verification name the part, also after a restart and after the prune | review_gaps |
| F1b | (A) Another change inside an accepted part, or beside it: a new fault | review_gaps |
| F1c | An export or prune that ends inside a part: refused with a text that says what to do; nothing damaged: nothing accepted, no record of a part | review_gaps |
| F1d | (A) An archive whose list of parts was edited, or with a hole that the list does not name: refused | review_gaps |
| F2 | Taking away a grant and refusing a request work read-only, with little room and on a full disk from the reserve; giving does not; (A) who may not do it does not cost the reserve | review_followup |
| F4 | (A) A new name inside the folder, with a grant on that very name: needs the second person, as a move does; without such a grant nobody is asked | review_followup |
| F5 | No secret before the shares are confirmed, also without values: a second init stays possible | review_followup |
| F6 | The record of merged refusals names what was asked for, up to 20 names, and says when there were more | review_followup |

## Cases from the fourth review: old, genuine and whole (R1)
Written before the change. "(A)" is an attack with an older copy of the file.
| # | Case | Where |
|---|---|---|
| R1a | (A) Old head, audit chain, checkpoints, grants and accounts put back beside newer secrets, the end cut off: the removed owner has no role, no account, no value and cannot confirm; she is named | review_fourth |
| R1b | (A) The whole old file with the newer secrets put into it: it opens as the old file, the newer secret is not found and cannot be confirmed; an accept takes it in, then as R1a | review_fourth |
| R1c | (A) A version from another branch of the same vault: its secret is named and closed, never given out silently | review_fourth |
| R1d | No owner named: refused in every state (tree, head, wrong clock), logged, nothing changed. Refusals keep their order: not the console, too few shares, no owner | review_fourth, review_recovery, review_state |
| R1e | Twice: everything is off again, also what was confirmed; an older finding ("removed") stays in the list | review_recovery, review_collection |
| R1f | A restore of a whole, authentic backup asks for no recovery and switches nothing off; a damaged one is refused | backup |

Cannot happen, no test of its own: stopped half way (the whole accept is one transaction, see crash) and two accepts at once (one writer; the second one finds a normal state and does the same again).

## Cases from the fifth review: lost rows (C1) and rows that are not understood (C2)
A lasting row of the collection that is damaged or gone in the file was given to the caller as "was never set".

| Case | Expected | Test |
|---|---|---|
| C1a | Row gone, one wrong bit, or an old version put back: get, a write with a condition and the list of its collection say Integrity | lost |
| C1b | Other rows of the collection, new names and other collections work as before | lost |
| C1c | The name is learned from the audit chain, again at each start, and is in the audit record of the damage | lost |
| C1d | The owner sees the row as lost. Others cannot remove it, nobody can confirm it. After he removes it (audited) the name counts as never set, also after a restart; twice is refused | lost |
| C1e | A write without a condition takes the place of the row, or removes it, also after a restart | lost |
| C1f | A row with an end stays harmless: left out, not lost | lost |
| C1g | Deleted by the server, got an end, over and purged, or put back after a delete: no loss | lost |
| C1h | An accept keeps the loss, also a second one, and does not take an old version with an end for the row | lost |
| C1i | Nobody can name the row: what is not there in a collection of lasting rows is Integrity, and so is each new lasting row; what is there still answers, so an owner can sign in and remove the entry | lost |
| C1j | Time of an unseal with 10,000 lasting rows, all good and one gone | lost (measurement, run by hand) |
| C1k | The lost row was the only one of its collection and no record names it: in each collection that the program names as one with lasting rows, "not there" is Integrity, also after a restart and after an accept, until the owner removes the entry; in any other it is "not there" | lost |
| C2a | A grant or secret that opens and is not understood gets no new proof in an accept | recover (unit test) |

### F1: an accept forgot a lost row whose record is in the archive
| Case | Expected | Test |
|---|---|---|
| F1a | A loss with a name, and its record was removed after the export: the accept keeps the name, with the old tree and without it | lost |
| F1b | A loss without a name that the old tree shows: the accept keeps the same entry, also a second one, also after a restart | lost |
| F1c | No old tree, and records are missing: one entry without a name, whether a row is gone or not. It is in the answer (`lost_unnamed`) and in the audit record. A second accept keeps it and adds none | lost |
| F1d | No old tree, and the records are whole: no entry without a name | lost |
| F1e | The head and the last records are cut off: what is left does not count as whole | lost |
| F1f | An older version with an end is put back and no record tells it: the row stays lost and is not removed like a session | lost |
| F1g | Only an owner removes the entry; then the names count as never set, also after a restart | lost (in F1b, F1c, F1e) |

Cannot happen, no test of its own: stopped half way (a write, a removal and an accept are one transaction each, see crash) and two at once (one writer; a reader looks at the losses before the index, and a loss only goes away while the vault runs).

## Open
Known, not repaired, kept here so that nobody takes them for new.
- Rows of the collection with an end (sessions, codes) have no mark. A copy of the whole file from the same number of records can bring back a session that was ended since; it lives until its own end date. One that is damaged or gone is given as "not there", so work that must not be lost is written without an end.
- The name of a lost row comes from the audit chain. When the records are removed by the retention time or damaged, the row has no name (C1i). A collection that had no other lasting row and is named in no record is then known as one only when the program names it at the opening (`Options::lasting`, C1k); the server names all of its own. In any other an absent row is given as "not there". A damaged row with an end cannot be told from a lasting one then and closes the same names until the owner removes it.
- An accept in a recovery cannot use the old tree. When records are missing too, which is normal after the first removal by the retention time, it leaves one entry without a name each time, also when nothing is gone. The owner looks the settings through and removes it.
- A copy of the whole file from another time, with its own head and records, looks whole in itself. A row that was made since is then not known as lost. Only a record kept outside shows it.
- A recovery removes them all, also markers against a second use of a signed request or answer. Within the few minutes in which such a request is valid it could be used a second time after a recovery.
- An accept writes one record for each grant, secret and lasting row in one transaction. How long this takes in a very large vault is not measured.
- 100 new versions of one secret in a day block more versions for up to 24 hours. This is decided (H3): the other way, removing young versions, lets one writer push out every good value within minutes. A program in a loop blocks only its own secret, reading goes on, and each refusal is in the audit chain.
- A caller whose write waits behind a long job (rotation of the root key, accept, removal) waits until the job gives way or ends; there is no time limit of its own. Accepted: the number and the bytes of what waits are limited, so more callers get Busy at once, seal() has its own limit of 10 seconds, and giving up a write that may still happen would be worse than waiting for its answer.
- A forged row with a very high record number makes the check name a very long missing part. Accepting it is one part; nothing is repaired by hand.

Cannot happen, no test: two processes on one file (redb takes an exclusive lock on the file; tested only as "second open fails" in seal).

## AWS parity (aws.rs, resource_policy.rs, aws_meta.rs)
- X1 A SecretString comes back byte for byte; a row written without the text still reads; a change of the fields drops it.
- X2 (A) Policy: explicit Deny wins; unknown element, condition, action, principal or resource is refused at writing; a stored
  text that cannot be read denies everything; a condition on a source address that is not known denies.
- X3 (A) BlockPublicPolicy: an Allow for everybody without a restriction of the address is public.
- X4 Recovery window of 7 to 30 days: restore works inside it only; the secret is removed after it and not one moment before.
- X5 (A) Removal without recovery needs manage and leaves its own record.
- X6 (A) A backup made inside a recovery window and restored after its end: the window starts again once with its whole length, the secret can be restored, and is removed at the new end.
- X7 (A) The first policy raises the schema of the file and of its backups to 2 and it stays there; a file or backup of a newer schema is refused, also when a table is missing (`store.rs`).
- X8 (A) A range of addresses written as IPv4 in IPv6 is compared as IPv4; one that is wider than IPv4 is refused.

## Limits and trusted issuers of machines (schema.rs, ADR 0008)
- S1 (A) The first record with limits or a trusted issuer raises the schema to 3 in its transaction, also when it is written twice; it stays after a restart. A record without them raises nothing.
- S2 (A) Such a write that is refused (wrong revision) raises nothing.
- S3 (A) An audit record of a sign-in with a signed token raises the schema to 3; one with a secret id does not.
- S4 (A) The same for a record that is made while the vault is sealed, and after the unseal.
- S5 (A) A policy that is written after it does not lower the schema to 2.
- S6 An old backup that is restored keeps its schema; a new one carries 3.
