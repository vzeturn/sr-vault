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

Cannot happen, no test: two processes on one file (redb takes an exclusive lock on the file; tested only as "second open fails" in seal).
