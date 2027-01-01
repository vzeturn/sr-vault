# Test cases: the watch over secrets

Written before the code. What the vault tells about secrets that are not rotated, deleted secrets that are still asked
for, numbers for a monitoring system and unusual reading. Nothing here blocks a request.

## Not rotated (sv-server: services/rotation_state.rs, tests/it/watch.rs)
| # | Case | Expected |
|---|---|---|
| NR1 | Days schedule: last change older than the days plus one day of grace | overdue; one day earlier: not |
| NR2 | Expression: the first window after the last change is over | overdue; while it is open: not |
| NR3 | Paused, no link, never set up | by hand only, never overdue |
| NR4 | Last run failed | "last change failed", also when it is automatic |
| NR5 | Unreadable expression, times in the future | unknown counts as overdue |
| NR6 | `GET /secrets?rotation=auto, manual, overdue, failed` | only those; the dashboard gives the same four numbers |
| NR7 | `rotation=other` | 400 |
| NR8 | Attack: a person without the right to a secret | it is in no list and in no number |

## Deleted secret asked for (sv-core: watch.rs, tests/it/watch.rs)
| # | Case | Expected |
|---|---|---|
| DR1 | Read of a deleted secret by a person, an application, an AWS client | refused as before; record "secret.deleted_read"; one notice |
| DR2 | The same caller again within an hour, then after an hour | one record, then a second one; the notice counts every time |
| DR3 | A name that never existed | no record of this kind, no notice; the same answer byte for byte as before |
| DR4 | Attack: 1000 refused reads; more pairs of caller and secret than the limit | records and notices stay bounded |
| DR5 | Attack: a person without rights asks for notices | nothing about the secret |
| DR6 | The secret is restored or removed | its notice is no longer shown |
| DR7 | Restart | notices and the hour of each caller are still known |
| DR8 | Two callers of one deleted secret | one notice for each caller and secret, each with its own name and count |
| DR9 | A person whose id holds `/`, `?` or `#` | the id of the notice can stand in the address of a page; it can be marked as seen |

## Numbers (sv-server: metrics.rs, tests/it/watch.rs)
| # | Case | Expected |
|---|---|---|
| ME1 | Fresh vault | 404 for the numbers, also with any token |
| ME2 | Switched on; token from the page, shown once | 200 in the text form of Prometheus; only the hash is stored |
| ME3 | No token, wrong token, old token after a new one | 401 |
| ME4 | Attack: token in the query string, also beside a right header | 401 |
| ME5 | Attack: caller outside the networks, with an allowed address in X-Forwarded-For | 404 |
| ME6 | Sealed, also after a restart | only sealed and version |
| ME7 | Attack: names of secrets, folders, persons, machines | none in the text |
| ME8 | Nine networks, a wrong network, on without a network | 400 |
| ME9 | Settings and token by an auditor, without step-up | refused |
| ME10 | Settings file damaged or unreadable | off |
| ME11 | A refused request under `/api/v1/auth/` | counted as a failed sign-in only on a route that signs somebody in |

## Unusual reading (sv-core: watch.rs, tests/it/watch.rs)
| # | Case | Expected |
|---|---|---|
| UR1 | New identity, first 7 days, many addresses and secrets | nothing |
| UR2 | After learning: address not seen for 30 days | one record "secret.unusual_read" and one notice; a known address: nothing |
| UR3 | More than max(20, 5 times the daily mean of 14 days) different secrets in one hour | one record and one notice; 20: nothing; the same secret 100 times: nothing |
| UR4 | Twice the same day | one notice per identity, kind and day; next day a new one |
| UR5 | Read by the server itself (rotation), read without an address | not counted; no address notice |
| UR6 | Attack: more identities and addresses than the limits | memory stays bounded |
| UR7 | Restart | the baseline is kept; nothing is written by a read itself |
| UR8 | Owner, admin or auditor marks as seen with a note; an operator or a person without role | done and recorded; refused |
| UR9 | Damaged stored state | the server starts; learning starts again; logged |
| UR10 | Attack: more notices of one kind than the limit | the notices of another kind stay; each kind has its own limit and its own stored row |
| UR11 | The storage fails at the first read of the stored state | the memory does not count as read, nothing is written over the stored rows, tried again |
| UR12 | Sealed | what changed is saved first, then the memory is empty |
