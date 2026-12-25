# ADR 0003: less protection needs a second person

Status: accepted. Extends section 5 of the specification.

## Context
A secret can demand a reason and an approval by a second person. Whoever holds `manage` and `reveal` on it could switch the approval off, reveal the value and switch it on again. All of it was recorded, but the second person was never asked: the protection was only a habit.

## Decision
These changes take protection away and need the approval of a second person:
- switching off "needs approval" or "needs reason",
- a lower sensitivity,
- moving a protected secret to another folder, because other people have rights there. Protected means: it needs approval or a reason, or its sensitivity is above normal. (Rules belong to the secret, there are none on folders.)

How it works:
1. Somebody with `manage` asks for exactly one change, with a reason. The request holds the new name and protection, for the person who decides.
2. Another person with `manage` on the secret, or an Owner, approves it for 1 to 1440 minutes.
3. The one who asked makes the change. It must be the approved one; the approval is used up by it.

A move also needs `manage` at the new place and must not give the mover a right that they do not have at the old one. The server itself (`Context::system`) cannot take protection away.

If nobody else could approve (no other active person or group with `manage` there, no other Owner), the change and the request are refused with that explanation. Then only the console can do it, with enough recovery shares and a reason. This is recorded as `secret.change_protection`, approved by "recovery shares".

More protection, or a move of a secret without protection, needs nobody.

## Consequences
- One person alone cannot get at a protected value without leaving either a second person's approval or an opening with recovery shares in the audit chain.
- A company with one administrator needs the recovery shares for such a change. It is told so in the message.
- A group counts as somebody who could approve, although the vault does not know its members before they sign in. If the group is empty in truth, the request waits until it ends after 24 hours; the console way stays open.
- Two people who work together are not stopped. That is what the audit chain is for.
- An Owner can still give a grant to somebody else. This is recorded, and needs a second person who agrees.

## Not chosen
- Only recording it: the value is gone by the time anybody reads the record.
- A waiting time instead of a person: it helps only when somebody looks in time.
