# ADR 0007: recovery window and immediate removal through the AWS endpoint

Status: accepted by the project session, 2027-01-01 (parity of the AWS Secrets Manager endpoint). D1 to D10 stay as they are.

## Context
A deleted secret is kept for 30 days and only an owner can remove it before that. AWS Secrets Manager lets the caller choose a recovery window of 7 to 30 days, or remove a secret at once (`ForceDeleteWithoutRecovery`). Programs written for AWS use both. The second one cannot be taken back, and an application key can call it.

## Decision
- `DeleteSecret` honours `RecoveryWindowInDays` from 7 to 30; without it the window is 30 days. When the window is over the secret cannot be restored, and the server removes it with its next minute of work. Each removal has the record `secret.purge`.
- A delete on a page of the vault stays as before: kept, removed only by an owner, not before 30 days.
- `ForceDeleteWithoutRecovery` needs `manage` on the secret and the setting `aws_force_delete = true` in the configuration file. The setting is off by default: whoever steals the key of an application cannot destroy a secret for good. It writes `secret.force_delete`, and a refusal writes a record too.
- Backups made before a removal still hold the secret. In a vault that comes from a backup each recovery window starts again with its whole length, within the first minute after opening, so the secret can be restored. The record is `secret.windows_restarted`. A server that was only switched off does not get more time: the window is a time of the calendar, as in AWS.

## Resource policies of the endpoint
- Reading, writing and deleting a policy needs `manage` on the secret.
- A policy binds machines only, not people in the console. It only takes rights away: the grants of the vault stay the limit.
- Saving a policy stores the id of each named machine beside the name. A `Deny` matches the id, so a rename does not lift it, and also the written name, so a new machine with that name is refused too. A policy that is saved again means whoever holds each name at that time. A policy saved before the id was stored is compared by name only.
- `ListSecrets` leaves out secrets that the policy keeps the machine from listing. So does `BatchGetSecretValue` with filters, because the refusal would tell the name.
- A version of the server that does not know policies would ignore a `Deny` and drop it. The first policy therefore raises the schema of the vault file to 2, and an older version refuses the file and its backups. A vault without a policy keeps schema 1 and can go back. Removing the policy does not lower the schema.
- Conditions on tags stay. Their limit: whoever may write the secret may change its tags.

## Difference from AWS that stays
AWS answers success when a secret that does not exist is removed at once. Here the answer is `ResourceNotFoundException`, the same as for a secret that the caller may not see.
