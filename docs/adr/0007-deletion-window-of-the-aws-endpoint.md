# ADR 0007: recovery window and immediate removal through the AWS endpoint

Status: proposed (parity of the AWS Secrets Manager endpoint). D1 to D10 stay as they are.

## Context
A deleted secret is kept for 30 days and only an owner can remove it before that. AWS Secrets Manager lets the caller choose a recovery window of 7 to 30 days, or remove a secret at once (`ForceDeleteWithoutRecovery`). Programs written for AWS use both. The second one cannot be taken back, and an application key can call it.

## Decision
- `DeleteSecret` honours `RecoveryWindowInDays` from 7 to 30; without it the window is 30 days. When the window is over the secret cannot be restored, and the server removes it with its next minute of work. Each removal has the record `secret.purge`.
- A delete on a page of the vault stays as before: kept, removed only by an owner, not before 30 days.
- `ForceDeleteWithoutRecovery` needs `manage` on the secret and the setting `aws_force_delete = true` in the configuration file. The setting is off by default: whoever steals the key of an application cannot destroy a secret for good. It writes `secret.force_delete`, and a refusal writes a record too.
- Backups made before a removal still hold the secret.

## Difference from AWS that stays
AWS answers success when a secret that does not exist is removed at once. Here the answer is `ResourceNotFoundException`, the same as for a secret that the caller may not see.
