# AWS Secrets Manager endpoint: what is the same, what is missing

Run on 2027-01-01 with the genuine AWS CLI 2.41.2 against a private test server with made-up values; a second run with boto3 1.44.9 (18 of 18 checks).
API pages of AWS read on 2027-01-01. "Met": the cases named were run and answered as the page says. "Different": it works, with the difference named. "Missing": not built.

Operations: 11 met, 10 different, 5 missing (26).
Parameters: 61 met, 14 different, 20 missing (95).

## Operations

| Operation (page) | State | Run with `aws secretsmanager` | Difference or equivalent |
|---|---|---|---|
| [CreateSecret](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_CreateSecret.html) | Different | `create-secret`: create, retry with same token (ok), other value (ResourceExistsException), unknown key (EncryptionFailure), prefix aws: (InvalidParameterException) | one vault key only; no replicas, no Type |
| [GetSecretValue](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html) | Met | `get-secret-value`: exact text back byte for byte; by ARN; AWSPREVIOUS; unknown secret or version (ResourceNotFoundException); version id with other stage (InvalidRequestException) | - |
| [PutSecretValue](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_PutSecretValue.html) | Different | `put-secret-value`: new version; retry with same token (ok), other value (ResourceExistsException); unknown secret (ResourceNotFoundException); no write right (AccessDeniedException) | RotationToken is accepted and not checked |
| [UpdateSecret](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_UpdateSecret.html) | Different | `update-secret`: description, value, unknown secret, deleted secret (InvalidRequestException), token reuse (ResourceExistsException) | one vault key only; no Type |
| [DescribeSecret](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DescribeSecret.html) | Different | `describe-secret`: fields, tags, stages, LastAccessedDate, stored rotation rules, DeletedDate; unknown secret | no KmsKeyId, OwningService, PrimaryRegion; RotationEnabled only for a rotation set up in the vault |
| [ListSecrets](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_ListSecrets.html) | Different | `list-secrets`: filters, negation, all SortBy values, SortOrder, two pages, bad NextToken (InvalidNextTokenException), planned deletion | a secret that a policy denies to the caller is not listed; primary-region and owning-service match nothing |
| [ListSecretVersionIds](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_ListSecretVersionIds.html) | Met | `list-secret-version-ids`: with and without deprecated; MaxResults 1; bad NextToken; unknown secret | - |
| [BatchGetSecretValue](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_BatchGetSecretValue.html) | Met | `batch-get-secret-value`: by ids (one unknown goes to Errors), by filter, MaxResults 1; ids with filters (InvalidParameterException); bad NextToken | - |
| [GetRandomPassword](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetRandomPassword.html) | Met | `get-random-password`: every parameter; all classes excluded and length 5000 (InvalidParameterException) | - |
| [DeleteSecret](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DeleteSecret.html) | Different | `delete-secret`: window 30 and 7; window 6, window with force (InvalidParameterException); delete again (InvalidRequestException); force; no manage right (AccessDeniedException) | force delete is off unless the server setting aws_force_delete is on; force on an unknown secret answers ResourceNotFoundException |
| [RestoreSecret](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_RestoreSecret.html) | Met | `restore-secret`: restore; unknown secret; a live secret answers InvalidRequestException (the AWS page does not say what it answers) | - |
| [RotateSecret](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_RotateSecret.html) | Different | `rotate-secret`: store rate() and cron() rules with RotateImmediately false; both rule kinds, rate(2 hours), Lambda ARN (InvalidParameterException); rotate now with nothing set up (InvalidRequestException) | no Lambda; rotation itself is the engine of the vault; rotate-now with a set-up engine: 3 changes with one account and 4 with two (docs/rotation.md); the answer has no VersionId |
| [CancelRotateSecret](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_CancelRotateSecret.html) | Different | `cancel-rotate-secret`: forget stored rules; unknown secret | pauses a rotation set up in the vault (automated test); without one it forgets the stored rules (run) |
| [UpdateSecretVersionStage](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_UpdateSecretVersionStage.html) | Met | `update-secret-version-stage`: move, add, remove a label; AWSCURRENT without RemoveFromVersionId and removing AWSCURRENT (InvalidParameterException); unknown version or secret | - |
| [TagResource](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_TagResource.html) | Met | `tag-resource`: add, replace; prefix aws: (InvalidParameterException); unknown secret; use-only caller (AccessDeniedException) | - |
| [UntagResource](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_UntagResource.html) | Met | `untag-resource`: remove, then DescribeSecret shows none; unknown secret | - |
| [PutResourcePolicy](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_PutResourcePolicy.html) | Different | `put-resource-policy`: Deny enforced (also aws:SourceIp and VersionStage); Allow does not widen a grant; bad JSON, unknown condition (MalformedPolicyDocumentException); PublicPolicyException; no manage right | a policy can only narrow what the grants of the vault give; principals are machines |
| [GetResourcePolicy](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetResourcePolicy.html) | Met | `get-resource-policy`: with and without a policy; unknown secret | - |
| [DeleteResourcePolicy](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DeleteResourcePolicy.html) | Met | `delete-resource-policy`: remove, then the denied caller reads again; unknown secret | - |
| [ValidateResourcePolicy](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_ValidateResourcePolicy.html) | Different | `validate-resource-policy`: good policy; public policy (PolicyValidationPassed false); unknown element (MalformedPolicyDocumentException); unknown secret | own checks, not the AWS policy analysis |
| [ListResourcePolicies](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_ListResourcePolicies.html) | Met | `list-resource-policies`: none and one policy; MaxResults 1; bad NextToken; unknown secret | - |
| [ReplicateSecretToRegions](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_ReplicateSecretToRegions.html) | Missing | `replicate-secret-to-regions`: CLI call answers UnknownOperationException | encrypted backup restored on a second appliance (proposal, not run) |
| [RemoveRegionsFromReplication](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_RemoveRegionsFromReplication.html) | Missing | `remove-regions-from-replication`: CLI call answers UnknownOperationException | encrypted backup restored on a second appliance (proposal, not run) |
| [StopReplicationToReplica](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_StopReplicationToReplica.html) | Missing | `stop-replication-to-replica`: CLI call answers UnknownOperationException | encrypted backup restored on a second appliance (proposal, not run) |
| [AssociateCrossAccountReplica](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_AssociateCrossAccountReplica.html) | Missing | `associate-cross-account-replica`: CLI call answers UnknownOperationException | encrypted backup restored on a second appliance (proposal, not run) |
| [DisassociateCrossAccountReplica](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DisassociateCrossAccountReplica.html) | Missing | `disassociate-cross-account-replica`: CLI call answers UnknownOperationException | encrypted backup restored on a second appliance (proposal, not run) |

Replication and replicas in another account: the server answers `UnknownOperationException`. The project owner does not need replicas now.

## Parameters

The page of each parameter is the page of its operation above. A "Met" or "Different" parameter was sent by the CLI in that run.

| Operation | Parameter | State | Note |
|---|---|---|---|
| CreateSecret | Name | Met | - |
| CreateSecret | ClientRequestToken | Met | - |
| CreateSecret | Description | Met | - |
| CreateSecret | SecretString | Met | - |
| CreateSecret | SecretBinary | Met | - |
| CreateSecret | Tags | Met | - |
| CreateSecret | KmsKeyId | Different | only alias/aws/secretsmanager; else EncryptionFailure |
| CreateSecret | AddReplicaRegions | Missing | refused: InvalidParameterException (run) |
| CreateSecret | Type | Missing | refused: InvalidParameterException (run) |
| CreateSecret | ForceOverwriteReplicaSecret | Missing | refused as unknown field (not run) |
| CreateSecret | CrossAccountPrimaryARN | Missing | refused as unknown field (not run) |
| GetSecretValue | SecretId | Met | - |
| GetSecretValue | VersionId | Met | - |
| GetSecretValue | VersionStage | Met | - |
| PutSecretValue | SecretId | Met | - |
| PutSecretValue | SecretString | Met | - |
| PutSecretValue | SecretBinary | Met | - |
| PutSecretValue | ClientRequestToken | Met | - |
| PutSecretValue | VersionStages | Met | - |
| PutSecretValue | RotationToken | Different | length checked, value ignored |
| UpdateSecret | SecretId | Met | - |
| UpdateSecret | Description | Met | - |
| UpdateSecret | SecretString | Met | - |
| UpdateSecret | SecretBinary | Met | - |
| UpdateSecret | ClientRequestToken | Met | - |
| UpdateSecret | KmsKeyId | Different | only the vault key |
| UpdateSecret | Type | Missing | refused as unknown field (not run) |
| DescribeSecret | SecretId | Met | - |
| ListSecrets | IncludePlannedDeletion | Met | - |
| ListSecrets | MaxResults | Met | - |
| ListSecrets | NextToken | Met | - |
| ListSecrets | SortBy | Met | - |
| ListSecrets | SortOrder | Met | - |
| ListSecrets | Filters | Different | name, description, tag-key, tag-value, all and ! run; primary-region, owning-service match nothing |
| ListSecretVersionIds | SecretId | Met | - |
| ListSecretVersionIds | IncludeDeprecated | Met | - |
| ListSecretVersionIds | MaxResults | Met | - |
| ListSecretVersionIds | NextToken | Met | bad token refused; a second page was not run |
| BatchGetSecretValue | SecretIdList | Met | - |
| BatchGetSecretValue | Filters | Met | - |
| BatchGetSecretValue | MaxResults | Met | - |
| BatchGetSecretValue | NextToken | Met | bad token refused; a second page was not run |
| GetRandomPassword | ExcludeCharacters | Met | - |
| GetRandomPassword | ExcludeLowercase | Met | - |
| GetRandomPassword | ExcludeNumbers | Met | - |
| GetRandomPassword | ExcludePunctuation | Met | - |
| GetRandomPassword | ExcludeUppercase | Met | - |
| GetRandomPassword | IncludeSpace | Met | - |
| GetRandomPassword | PasswordLength | Met | - |
| GetRandomPassword | RequireEachIncludedType | Met | - |
| DeleteSecret | SecretId | Met | - |
| DeleteSecret | RecoveryWindowInDays | Met | - |
| DeleteSecret | ForceDeleteWithoutRecovery | Different | behind a setting, needs manage |
| RestoreSecret | SecretId | Met | - |
| RotateSecret | SecretId | Met | - |
| RotateSecret | ClientRequestToken | Different | accepted with stored rules |
| RotateSecret | RotationRules | Met | the engine of the vault follows them; without a service they are stored only |
| RotateSecret | RotateImmediately | Different | rotates now when a service is set up, else InvalidRequestException |
| RotateSecret | RotationLambdaARN | Missing | refused: InvalidParameterException (run) |
| RotateSecret | ExternalSecretRotationMetadata | Missing | refused as unknown field (not run) |
| RotateSecret | ExternalSecretRotationRoleArn | Missing | refused as unknown field (not run) |
| CancelRotateSecret | SecretId | Met | - |
| UpdateSecretVersionStage | SecretId | Met | - |
| UpdateSecretVersionStage | VersionStage | Met | - |
| UpdateSecretVersionStage | MoveToVersionId | Met | - |
| UpdateSecretVersionStage | RemoveFromVersionId | Met | - |
| TagResource | SecretId | Met | - |
| TagResource | Tags | Met | - |
| UntagResource | SecretId | Met | - |
| UntagResource | TagKeys | Met | - |
| PutResourcePolicy | SecretId | Met | - |
| PutResourcePolicy | BlockPublicPolicy | Met | - |
| PutResourcePolicy | ResourcePolicy | Different | only Deny changes anything |
| PutResourcePolicy | PolicyName | Different | only "default"; else InvalidParameterException |
| GetResourcePolicy | SecretId | Met | - |
| GetResourcePolicy | PolicyName | Different | only "default"; else ResourceNotFoundException |
| DeleteResourcePolicy | SecretId | Met | - |
| DeleteResourcePolicy | PolicyName | Different | only "default"; else InvalidParameterException |
| ValidateResourcePolicy | SecretId | Met | - |
| ValidateResourcePolicy | ResourcePolicy | Different | own checks |
| ListResourcePolicies | SecretId | Met | - |
| ListResourcePolicies | MaxResults | Met | - |
| ListResourcePolicies | NextToken | Different | one policy per secret, so every token is refused |
| ReplicateSecretToRegions | SecretId | Missing | - |
| ReplicateSecretToRegions | AddReplicaRegions | Missing | - |
| ReplicateSecretToRegions | ForceOverwriteReplicaSecret | Missing | - |
| RemoveRegionsFromReplication | SecretId | Missing | - |
| RemoveRegionsFromReplication | RemoveReplicaRegions | Missing | - |
| StopReplicationToReplica | SecretId | Missing | - |
| AssociateCrossAccountReplica | SecretId | Missing | - |
| AssociateCrossAccountReplica | CrossAccountReplicaARN | Missing | - |
| AssociateCrossAccountReplica | ReplicaRestriction | Missing | - |
| AssociateCrossAccountReplica | ReplicationRoleARN | Missing | - |
| DisassociateCrossAccountReplica | SecretId | Missing | - |
| DisassociateCrossAccountReplica | CrossAccountReplicaARN | Missing | - |

## Features of the service

One line per item of the measure. States: `met` (with a test or a run that really ran), `missing`, `done another way` (the equivalent is named). "CLI" is the genuine AWS CLI 2.41.2, run by hand against a test server with made-up data; `AP1` to `AP4` are the automated tests of `crates/sv-server/tests/it/aws.rs`. The pages of the user guide were taken from its table of contents (read 2027-01-01) and were not all read in full.

### A. The 26 API operations

One line per operation is in [Operations](#operations) above. `Different` there is `done another way` here. The five replication operations are missing: project owner: not needed now.

### B. Managing a secret ([user guide](https://docs.aws.amazon.com/secretsmanager/latest/userguide/managing-secrets.html))

| Item | State | Proof or equivalent |
|---|---|---|
| Create | met | CLI `create-secret`; AP1 |
| Edit | met | CLI `update-secret`, `put-secret-value`; AP1 |
| JSON structure | met | the text is kept byte for byte (core test `it::aws`); no schema is checked, as at AWS |
| Search by name, tag, description | met | CLI `list-secrets` with the filters name, tag-key, tag-value, description |
| Generate a password | met | CLI `get-random-password`; AP1 |
| Go back to an old version | met | CLI `update-secret-version-stage`; AP2 |
| Change the encryption key per secret | done another way | only the key of the vault: `--kms-key-id alias/other` answers `EncryptionFailure` (CLI); every version has its own data key |
| Delete with waiting time | met | CLI `delete-secret`; AP1 |
| Restore | met | CLI `restore-secret`; AP1 |
| Tag | met | CLI `tag-resource`, `untag-resource`; AP1 |

### C. Rotation ([user guide](https://docs.aws.amazon.com/secretsmanager/latest/userguide/rotating-secrets.html))

| Item | State | Proof or equivalent |
|---|---|---|
| Schedule (rate, cron) and time window | done another way | `rate()`, `cron()` and the window of `rotate-secret` are followed by the engine of the vault, and can be set on the page too (automated tests, `docs/rotation.md`); a run by an expression against a real server was not made |
| Rotate now | met | CLI `rotate-secret` against SQL Server 2022: the new password signs in, the old one is refused |
| Cancel | done another way | `cancel-rotate-secret` pauses the timer, `rotate-secret` starts it again (automated test); the service and the schedule stay at the secret |
| Single account | met | SQL Server 2022, AWS CLI loop: 3 changes, 466 sign-ins, 1 refused for each change, back after at most 1.8 s |
| Two alternating accounts | met | SQL Server 2022, AWS CLI loop, clock moved on by 12 h: 4 changes, 2237 sign-ins, none refused |
| Ready for databases | met | SQL Server 2022; PostgreSQL 14, 17, 18; MySQL 8.0, 8.4; MariaDB 10.11, 11.4, each against a real server in a container ([rotation.md](rotation.md)). MySQL and MariaDB through the driver and the engine, not through the API. No Oracle, no Db2, no Redshift, no MongoDB |
| Template for other kinds | done another way | Active Directory accounts over LDAPS: run against Samba 4.22, not against Windows Server. No script of the customer runs in the vault |
| Find secrets that are not rotated | done another way | the list of secrets has the filter all, automatic, by hand only, overdue, last change failed, and the dashboard has the four numbers with links, only over what the person may list (automated tests `it::watch`, `docs/tests/watch.md`). AWS finds them with a rule of AWS Config; `ListSecrets` of the endpoint has no such filter, as with AWS |
| Rotate keys of outside services (28 partners) | project owner: not wanted | the vault has no way out to the internet |

### D. How applications read ([user guide](https://docs.aws.amazon.com/secretsmanager/latest/userguide/retrieving-secrets.html))

| Item | State | Proof or equivalent |
|---|---|---|
| SDK for Python | met | boto3 1.44.9, 18 of 18 |
| SDK for Java, .NET, Go, Rust | met | 2027-01-01, 14 of 14 each: Java 2.61.10, .NET 4.1.100.1, Go v1.53.6, Rust 1.135.0 (AP5). Java has no class of its own for AccessDenied, as with AWS: the error code says it |
| SDK for JavaScript, PHP, Ruby | met | 14 of 14 each: 3.1200.0, 3.416.2, 1.154.0 (AP5) |
| SDK with cache | met | Python 1.2.0, Java 2.2.1, Go v2.3.0, .NET 3.0.0, Rust 3.0.0: second read without a request, new value after the time of the cache (AP6) |
| JDBC | met | aws-secretsmanager-jdbc 3.0.1 with PostgreSQL 17: connects, and again after a change of the password (AP7). SQL Server not run |
| CLI | met | CLI 2.41.2 |
| Kubernetes CSI | not possible | the AWS provider of secrets-store-csi-driver (main 16335ae) cannot sign in with a key pair: `credential_provider/irsa_credential_provider.go:47` signs in at AWS STS, and Pod Identity has a fixed address (`pod_identity_credential_provider.go:18`). The vault has no STS |
| External Secrets Operator | met | chart 3.0.0 in k3s 1.37.4: a pod sees the value and the new one (AP7) |
| Local agent | met | AWS Secrets Manager Agent 4.0.1 (now aws-workload-credentials-provider, e3ac0c5), source unchanged: reads on localhost with its token, refused without, new value (AP7, AP8) |
| GitHub Actions, GitLab | done another way | a job signs in with its own token, without a stored password: docs/manual/machines-without-a-password.md. Run with a token of github.com (MI9); GitLab not run. No ready-made action |
| Terraform or CloudFormation | met for Terraform | Terraform 1.17.3, provider aws 6.75.0: apply, data source, second plan empty, destroy (AP7). CloudFormation is a service of AWS: not possible |
| AI coding agents | missing | not built |

### E. Replicas ([user guide](https://docs.aws.amazon.com/secretsmanager/latest/userguide/replicate-secrets.html))

| Item | State | Proof or equivalent |
|---|---|---|
| Replicas in regions and accounts | project owner: not needed now | `UnknownOperationException` (AP1); backup and restore of the vault instead |
| High availability | project owner: not needed now | not built |

### F. Rights ([user guide](https://docs.aws.amazon.com/secretsmanager/latest/userguide/auth-and-access.html))

| Item | State | Proof or equivalent |
|---|---|---|
| By person or role | done another way | grants per folder and roles (server tests `it::rights`) |
| By secret | done another way | grants per folder, and a resource policy that only narrows (AP3) |
| By tag | met | `Deny` with `secretsmanager:ResourceTag` (AP3); machines only |
| See who has rights on a secret | met | the page of a secret shows who reaches it and why (server tests `it::rights`) |
| Cross-account | missing | one vault has no accounts |
| Block public access | met | CLI `put-resource-policy --block-public-policy` answers `PublicPolicyException` |

### G. Monitoring ([user guide](https://docs.aws.amazon.com/secretsmanager/latest/userguide/monitoring.html))

| Item | State | Proof or equivalent |
|---|---|---|
| Log | done another way | audit records of the vault (core and server tests); not CloudTrail |
| Metrics | done another way | `GET /api/v1/metrics` in the text form of Prometheus: off until an owner names who may read, with a token; no name of a secret, folder, person or machine (automated test `it::watch`). The token cannot be removed, only replaced, or the numbers switched off as a whole; behind a reverse proxy the address rule sees only the proxy. No run with a real Prometheus; not CloudWatch |
| Events on a secret change | done another way | audit records forwarded by syslog over TLS (not run here); each month as one signed file to an SFTP server (docs/outside-copies.md; run against OpenSSH). No write-once store: the server there has to keep the files |
| Alert when a secret to be deleted is still used | done another way | a read of a deleted secret stays refused, and makes the audit record `secret.deleted_read` and a notice on the dashboard (automated tests `it::watch`); no mail and no CloudWatch alarm |
| Compliance check | missing | not built |
| Anomaly detection | done another way | a read from an address not seen for 30 days, or unusually many different secrets in one hour, makes the audit record `secret.unusual_read` and a notice; two fixed rules after 7 days of learning, nothing is blocked (automated tests in `sv-core` and `it::watch`). Not Amazon GuardDuty |
| Cost | done another way | no cost per secret or call on an own appliance |

### H. Security ([user guide](https://docs.aws.amazon.com/secretsmanager/latest/userguide/security.html))

| Item | State | Proof or equivalent |
|---|---|---|
| Key per secret | done another way | a data key per secret version, wrapped by the key of the vault (docs/SPEC.md); not run as a test of its own |
| Customer's KMS or HSM | missing | not built; HSM through PKCS#11 is outside the first version |
| Post-quantum TLS | met | X25519MLKEM768 negotiated (AP4) |
| FIPS 140-3 | missing | no build with a validated module; what is missing: [fips.md](fips.md) |
| Private network | done another way | the appliance runs inside the own network and needs no internet |
| IPv6 | done another way | the server listens on IPv6 by default; not run here |
| High availability | project owner: not needed now | not built |
| Quotas | done another way | limits and rate limits of the vault; AWS numbers not compared |
| Compliance documents | missing | none |

### I. Beyond AWS: controls that an audit of access asks for

Not part of AWS Secrets Manager. The list follows the questions of a SOX 404 audit of IT controls and NIST SP 800-53; [standards.md](standards.md) has the single controls. Whether a company fulfils them is the opinion of its auditor.

| Item | State | Proof or what is missing |
|---|---|---|
| Certificate for HTTPS | met | own authority, upload, ACME (test server Pebble, no public authority tried), guided in the first setup |
| Sign-in through a provider | met | OpenID Connect and SAML against Keycloak in a container; real Entra tenant not run |
| Only the provider, second factor asked for | met | rules with a way back for owners (server tests, pressed in Chrome and seen in Firefox) |
| Group sync | done another way | the vault asks the directory every 4 hours (1 to 24) about everybody with a session or a grant through a group; who left loses the rights (server tests `it::directory_check`, LDAP test server) |
| SCIM, passkey | missing | not built |
| Review of rights by period | met | start, keep, revoke with a reason, end, CSV file (server tests, pressed in Chrome) |
| Separation of duties, checks by the clock, evidence file, years of keeping | met | server tests `it::controls`, `it::evidence`; no auditor has looked at the file |
| Access for a time, with a request and a second person | met | request with a reason and a ticket number, a second person decides, the grant ends by itself (server tests `it::access_requests`) |
| Settings with before and after, approver, way back | met | every setting of the console; the second person is switched on by the owner (server tests `it::config_changes`). A new token for the metrics is in the audit only |
| Forwarding of the audit to a collector | partly | syslog over TLS; no write-once store |
| Restore drill by schedule with a record | met | every 30, 90 or 180 days the vault asks for it; holders of the key shares open a copy beside the vault in use, its contents are counted, its audit chain is checked (server tests `it::controls`) |
| Opening by the TPM after a restart | met | virtual TPM on the test machine; no physical TPM tried |

## Differences to know before moving an application

- A resource policy only narrows. An `Allow` never gives more than the grants of the vault.
- A `Deny` names a machine by its name. Saving the policy stores the id of the machine beside the name, so the `Deny` still matches after a rename. It also matches any machine that has the written name, so a new machine with an old name is refused too. A policy stored before the id was kept matches by name only: save it again. `GetResourcePolicy` returns the text as written.
- Reading, writing and deleting a policy needs `manage` on the secret.
- `ListSecrets` leaves out secrets that the policy keeps the machine from listing.
- A condition on a tag is only as strong as the right to change tags (write).
- Policies bind machines only, not people in the web console.
- The same signed request twice is refused with `ThrottlingException`; an SDK signs again and repeats.
- Writes signed in the first 30 seconds after the vault was opened (server start or unseal) are answered `ThrottlingException`; reads are answered. This is intended: used signatures are kept in memory only, and the pause keeps a captured write from being sent again after a restart. An SDK signs again and repeats, but its few retries can end before the 30 seconds are over.
- An older server version does not know the stored exact text and answers the JSON in its own form. After going back and forward again, look at the recovery windows and rotation rules: an older version drops them when it changes the secret.
- After the first resource policy an older server version refuses the vault file (ADR 0007). Before going back to such a version, restore a backup that was made before the first policy.
- `StringNotEquals` on `secretsmanager:VersionStage` refuses a version that has the named label and another one. This is stricter than AWS.
- The console shows the policy of a secret as rules and changes it with a form; what the form cannot show is kept as text.
- The API for applications applies the same policies (automated test AP3).
