# Machines that sign in with a signed token

A CI job or a pod gets a short signed token from its own platform and changes it for a session of the vault. It stores no secret id.

**What was run:** on 2027-01-01 a job of github.com (three claim rules, as below) and a pod of a real Kubernetes 1.37 each signed in with their own token and pasted keys. The same token was refused for another issuer, audience, repository, branch, event or service account, with a changed signature, and a day later. The vault ran inside the test, on the same machine as the job. **Not run:** GitLab, and a vault that reads the keys from an address of a real issuer. Try these with one machine that may read a test secret only.

**No way back to the previous version.** The first new machine (its secret id has an end after 90 days), the first signed token that a machine trusts, or the first sign-in with one changes the vault file to schema 3. From then on the previous version of the vault refuses this file and its backups. Make a backup before the update if you may want to go back, and create no machine until you are sure. What was written after that backup is not in it.

## In the vault
Open Machines, make or edit a machine, and fill in "Sign-in with a signed token":

| Field | Meaning |
|---|---|
| Issuer | exactly the `iss` of the tokens |
| Audience | a word of your choice for this vault, for example its address; the job asks for it |
| Claim rules | one per line, `name = value`; a value may end in `*`. One must name the subject, repository, project or namespace. Before the `*` stands the owner, and `/` or `:` last: `repo:my-org/*`. A subject of another form (`organization:...`, `spiffe://...`) must be written out in full; for GitHub with a changed subject use `repository` |
| Keys (JWKS) | the key list of the issuer, pasted |
| or: key address and CA | an `https://` address of the key list and the CA certificate that signed its server certificate |

A new text in the keys, the address, the CA or the rules ends the sessions and temporary AWS keys of this machine; the jobs sign in again.

Fill in the keys or the address, not both. The vault reads the address itself, without a password, so it works only where the list is open to read.

The job sends:

```
POST /api/v1/auth/machine/jwt
{"machine": "NAME_OF_THE_MACHINE", "token": "..."}
```

and gets `{"token": "...", "expires_in": ...}`, the same as with a role id and a secret id. A refusal is always `bad_credentials`; the reason is in the audit.

## GitHub Actions
The runner must reach the vault, so it is usually a runner of your own. For github.com the vault cannot read the keys: copy the content of `https://token.actions.githubusercontent.com/.well-known/jwks` on a computer with internet and paste it. GitHub changes these keys from time to time; then paste them again.

- Issuer: `https://token.actions.githubusercontent.com`
- Claim rules, all three lines:

```
repository = my-org/my-repo
ref = refs/heads/main
event_name = push
```

`repository` alone admits every branch and every job of the repository: whoever may push any branch reads the secret. Add `ref`, or `environment = production` for a job with `environment: production`, and protect that environment in GitHub with reviewers and allowed branches.

**Warning, `pull_request_target`.** A workflow with this event runs with the `ref` of the base branch, so `ref = refs/heads/main` admits it, also for a pull request from a fork. If it checks out the code of the pull request, a stranger's code gets the secret. Keep the rule on `event_name`, and have no `pull_request_target` workflow with `id-token: write`.

```yaml
permissions:
  id-token: write
  contents: read
jobs:
  read:
    runs-on: self-hosted
    steps:
      - name: Read a secret
        env:
          VAULT: https://vault.corp.example
          SRV_CA_FILE: /etc/srvault/ca.pem
        run: |
          set -euo pipefail
          jwt=$(printf 'header = "Authorization: bearer %s"\n' "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" |
            curl --fail --silent --show-error --config - \
              "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$VAULT" | jq -er .value)
          session=$(printf '{"machine":"ci-my-repo","token":"%s"}' "$jwt" |
            curl --fail --silent --show-error --cacert "$SRV_CA_FILE" \
              --header 'Content-Type: application/json' --data @- \
              "$VAULT/api/v1/auth/machine/jwt" | jq -er .token)
          values=$(printf 'header = "Authorization: Bearer %s"\n' "$session" |
            curl --fail --silent --show-error --cacert "$SRV_CA_FILE" \
              --config - "$VAULT/api/v1/app/secrets/my-secret" | jq -ec .values)
          # Use "$values" here, in this step. Do not print it.
```

The tokens go to `curl` through a pipe, so they are in no process argument. `SRV_CA_FILE` is the file with the CA certificate of the vault.

## GitLab CI
- Issuer: the address of your GitLab, for example `https://gitlab.corp.example`
- Key address: `https://gitlab.corp.example/oauth/discovery/keys`, with the CA of that server
- Claim rules: `project_path = group/project` and, for protected branches only, `ref_protected = true`

```yaml
read:
  id_tokens:
    VAULT_ID_TOKEN:
      aud: https://vault.corp.example
  script:
    - |
      set -eu
      session=$(printf '{"machine":"ci-my-project","token":"%s"}' "$VAULT_ID_TOKEN" |
        curl --fail --silent --show-error --cacert "$SRV_CA_FILE" \
          --header 'Content-Type: application/json' --data @- \
          https://vault.corp.example/api/v1/auth/machine/jwt | jq -er .token)
      values=$(printf 'header = "Authorization: Bearer %s"\n' "$session" |
        curl --fail --silent --show-error --cacert "$SRV_CA_FILE" \
          --config - https://vault.corp.example/api/v1/app/secrets/my-secret | jq -ec .values)
      # Use "$values" here, in this script. Do not print it.
```

A token of GitLab lives as long as the job may run. A job with a limit over 24 hours is refused.

## Kubernetes
The key list of a cluster usually needs a login, so paste it:

```sh
kubectl get --raw /.well-known/openid-configuration | jq -r .issuer   # the issuer
kubectl get --raw /openid/v1/jwks                                     # the keys
```

- Claim rules: `sub = system:serviceaccount:my-namespace:my-account`

The pod asks for a token with the audience of the vault:

```yaml
spec:
  serviceAccountName: my-account
  containers:
    - name: app
      volumeMounts:
        - { name: vault-token, mountPath: /var/run/srvault, readOnly: true }
  volumes:
    - name: vault-token
      projected:
        sources:
          - serviceAccountToken:
              path: token
              audience: https://vault.corp.example
              expirationSeconds: 3600
```

The application reads `/var/run/srvault/token` each time it signs in (Kubernetes replaces the file before it ends) and sends it as above.

## The secret id and the AWS access key
A machine that still uses them:

- Both end on the same day, 90 days after they were made if you write nothing else. The day is shown with the new credentials and in the form of the machine, and the first page warns 30 days before.
- "New secret" keeps the access key. With 0 hours, for a machine that is switched off, or when the secret has already ended, the access key ends as well; then choose new credentials.
- While an old secret still works, another new one is refused unless you ask for 0 hours.
- The largest number of sign-ins does not count requests with the access key.
- Sessions and temporary AWS keys made before the end work until their own end, 12 hours at most.
- A restored backup brings back the count of sign-ins from the day of the backup. After a restore make a new secret where the number matters.
