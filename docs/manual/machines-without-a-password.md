# Machines that sign in with a signed token

A CI job or a pod gets a short signed token from its own platform and changes it for a session of the vault. It stores no secret id.

**What was run:** none of the three examples below was run against a real Kubernetes, GitHub or GitLab. The check of the tokens is tested with keys and tokens made by the tests. Try each with one machine that may read a test secret only.

## In the vault
Open Machines, make or edit a machine, and fill in "Sign-in with a signed token":

| Field | Meaning |
|---|---|
| Issuer | exactly the `iss` of the tokens |
| Audience | a word of your choice for this vault, for example its address; the job asks for it |
| Claim rules | one per line, `name = value`; a value may end in `*`. One must name the subject, repository, project or namespace |
| Keys (JWKS) | the key list of the issuer, pasted |
| or: key address and CA | an `https://` address of the key list and the CA certificate that signed its server certificate |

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
- Claim rules: `repository = my-org/my-repo` and, for one branch, `ref = refs/heads/main`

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
