# The libraries and tools of AWS with the vault

An application that uses AWS Secrets Manager moves by settings. It needs three things.

1. **Address** of the vault: `AWS_ENDPOINT_URL_SECRETS_MANAGER=https://vault.corp.example`
2. **Authority** of the vault, its CA file (see the table).
3. **Key pair** of a machine: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, with `AWS_REGION=us-east-1` (any region).

Give the key pair to the process from where your platform keeps secrets. Do not write it into a file of the project, an image or a command line. Give the machine only the rights it needs, on one folder.

Sign-in without a password (docs/manual/machines-without-a-password.md) does not work with these libraries yet: no route of the server hands out temporary AWS keys.

## What each one needs

| Client | Address | Authority |
|---|---|---|
| Python, Rust, PHP, Ruby, CLI | the variable above | `AWS_CA_BUNDLE=/path/ca.pem` (PHP: also the option `http.verify`) |
| Go | the variable above | `AWS_CA_BUNDLE` |
| JavaScript | the variable above | `NODE_EXTRA_CA_CERTS=/path/ca.pem` |
| Java, JDBC | the variable above | import into the trust store: `keytool -importcert -cacerts -alias vault -file ca.pem` |
| .NET | the variable above | `SSL_CERT_FILE=/path/ca.pem` on Linux; on Windows the certificate store (not run) |

Nothing else changes in the code. The caching libraries take the client of the SDK.

**JDBC.** URL `jdbc-secretsmanager:postgresql://host:5432/db`, the user is the name of the secret, the password is empty. The secret is JSON with `username` and `password`.

**Agent** (aws-workload-credentials-provider). Set the address and the authority as above and `validate_credentials = false` under `[capabilities.secrets_manager]` (the check calls AWS STS). Applications send the token of the agent in `X-Aws-Parameters-Secrets-Token`.

**Terraform.**

```hcl
provider "aws" {
  region                      = "us-east-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
  endpoints { secretsmanager = "https://vault.corp.example" }
}
```

A `Principal` of a resource policy is `arn:aws:iam::000000000000:user/<name of the machine>`. The state file of Terraform holds secret values: protect it.

**Rules for machines** (a resource policy, also in the web console on a secret):

- In a `Deny`, `NotPrincipal` with named machines is accepted: the statement holds for every machine that is not named, also one that is added later.
- A person who manages a secret sees the names of all machines of the vault in the form of the rules, also of machines with no right on that secret.
- A condition "`secretsmanager:VersionStage` is not X" holds only when no label of the version is X: a version that carries X together with another label is not refused by it.
- The web console saves or removes rules, uses a version again, changes a label and removes a secret only on top of the secret as it was read; after a change in between it answers 409 and you open the secret again. `PutResourcePolicy` of AWS clients has no such check.

**Kubernetes.** Use External Secrets Operator with its AWS provider: `AWS_SECRETSMANAGER_ENDPOINT` and `SSL_CERT_FILE` on the operator, the key pair in a `Secret` that the `SecretStore` names. The CSI provider of AWS cannot be used (docs/aws-parity.md, section D).

## Run the proofs again

Needs Docker and the internet for images and packages. Nothing goes to AWS.

```sh
cargo test -p sv-server --test it aws_clients:: -- --ignored --nocapture --test-threads=1
```

A name after `aws_clients::` takes one run (`java`, `go::go_cache`, `kubernetes`). `SV_SDK_KEEP=1` keeps the images. Containers, images and the network have names that begin with `sv-sdk-`.
