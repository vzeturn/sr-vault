//! AWS Secrets Manager Agent (now "AWS Workload Credentials Provider"), built from its source without a change.
use super::Bench;

const DOCKERFILE: &str = r#"
FROM rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS build
RUN apt-get update && apt-get install -y --no-install-recommends git gcc g++ make cmake perl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN git init -q && git fetch -q --depth 1 https://github.com/aws/aws-workload-credentials-provider \
      e3ac0c5f13a9b1dcf6851491a7237eec9882e3ac && git checkout -q FETCH_HEAD
RUN cargo build --locked --release -p aws_workload_credentials_provider

FROM rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/aws-workload-credentials-provider /usr/local/bin/agent
COPY config.toml run.sh /
COPY ca.pem /ca.pem
CMD ["sh", "/run.sh"]
"#;

const CONFIG: &str = r#"
[capabilities.secrets_manager]
http_port = 2773
region = "us-east-1"
validate_credentials = false

[capabilities.secrets_manager.cache]
ttl_seconds = 5
"#;

const RUN: &str = r#"
export AWS_TOKEN=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
export RUST_LOG=warn
echo "@version aws-workload-credentials-provider $(/usr/local/bin/agent --version 2>&1 | head -1)"
/usr/local/bin/agent sm start --config /config.toml >/tmp/agent.log 2>&1 &
for i in $(seq 30); do curl -s localhost:2773/ping >/dev/null && break; sleep 1; done
name="${PREFIX}k"
# The secret is made by the test: the agent only reads.
echo "@create $name"
read answer
url="http://localhost:2773/secretsmanager/get?secretId=$name"
read_value() { curl -s -H "X-Aws-Parameters-Secrets-Token: $AWS_TOKEN" "$url"; }
case "$(read_value)" in *'"SecretString":"v1"'*) echo "@ok agent_read" ;; *) echo "@no agent_read"; cat /tmp/agent.log ;; esac
code=$(curl -s -o /dev/null -w '%{http_code}' "$url")
[ "$code" = 403 ] && echo "@ok agent_token_required" || echo "@no agent_token_required $code"
echo "@put $name v2"
read answer
sleep 7
case "$(read_value)" in *'"SecretString":"v2"'*) echo "@ok agent_new_value" ;; *) echo "@no agent_new_value" ;; esac
"#;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "real run in a container, see docs/manual/aws-clients.md"]
async fn secrets_manager_agent() {
    let b = Bench::new().await;
    let files = [
        ("Dockerfile", DOCKERFILE),
        ("config.toml", CONFIG),
        ("run.sh", RUN),
    ];
    let expect = ["agent_read", "agent_token_required", "agent_new_value"];
    b.check("agent", &files, &expect).await;
}
