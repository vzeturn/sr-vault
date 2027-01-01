//! External Secrets Operator with its AWS provider in a throw-away k3s.
use super::Bench;
use super::bench::{docker, tail};
use serde_json::json;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::Duration;

const NODE: &str = "sv-sdk-k3s";
const IMAGE: &str = "rancher/k3s:v1.37.4-k3s1@sha256:df13d70f3ae9f8b4fc60516ef6c78d6f7da7367e41016611ed9a7f2e9b804f9a";
const CHART: &str = "3.0.0";

fn apply(manifest: &str) {
    let mut child = Command::new("docker")
        .args(["exec", "--interactive", NODE, "kubectl", "apply", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(manifest.as_bytes())
        .unwrap();
    let done = child.wait_with_output().unwrap();
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
}

fn kubectl(args: &[&str]) -> (bool, String) {
    let mut all = vec!["exec", NODE, "kubectl"];
    all.extend(args);
    docker(&all)
}

async fn until(what: &str, seconds: u64, mut ready: impl FnMut() -> bool) {
    for _ in 0..seconds / 3 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    let state = kubectl(&[
        "get",
        "pods,externalsecrets,secretstores,jobs",
        "--all-namespaces",
    ])
    .1;
    let events = kubectl(&[
        "get",
        "events",
        "--all-namespaces",
        "--sort-by=.lastTimestamp",
    ])
    .1;
    let helm = kubectl(&[
        "-n",
        "kube-system",
        "logs",
        "job/helm-install-external-secrets",
        "--tail=20",
    ])
    .1;
    docker(&["rm", "--force", "--volumes", NODE]);
    panic!("{what} did not happen\n{state}\n{}\n{helm}", tail(&events));
}

fn operator(address: &str, host: &str, ca: &str) -> String {
    let ca = ca.lines().map(|l| format!("    {l}\n")).collect::<String>();
    format!(
        r#"apiVersion: v1
kind: Namespace
metadata: {{ name: external-secrets }}
---
apiVersion: v1
kind: ConfigMap
metadata: {{ name: vault-ca, namespace: external-secrets }}
data:
  ca.pem: |
{ca}---
apiVersion: helm.cattle.io/v1
kind: HelmChart
metadata: {{ name: external-secrets, namespace: kube-system }}
spec:
  repo: https://charts.external-secrets.io
  chart: external-secrets
  version: "{CHART}"
  targetNamespace: external-secrets
  valuesContent: |-
    webhook: {{ create: false }}
    certController: {{ create: false }}
    crds: {{ conversion: {{ enabled: false }} }}
    hostAliases: [ {{ ip: "{host}", hostnames: ["host.docker.internal"] }} ]
    extraEnv:
      - {{ name: AWS_SECRETSMANAGER_ENDPOINT, value: "{address}" }}
      - {{ name: SSL_CERT_FILE, value: /vault-ca/ca.pem }}
    extraVolumes: [ {{ name: vault-ca, configMap: {{ name: vault-ca }} }} ]
    extraVolumeMounts: [ {{ name: vault-ca, mountPath: /vault-ca }} ]
"#
    )
}

const WORKLOAD: &str = r#"apiVersion: external-secrets.io/v1
kind: SecretStore
metadata: { name: vault }
spec:
  provider:
    aws:
      service: SecretsManager
      region: us-east-1
      auth:
        secretRef:
          accessKeyIDSecretRef: { name: vault-key, key: id }
          secretAccessKeySecretRef: { name: vault-key, key: secret }
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: { name: app }
spec:
  refreshInterval: 5s
  secretStoreRef: { name: vault, kind: SecretStore }
  target: { name: app }
  data:
    - secretKey: value
      remoteRef: { key: erp/k8s/k }
---
apiVersion: v1
kind: Pod
metadata: { name: app }
spec:
  containers:
    - name: app
      image: busybox:1.37
      command: ["sleep", "900"]
      volumeMounts: [ { name: app, mountPath: /secret } ]
  volumes: [ { name: app, secret: { secretName: app } } ]
"#;

fn seen_by_pod(value: &str) -> bool {
    let (ok, text) = kubectl(&["exec", "app", "--", "cat", "/secret/value"]);
    ok && text == value
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "real run in a k3s container, needs about 5 minutes"]
async fn external_secrets_in_k3s() {
    let b = Bench::new().await;
    docker(&["rm", "--force", "--volumes", NODE]);
    let (ok, text) = docker(&[
        // The default bridge: on a network of our own the pods cannot reach the name server of Docker.
        "run",
        "--detach",
        "--privileged",
        "--name",
        NODE,
        "--add-host",
        "host.docker.internal:host-gateway",
        IMAGE,
        "server",
        "--disable=traefik",
        "--disable=metrics-server",
    ]);
    assert!(ok, "{text}");
    until("the node is ready", 150, || {
        kubectl(&["get", "nodes"]).1.contains(" Ready")
    })
    .await;
    let hosts = docker(&["exec", NODE, "cat", "/etc/hosts"]).1;
    let host = hosts
        .lines()
        .find(|l| l.contains("host.docker.internal"))
        .and_then(|l| l.split_whitespace().next())
        .expect("the address of the host");
    apply(&operator(&b.address, host, &b.ca()));
    until("the operator runs", 240, || {
        kubectl(&["get", "crd", "externalsecrets.external-secrets.io"]).0
            && kubectl(&[
                "-n",
                "external-secrets",
                "rollout",
                "status",
                "deploy/external-secrets",
                "--timeout=2s",
            ])
            .0
    })
    .await;
    b.call(
        "CreateSecret",
        json!({ "Name": "erp/k8s/k", "SecretString": "v1" }),
    )
    .await;
    // Made up and gone with this container.
    let key = format!(
        "apiVersion: v1\nkind: Secret\nmetadata: {{ name: vault-key }}\nstringData: {{ id: \"{}\", secret: \"{}\" }}\n",
        b.app.key.id, b.app.key.secret
    );
    apply(&key);
    apply(WORKLOAD);
    until("the pod sees the value", 180, || seen_by_pod("v1")).await;
    println!("kubernetes: ok pod_sees_value");
    b.call(
        "PutSecretValue",
        json!({ "SecretId": "erp/k8s/k", "SecretString": "v2" }),
    )
    .await;
    until("the pod sees the new value", 180, || seen_by_pod("v2")).await;
    println!("kubernetes: ok pod_sees_new_value");
    println!("{}", kubectl(&["version"]).1);
    docker(&["rm", "--force", "--volumes", NODE]);
}
