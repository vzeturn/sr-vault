//! The real AWS CLI and boto3 against the server (docs/tests/sv-server.md, W1). Needs Docker and the internet for the
//! images, so it is run by hand:
//! cargo test -p sv-server --test it aws_sdk:: -- --ignored --test-threads=1 --nocapture
use crate::outside::{HOST, Outside};
use std::io::Write as _;
use std::process::{Command, Stdio};

const AWS_CLI: &str = "amazon/aws-cli:2.31.0";
const PYTHON: &str = "python:3.13-slim";

/// Runs a script in a container that disappears at its end. Keys go in through the environment, never through arguments.
fn container(name: &str, image: &str, shell: &str, o: &Outside, script: &str) {
    let ca = &o.facts.ca;
    let (id, secret) = &o.facts.key;
    let mut child = Command::new("docker")
        .args([
            "run",
            "--rm",
            "-i",
            "--name",
            name,
            "-m",
            "512m",
            "--add-host",
        ])
        .arg(format!("{HOST}:host-gateway"))
        .args([
            "-e",
            "AWS_ACCESS_KEY_ID",
            "-e",
            "AWS_SECRET_ACCESS_KEY",
            "-e",
            "AWS_DEFAULT_REGION=eu-central-1",
        ])
        .args(["-e", "AWS_CA_BUNDLE=/tmp/ca.pem", "-e", "AWS_PAGER="])
        .arg("-e")
        .arg(format!("AWS_ENDPOINT_URL=https://{HOST}:{}", o.facts.port))
        .args(["--entrypoint", shell, image, "-s"])
        .env("AWS_ACCESS_KEY_ID", id)
        .env("AWS_SECRET_ACCESS_KEY", secret)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let text = format!("set -eu\ncat > /tmp/ca.pem <<'END_OF_CA'\n{ca}\nEND_OF_CA\n{script}");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success(), "{image}");
}

const CLI: &str = r#"
aws --version
sm() { aws secretsmanager "$@"; }
eq() { [ "$1" = "$2" ] || { echo "got [$1], want [$2]"; exit 1; }; echo "ok $3"; }
fails() { want=$1; shift; if out=$("$@" 2>&1); then echo "no error: $*"; exit 1; fi
  case "$out" in *"($want)"*) echo "ok $want";; *) echo "want $want, got: $out"; exit 1;; esac; }

arn=$(sm create-secret --name erp/cli --description "from the CLI" --secret-string '{"username":"u","password":"one"}' \
  --tags Key=team,Value=blue --query ARN --output text)
eq "$(sm get-secret-value --secret-id erp/cli --query SecretString --output text)" '{"password":"one","username":"u"}' create-secret
eq "$(sm get-secret-value --secret-id "$arn" --query Name --output text)" erp/cli get-secret-value
sm put-secret-value --secret-id erp/cli --secret-string two > /dev/null
eq "$(sm get-secret-value --secret-id erp/cli --query SecretString --output text)" two put-secret-value
eq "$(sm get-secret-value --secret-id erp/cli --version-stage AWSPREVIOUS --query SecretString --output text)" \
  '{"password":"one","username":"u"}' stage
printf '\000\001\002' > /tmp/bin
sm update-secret --secret-id erp/cli --description changed --secret-binary fileb:///tmp/bin > /dev/null
eq "$(sm get-secret-value --secret-id erp/cli --query SecretBinary --output text)" AAEC update-secret
eq "$(sm describe-secret --secret-id erp/cli --query Description --output text)" changed describe-secret
eq "$(sm describe-secret --secret-id erp/cli --query 'Tags[0].Value' --output text)" blue tags
eq "$(sm list-secrets --filters Key=name,Values=erp/cli --query 'SecretList[].Name' --output text)" erp/cli list-secrets
eq "$(sm list-secret-version-ids --secret-id erp/cli --include-deprecated --query 'length(Versions)' --output text)" 3 list-secret-version-ids
eq "$(sm batch-get-secret-value --secret-id-list erp/cli erp/none --query 'Errors[0].ErrorCode' --output text)" \
  ResourceNotFoundException batch-get-secret-value
eq "$(sm get-random-password --password-length 20 --exclude-punctuation --query 'length(RandomPassword)' --output text)" 20 get-random-password
eq "$(sm rotate-secret --secret-id erp/db --query Name --output text)" erp/db rotate-secret
sm delete-secret --secret-id erp/cli --recovery-window-in-days 30 > /dev/null
fails InvalidRequestException aws secretsmanager get-secret-value --secret-id erp/cli
eq "$(sm restore-secret --secret-id erp/cli --query Name --output text)" erp/cli restore-secret
sm get-secret-value --secret-id erp/cli > /dev/null
fails ResourceNotFoundException aws secretsmanager get-secret-value --secret-id crm/none
fails ResourceExistsException aws secretsmanager create-secret --name erp/cli --secret-string x
fails InvalidParameterException aws secretsmanager delete-secret --secret-id erp/cli --force-delete-without-recovery
fails UnknownOperationException aws secretsmanager get-resource-policy --secret-id erp/cli
export AWS_SECRET_ACCESS_KEY=0123456789012345678901234567890123456789
fails InvalidSignatureException aws secretsmanager list-secrets
echo "all of the CLI"
"#;

const BOTO: &str = r#"
pip install --quiet --root-user-action=ignore --disable-pip-version-check boto3==1.40.40
cat > /tmp/t.py <<'END_OF_TEST'
import json, os, uuid, boto3
from botocore.exceptions import ClientError
print("boto3", boto3.__version__)
c = boto3.client("secretsmanager")
x = c.exceptions

def fails(kind, f, **a):
    try:
        f(**a)
    except kind as e:
        assert e.response["ResponseMetadata"]["RequestId"], e
        print("ok", e.response["Error"]["Code"])
        return e.response["Error"]
    raise SystemExit(f"no error from {f}")

token = str(uuid.uuid4())
made = c.create_secret(Name="erp/boto", SecretString=json.dumps({"host": "db", "port": 1433}), ClientRequestToken=token)
assert made["VersionId"] == token
again = c.create_secret(Name="erp/boto", SecretString=json.dumps({"host": "db", "port": 1433}), ClientRequestToken=token)
assert (again["ARN"], again["VersionId"]) == (made["ARN"], token)
got = c.get_secret_value(SecretId=made["ARN"])
assert json.loads(got["SecretString"]) == {"host": "db", "port": 1433} and got["CreatedDate"].year >= 2025
data = bytes(range(256))
put = c.put_secret_value(SecretId="erp/boto", SecretBinary=data, VersionStages=["AWSPENDING"])
assert put["VersionStages"] == ["AWSPENDING"]
assert c.get_secret_value(SecretId="erp/boto", VersionStage="AWSPENDING")["SecretBinary"] == data
assert "SecretString" in c.get_secret_value(SecretId="erp/boto")
assert "VersionId" in c.update_secret(SecretId="erp/boto", SecretString="ü \n\" text", Description="d")
assert c.get_secret_value(SecretId="erp/boto")["SecretString"] == "ü \n\" text"
d = c.describe_secret(SecretId="erp/boto")
assert d["VersionIdsToStages"][token] == ["AWSPREVIOUS"] and d["Description"] == "d" and not d["RotationEnabled"]
for n in range(5):
    c.create_secret(Name=f"erp/page{n}", SecretString=str(n), Tags=[{"Key": "n", "Value": str(n)}])
pages = c.get_paginator("list_secrets").paginate(Filters=[{"Key": "name", "Values": ["erp/page"]}], PaginationConfig={"PageSize": 2})
names = [[s["Name"] for s in p["SecretList"]] for p in pages]
assert [len(p) for p in names] == [2, 2, 1], names
batch = c.batch_get_secret_value(SecretIdList=["erp/page1", "erp/page2", "erp/none"])
assert [v["SecretString"] for v in batch["SecretValues"]] == ["1", "2"] and len(batch["Errors"]) == 1
found = c.batch_get_secret_value(Filters=[{"Key": "tag-value", "Values": ["3"]}])
assert [v["SecretString"] for v in found["SecretValues"]] == ["3"]
v = c.list_secret_version_ids(SecretId="erp/boto", IncludeDeprecated=True)["Versions"]
assert len(v) == 3
p = c.get_random_password(PasswordLength=40, ExcludeCharacters="abc", IncludeSpace=True)["RandomPassword"]
assert len(p) == 40 and " " in p and not set("abc") & set(p)
assert c.rotate_secret(SecretId="erp/db")["Name"] == "erp/db"
gone = c.delete_secret(SecretId="erp/boto")
assert 29 <= (gone["DeletionDate"] - got["CreatedDate"]).days <= 30
fails(x.InvalidRequestException, c.get_secret_value, SecretId="erp/boto")
c.restore_secret(SecretId="erp/boto")
fails(x.ResourceNotFoundException, c.get_secret_value, SecretId="crm/none")
fails(x.ResourceExistsException, c.create_secret, Name="erp/boto", SecretString="other")
fails(x.InvalidParameterException, c.create_secret, Name="erp/kms", SecretString="v", KmsKeyId="alias/a")
bad = boto3.client("secretsmanager", aws_access_key_id=os.environ["AWS_ACCESS_KEY_ID"], aws_secret_access_key="0" * 40)
assert fails(ClientError, bad.list_secrets)["Code"] == "InvalidSignatureException"
print("all of boto3")
END_OF_TEST
python /tmp/t.py
"#;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Docker and the internet"]
async fn the_aws_cli_works() {
    let o = Outside::start(false).await;
    tokio::task::spawn_blocking(move || container("sv-test-awscli", AWS_CLI, "bash", &o, CLI))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Docker and the internet"]
async fn boto3_works() {
    let o = Outside::start(false).await;
    tokio::task::spawn_blocking(move || container("sv-test-boto3", PYTHON, "bash", &o, BOTO))
        .await
        .unwrap();
}
