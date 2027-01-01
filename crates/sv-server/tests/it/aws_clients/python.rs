//! boto3 and aws-secretsmanager-caching.
use super::{Bench, CACHE};

const DOCKERFILE: &str = r#"
FROM python:3.14-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
RUN pip install --no-cache-dir boto3==1.45.11 aws-secretsmanager-caching==1.2.0
COPY main.py /main.py
COPY ca.pem /ca.pem
CMD ["python", "-u", "/main.py"]
"#;

const CACHE_PROGRAM: &str = r#"
import os, time, boto3, botocore
from importlib.metadata import version
from aws_secretsmanager_caching import SecretCache, SecretCacheConfig

def ask(line):
    print(line, flush=True)
    return input()

def case(name, ok, why=""):
    print(("@ok " + name) if ok else ("@no " + name + " " + why), flush=True)

print("@version aws-secretsmanager-caching", version("aws-secretsmanager-caching"), "boto3", boto3.__version__)
client = boto3.client("secretsmanager")
name = os.environ["PREFIX"] + "k"
client.create_secret(Name=name, SecretString="v1")
cache = SecretCache(config=SecretCacheConfig(secret_refresh_interval=5), client=client)
first = cache.get_secret_string(name)
before = ask("@requests")
second = cache.get_secret_string(name)
after = ask("@requests")
case("cache_hit", first == second == "v1" and before == after, before + " " + after)
ask("@put " + name + " v2")
time.sleep(7)
case("cache_refresh", cache.get_secret_string(name) == "v2")
"#;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "real run in a container, see docs/manual/aws-clients.md"]
async fn python_cache() {
    let files = [("Dockerfile", DOCKERFILE), ("main.py", CACHE_PROGRAM)];
    Bench::new()
        .await
        .check("python-cache", &files, CACHE)
        .await;
}
