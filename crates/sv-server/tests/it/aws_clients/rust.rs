//! AWS SDK for Rust and aws_secretsmanager_caching.
use super::{Bench, CACHE, LIFECYCLE};

const DOCKERFILE: &str = r#"
FROM rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e
RUN apt-get update && apt-get install -y --no-install-recommends gcc g++ make cmake perl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY Cargo.toml .
COPY src src
RUN cargo build
COPY ca.pem /ca.pem
CMD ["/app/target/debug/app"]
"#;

const MANIFEST: &str = r#"
[package]
name = "app"
version = "0.0.0"
edition = "2024"

[dependencies]
aws-config = "=1.15.1"
aws-sdk-secretsmanager = "=1.135.0"
tokio = { version = "1", features = ["rt-multi-thread", "macros", "time"] }
"#;

const HELPERS: &str = r#"
fn ask(line: &str) -> String {
    println!("{line}");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).unwrap();
    answer.trim().to_owned()
}
fn say(name: &str, ok: bool) {
    println!("{} {name}", if ok { "@ok" } else { "@no" });
}
"#;

const PROGRAM: &str = r#"
use aws_sdk_secretsmanager::config::Credentials;
use aws_sdk_secretsmanager::error::ProvideErrorMetadata as _;
use aws_sdk_secretsmanager::types::{Filter, FilterNameStringType, Tag};
use aws_sdk_secretsmanager::Client;
«HELPERS»
type Failure = Box<dyn std::error::Error>;

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let client = Client::new(&config);
    let p = std::env::var("PREFIX")?;
    let a = format!("{p}a");
    println!("@version aws-sdk-secretsmanager 1.135.0");
    let get = || client.get_secret_value().secret_id(&a);
    macro_rules! value {
        ($call:expr) => {
            $call.send().await?.secret_string().unwrap_or_default()
        };
    }

    let made = client.create_secret().name(&a).secret_string("v1").description("made up").send().await?;
    let v1 = made.version_id().unwrap_or_default().to_owned();
    for n in ["b", "c"] {
        client.create_secret().name(format!("{p}{n}")).secret_string(n).send().await?;
    }
    say("create", !v1.is_empty());
    say("get", value!(get()) == "v1");
    let put = client.put_secret_value().secret_id(&a).secret_string("v2").send().await?;
    let v2 = put.version_id().unwrap_or_default().to_owned();
    say("put", value!(get()) == "v2");
    say("version_stage", value!(get().version_stage("AWSPREVIOUS")) == "v1" && value!(get().version_id(&v1)) == "v1");
    let describe = || client.describe_secret().secret_id(&a).send();
    let d = describe().await?;
    say("describe", d.name() == Some(a.as_str()) && d.description() == Some("made up")
        && d.version_ids_to_stages().is_some_and(|m| m.len() >= 2));
    let filter = Filter::builder().key(FilterNameStringType::Name).values(&p).build();
    let mut pages = client.list_secrets().filters(filter).max_results(1).into_paginator().send();
    let (mut names, mut count) = (std::collections::BTreeSet::new(), 0);
    while let Some(page) = pages.next().await {
        count += 1;
        for s in page?.secret_list() {
            names.insert(s.name().unwrap_or_default().to_owned());
        }
    }
    say("list_pages_filter", names.len() == 3 && count >= 3);
    client.update_secret_version_stage().secret_id(&a).version_stage("AWSCURRENT")
        .move_to_version_id(&v1).remove_from_version_id(&v2).send().await?;
    say("update_stage", value!(get()) == "v1");
    client.tag_resource().secret_id(&a).tags(Tag::builder().key("env").value("test").build()).send().await?;
    let with = describe().await?.tags().iter().any(|t| t.key() == Some("env") && t.value() == Some("test"));
    client.untag_resource().secret_id(&a).tag_keys("env").send().await?;
    say("tags", with && !describe().await?.tags().iter().any(|t| t.key() == Some("env")));
    let deleted = client.delete_secret().secret_id(&a).recovery_window_in_days(7).send().await?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64;
    let days = deleted.deletion_date().map_or(0, |at| (at.secs() - now + 3600) / 86400);
    let refused = get().send().await.err().is_some_and(|e| e.into_service_error().is_invalid_request_exception());
    say("delete_window", days == 7 && refused);
    client.restore_secret().secret_id(&a).send().await?;
    say("restore", value!(get()) == "v1");
    let batch = client.batch_get_secret_value().secret_id_list(&a).secret_id_list(format!("{p}b"))
        .secret_id_list(format!("{p}c")).send().await?;
    say("batch_get", batch.secret_values().len() == 3);
    let other = aws_sdk_secretsmanager::config::Builder::from(&config)
        .credentials_provider(Credentials::new(std::env::var("APP_KEY_ID")?, std::env::var("APP_SECRET_KEY")?,
            None, None, "app"))
        .build();
    let denied = Client::from_conf(other).put_secret_value().secret_id(&a).secret_string("no").send().await;
    say("access_denied", denied.err().is_some_and(|e| e.code() == Some("AccessDeniedException")));
    let missing = client.get_secret_value().secret_id(format!("{p}none")).send().await;
    say("not_found", missing.err().is_some_and(|e| e.into_service_error().is_resource_not_found_exception()));
    let before: u64 = ask("@requests").parse()?;
    for _ in 0..60 {
        describe().await?;
    }
    let after: u64 = ask("@requests").parse()?;
    println!("requests for 60 calls: {}", after - before);
    say("throttle_retry", after - before > 60);
    Ok(())
}
"#;

const CACHE_PROGRAM: &str = r#"
use aws_secretsmanager_caching::SecretsManagerCachingClient;
use std::num::NonZeroUsize;
use std::time::Duration;
«HELPERS»
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let client = aws_sdk_secretsmanager::Client::new(&config);
    let name = format!("{}k", std::env::var("PREFIX")?);
    println!("@version aws_secretsmanager_caching 3.0.0");
    client.create_secret().name(&name).secret_string("v1").send().await?;
    let cache = SecretsManagerCachingClient::new(client, NonZeroUsize::new(10).unwrap(), Duration::from_secs(5), false)?;
    let read = || async { cache.get_secret_value(&name, None, None, false, None).await };
    let first = read().await?.secret_string.unwrap_or_default();
    let before = ask("@requests");
    let second = read().await?.secret_string.unwrap_or_default();
    say("cache_hit", first == "v1" && second == "v1" && before == ask("@requests"));
    ask(&format!("@put {name} v2"));
    tokio::time::sleep(Duration::from_secs(7)).await;
    say("cache_refresh", read().await?.secret_string.unwrap_or_default() == "v2");
    Ok(())
}
"#;

async fn run(name: &str, program: &str, more: &str, expect: &[&str]) {
    let program = program.replace("«HELPERS»", HELPERS);
    let manifest = format!("{MANIFEST}{more}");
    let files = [
        ("Dockerfile", DOCKERFILE),
        ("Cargo.toml", manifest.as_str()),
        ("src/main.rs", program.as_str()),
    ];
    Bench::new().await.check(name, &files, expect).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "real run in a container, see docs/manual/aws-clients.md"]
async fn rust_sdk() {
    run("rust", PROGRAM, "", LIFECYCLE).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "real run in a container, see docs/manual/aws-clients.md"]
async fn rust_cache() {
    run(
        "rust-cache",
        CACHE_PROGRAM,
        "aws_secretsmanager_caching = \"=3.0.0\"\n",
        CACHE,
    )
    .await;
}
