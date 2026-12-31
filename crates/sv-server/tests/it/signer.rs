//! Signs a request as an AWS SDK does. Written from the AWS documentation; it shares no code with the server.
use crate::support::Client;
use aws_lc_rs::{digest, hmac};
use serde_json::Value;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

/// The AWS key of a machine.
#[derive(Clone)]
pub struct Key {
    pub id: String,
    pub secret: String,
}
impl Key {
    pub fn of(credentials: &Value) -> Self {
        let text = |n: &str| credentials[n].as_str().unwrap().to_owned();
        Self {
            id: text("access_key_id"),
            secret: text("secret_access_key"),
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn sha(b: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, b).as_ref())
}

/// The headers of one signed request.
pub fn sign(c: &Client, key: &Key, now_ms: i64, target: &str, body: &str) -> Client {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let t = time::OffsetDateTime::from_unix_timestamp(now_ms / 1000).unwrap();
    let day = format!("{:04}{:02}{:02}", t.year(), u8::from(t.month()), t.day());
    let at = format!("{day}T{:02}{:02}{:02}Z", t.hour(), t.minute(), t.second());
    let id = COUNT.fetch_add(1, Relaxed).to_string();
    // Sorted by name.
    let headers = [
        ("amz-sdk-invocation-id", id.as_str()),
        ("content-type", "application/x-amz-json-1.1"),
        ("host", "localhost"),
        ("x-amz-date", &at),
        ("x-amz-target", target),
    ];
    let lines: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let names = headers.map(|(k, _)| k).join(";");
    let request = format!("POST\n/\n\n{lines}\n{names}\n{}", sha(body.as_bytes()));
    let scope = format!("{day}/eu-central-1/secretsmanager/aws4_request");
    let text = format!(
        "AWS4-HMAC-SHA256\n{at}\n{scope}\n{}",
        sha(request.as_bytes())
    );
    let mut k = format!("AWS4{}", key.secret).into_bytes();
    for part in [
        &day,
        "eu-central-1",
        "secretsmanager",
        "aws4_request",
        &text,
    ] {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &k);
        k = hmac::sign(&key, part.as_bytes()).as_ref().to_vec();
    }
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={}",
        key.id,
        hex(&k)
    );
    let c = headers.iter().fold(c.clone(), |c, (k, v)| c.with(k, v));
    c.with("authorization", &auth)
}
