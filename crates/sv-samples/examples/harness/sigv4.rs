//! Checks the AWS signature (Version 4) of a request, so that a sample with the wrong key does not pass.
use aws_lc_rs::{digest, hmac};
use axum::http::HeaderMap;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn sha256(data: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, data).as_ref())
}
fn sign(key: &[u8], text: &str) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&key, text.as_bytes()).as_ref().to_vec()
}

/// True for a signature with this key, for Secrets Manager. Only for POST / without a query.
pub fn valid(headers: &HeaderMap, body: &[u8], key_id: &str, secret: &str) -> bool {
    check(headers, body, key_id, secret).unwrap_or(false)
}

fn check(headers: &HeaderMap, body: &[u8], key_id: &str, secret: &str) -> Option<bool> {
    let given = headers
        .get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("AWS4-HMAC-SHA256 ")?;
    let part = |name: &str| {
        given
            .split(',')
            .find_map(|p| p.trim().strip_prefix(name)?.strip_prefix('='))
    };
    let (who, scope) = part("Credential")?.split_once('/')?;
    let (date, region) = scope
        .strip_suffix("/secretsmanager/aws4_request")?
        .split_once('/')?;
    let signed = part("SignedHeaders")?;
    if who != key_id || !signed.split(';').any(|h| h == "host") {
        return Some(false);
    }
    let mut lines = String::new();
    for name in signed.split(';') {
        let values: Option<Vec<_>> = headers
            .get_all(name)
            .iter()
            .map(|v| v.to_str().ok().map(str::trim))
            .collect();
        lines += &format!("{name}:{}\n", values?.join(","));
    }
    let request = format!("POST\n/\n\n{lines}\n{signed}\n{}", sha256(body));
    let time = headers.get("x-amz-date")?.to_str().ok()?;
    let text = format!(
        "AWS4-HMAC-SHA256\n{time}\n{scope}\n{}",
        sha256(request.as_bytes())
    );
    let mut key = format!("AWS4{secret}").into_bytes();
    for step in [date, region, "secretsmanager", "aws4_request"] {
        key = sign(&key, step);
    }
    Some(hex(&sign(&key, &text)) == part("Signature")?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Made with "curl --aws-sigv4 aws:amz:us-east-1:secretsmanager".
    #[test]
    fn a_signature_is_for_one_key_and_one_text() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("host", "vault.test:8443"),
            ("x-amz-date", "20261225T101729Z"),
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", "secretsmanager.GetSecretValue"),
            (
                "authorization",
                "AWS4-HMAC-SHA256 Credential=made-up-id/20261225/us-east-1/secretsmanager/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature=ebf3ecf14be17b33a0962923abfce35556b308be2a16d2940f4191ce636d68de",
            ),
        ] {
            headers.insert(name, value.parse().unwrap());
        }
        let body = br#"{"SecretId":"x"}"#;
        assert!(valid(&headers, body, "made-up-id", "made-up-key"));
        assert!(!valid(
            &headers,
            br#"{"SecretId":"y"}"#,
            "made-up-id",
            "made-up-key"
        ));
        assert!(!valid(&headers, body, "made-up-id", "other"));
        assert!(!valid(&headers, body, "other-id", "made-up-key"));
        headers.insert("host", "stranger.test".parse().unwrap());
        assert!(!valid(&headers, body, "made-up-id", "made-up-key"));
        headers.remove("authorization");
        assert!(!valid(&headers, body, "made-up-id", "made-up-key"));
    }
}
