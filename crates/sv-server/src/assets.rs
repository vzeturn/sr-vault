//! Files of the browser interface, embedded at build time (see build.rs).
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use std::collections::HashMap;
use std::sync::LazyLock;
use sv_auth::crypto::sha256_hex;

include!(concat!(env!("OUT_DIR"), "/ui_files.rs"));

struct File {
    content: &'static [u8],
    kind: &'static str,
    etag: String,
    cache: &'static str,
}

static BY_PATH: LazyLock<HashMap<&'static str, File>> = LazyLock::new(|| {
    FILES
        .iter()
        .map(|(path, content)| {
            let file = File {
                content,
                kind: kind(path),
                etag: format!("\"{}\"", &sha256_hex(content)[..32]),
                cache: if has_hash(path) {
                    "public, max-age=31536000, immutable"
                } else {
                    "no-cache"
                },
            };
            (*path, file)
        })
        .collect()
});

/// The build tool puts 16 hex digits into the names of files that never change.
fn has_hash(path: &str) -> bool {
    path.split(['-', '_', '.', '/'])
        .any(|p| p.len() == 16 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn kind(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or_default() {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "wasm" => "application/wasm",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "json" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Only exact names of embedded files: there is no path to walk out of.
pub fn serve(path: &str, headers: &HeaderMap) -> Option<Response> {
    let path = if path == "/" { "/index.html" } else { path };
    let file = BY_PATH.get(path)?;
    let known = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|e| e.trim() == file.etag));
    let mut r = if known {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        Bytes::from_static(file.content).into_response()
    };
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(file.kind));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(file.cache));
    if let Ok(v) = HeaderValue::from_str(&file.etag) {
        h.insert(header::ETAG, v);
    }
    Some(r)
}
