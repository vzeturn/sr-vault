//! Calls to /api/v1. Answers that may hold a value are read into memory that is wiped after use.
use crate::state::app;
use leptos::prelude::GetUntracked;
use serde::{Serialize, de::DeserializeOwned};
use sv_types::ApiError;
use zeroize::Zeroizing;

pub const PREFIX: &str = "/api/v1";
/// Header with the token of `Me.csrf`, on every write.
pub const CSRF_HEADER: &str = "X-CSRF-Token";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verb {
    Get,
    Post,
    Put,
    Delete,
}

impl Verb {
    pub fn name(self) -> &'static str {
        match self {
            Verb::Get => "GET",
            Verb::Post => "POST",
            Verb::Put => "PUT",
            Verb::Delete => "DELETE",
        }
    }
}

/// Why a call did not work. Holds no text from the server except a checked code and the request id.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Fail {
    pub code: String,
    pub request_id: Option<String>,
}

impl Fail {
    pub fn new(code: &str) -> Self {
        Fail {
            code: code.to_owned(),
            request_id: None,
        }
    }
    pub fn is(&self, code: &str) -> bool {
        self.code == code
    }
}

/// The code of the server if it looks like one, otherwise a code from the HTTP status.
pub fn classify(status: u16, body: &[u8]) -> Fail {
    let short = |t: &str, extra: &[u8]| {
        (1..=64).contains(&t.len())
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
    };
    let parsed: Option<ApiError> = serde_json::from_slice(body).ok();
    let request_id = parsed
        .as_ref()
        .map(|e| e.request_id.clone())
        .filter(|r| short(r, b"-_"));
    let code = parsed
        .map(|e| e.code)
        .filter(|c| short(c, b"_"))
        .unwrap_or_else(|| {
            match status {
                401 => "unauthenticated",
                403 => "forbidden",
                404 => "not_found",
                409 => "conflict",
                413 => "too_large",
                429 => "rate_limited",
                503 => "overloaded",
                _ => "bad_answer",
            }
            .to_owned()
        });
    Fail { code, request_id }
}

/// An empty body stands for "nothing".
pub fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, Fail> {
    let body = if body.is_empty() { b"null" } else { body };
    serde_json::from_slice(body).map_err(|_| Fail::new("bad_answer"))
}

pub type Answer = Result<(u16, Zeroizing<Vec<u8>>), Fail>;

/// What a call sends.
pub enum Payload {
    None,
    Json(Zeroizing<String>),
    File(web_sys::Blob),
    /// A file that goes with the setup code of a new machine.
    Setup(web_sys::Blob, Zeroizing<String>),
}

async fn exchange(verb: Verb, path: &str, payload: Payload) -> Result<Zeroizing<Vec<u8>>, Fail> {
    if !crate::calls::allowed(verb, path) {
        leptos::logging::error!("this call is not in the list of calls");
        return Err(Fail::new("not_found"));
    }
    let csrf = app().csrf();
    #[cfg(feature = "mock")]
    let answer = {
        let json = match &payload {
            Payload::Json(j) => j.to_string(),
            _ => String::new(),
        };
        let _ = csrf;
        crate::mock::exchange(verb, path, &json).await
    };
    #[cfg(not(feature = "mock"))]
    let answer = transport(verb, path, payload, csrf.as_deref()).await;
    let (status, body) = answer?;
    if (200..300).contains(&status) {
        return Ok(body);
    }
    let fail = classify(status, &body);
    app().saw_failure(&fail);
    Err(fail)
}

pub async fn get<T: DeserializeOwned>(path: &str) -> Result<T, Fail> {
    decode(&exchange(Verb::Get, path, Payload::None).await?)
}

pub async fn send<B: Serialize, T: DeserializeOwned>(
    verb: Verb,
    path: &str,
    body: &B,
) -> Result<T, Fail> {
    let json = serde_json::to_string(body).map_err(|_| Fail::new("bad_answer"))?;
    decode(&exchange(verb, path, Payload::Json(Zeroizing::new(json))).await?)
}

pub async fn post<B: Serialize, T: DeserializeOwned>(path: &str, body: &B) -> Result<T, Fail> {
    send(Verb::Post, path, body).await
}

pub async fn delete(path: &str) -> Result<(), Fail> {
    exchange(Verb::Delete, path, Payload::None)
        .await
        .map(|_| ())
}

pub async fn upload<T: DeserializeOwned>(
    verb: Verb,
    path: &str,
    file: web_sys::Blob,
) -> Result<T, Fail> {
    decode(&exchange(verb, path, Payload::File(file)).await?)
}

/// A file for a machine that is not set up: the setup code goes in a header. A code that cannot be one is not sent.
pub async fn upload_with_code<T: DeserializeOwned>(
    path: &str,
    file: web_sys::Blob,
    code: String,
) -> Result<T, Fail> {
    let code = Zeroizing::new(code);
    if code.is_empty() || !code.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return Err(Fail::new("bad_setup_code"));
    }
    let payload = Payload::Setup(file, code);
    decode(&exchange(Verb::Post, path, payload).await?)
}

/// For exports: the raw answer.
pub async fn post_raw<B: Serialize>(path: &str, body: &B) -> Result<Zeroizing<Vec<u8>>, Fail> {
    let json = serde_json::to_string(body).map_err(|_| Fail::new("bad_answer"))?;
    exchange(Verb::Post, path, Payload::Json(Zeroizing::new(json))).await
}

#[cfg_attr(feature = "mock", allow(dead_code))]
async fn transport(verb: Verb, path: &str, payload: Payload, csrf: Option<&str>) -> Answer {
    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_futures::JsFuture;
    let offline = |_: JsValue| Fail::new("offline");
    let init = web_sys::RequestInit::new();
    init.set_method(verb.name());
    init.set_cache(web_sys::RequestCache::NoStore);
    init.set_credentials(web_sys::RequestCredentials::SameOrigin);
    init.set_redirect(web_sys::RequestRedirect::Error);
    let headers = web_sys::Headers::new().map_err(offline)?;
    headers.set("Accept", "application/json").map_err(offline)?;
    // For the few texts that the vault writes itself, such as what a check found.
    headers
        .set("Accept-Language", app().lang.get_untracked().code())
        .map_err(offline)?;
    if let Some(token) = csrf.filter(|_| verb != Verb::Get) {
        headers.set(CSRF_HEADER, token).map_err(offline)?;
    }
    match &payload {
        Payload::None => {}
        Payload::Json(json) => {
            headers
                .set("Content-Type", "application/json")
                .map_err(offline)?;
            init.set_body(&JsValue::from_str(json));
        }
        Payload::File(blob) => {
            headers
                .set("Content-Type", "application/octet-stream")
                .map_err(offline)?;
            init.set_body(blob);
        }
        Payload::Setup(blob, code) => {
            headers
                .set("Content-Type", "application/octet-stream")
                .map_err(offline)?;
            headers.set("x-setup-code", code).map_err(offline)?;
            init.set_body(blob);
        }
    }
    init.set_headers(&headers);
    drop(payload);
    let window = web_sys::window().ok_or_else(|| Fail::new("offline"))?;
    let url = format!("{PREFIX}{path}");
    let answer = JsFuture::from(window.fetch_with_str_and_init(&url, &init))
        .await
        .map_err(offline)?;
    let answer: web_sys::Response = answer.dyn_into().map_err(offline)?;
    let buffer = JsFuture::from(answer.array_buffer().map_err(offline)?)
        .await
        .map_err(offline)?;
    let view = js_sys::Uint8Array::new(&buffer);
    let body = Zeroizing::new(view.to_vec());
    view.fill(0, 0, view.length());
    Ok((answer.status(), body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_strange_error_gives_no_raw_text() {
        let html = b"<html><script>alert(1)</script></html>";
        assert_eq!(classify(502, html), Fail::new("bad_answer"));
        assert_eq!(classify(503, b""), Fail::new("overloaded"));
        assert_eq!(classify(401, b"{}"), Fail::new("unauthenticated"));
        let odd = br#"{"code":"<b>x</b>","message":"m","request_id":"<i>"}"#;
        assert_eq!(classify(403, odd), Fail::new("forbidden"));
        let good = br#"{"code":"step_up_required","message":"m","request_id":"r-1"}"#;
        assert_eq!(
            classify(403, good),
            Fail {
                code: "step_up_required".into(),
                request_id: Some("r-1".into())
            }
        );
    }

    #[test]
    fn empty_and_wrong_bodies() {
        assert_eq!(decode::<()>(b""), Ok(()));
        assert_eq!(
            decode::<sv_types::Status>(b"<html>"),
            Err(Fail::new("bad_answer"))
        );
        assert_eq!(
            decode::<sv_types::Status>(b""),
            Err(Fail::new("bad_answer"))
        );
    }
}
