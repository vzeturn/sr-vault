//! Calls to /api/v1. Answers that may hold a value are read into memory that is wiped after use.
use crate::i18n::Lang;
use crate::said::said;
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

/// Why a call did not work. Holds no text from the server except a checked code, the request id and a sentence that the
/// page has in its own list.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Fail {
    pub code: String,
    pub request_id: Option<String>,
    /// In English, as the server said it.
    pub said: Option<String>,
}

impl Fail {
    pub fn new(code: &str) -> Self {
        Fail {
            code: code.to_owned(),
            request_id: None,
            said: None,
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
    let said = parsed
        .as_ref()
        .map(|e| e.message.clone())
        .filter(|m| said(Lang::En, m).is_some());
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
    Fail {
        code,
        request_id,
        said,
    }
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
    /// A change on top of the revision that the screen showed, with Json or nothing.
    Seen(u64, Option<Zeroizing<String>>),
}

const WAITING: &str = "A second person has to approve this change. Nothing is changed yet.";

async fn exchange(verb: Verb, path: &str, payload: Payload) -> Result<Zeroizing<Vec<u8>>, Fail> {
    if !crate::calls::allowed(verb, path) {
        leptos::logging::error!("this call is not in the list of calls");
        return Err(Fail::new("not_found"));
    }
    let csrf = app().csrf();
    #[cfg(feature = "mock")]
    let answer = {
        let json = match &payload {
            Payload::Json(j) | Payload::Seen(_, Some(j)) => j.to_string(),
            _ => String::new(),
        };
        let _ = csrf;
        crate::mock::exchange(verb, path, &json).await
    };
    #[cfg(not(feature = "mock"))]
    let answer = transport(verb, path, payload, csrf.as_deref()).await;
    let (status, body) = answer?;
    // A change of a setting that waits for a second person: nothing is changed yet.
    if status == 202 && verb != Verb::Get {
        return Err(Fail {
            code: "waiting".to_owned(),
            request_id: None,
            said: Some(WAITING.to_owned()),
        });
    }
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

/// As `post`, refused when the secret is not at this revision any more.
pub async fn post_seen<B: Serialize, T: DeserializeOwned>(
    path: &str,
    body: &B,
    revision: u64,
) -> Result<T, Fail> {
    let json = serde_json::to_string(body).map_err(|_| Fail::new("bad_answer"))?;
    let payload = Payload::Seen(revision, Some(Zeroizing::new(json)));
    decode(&exchange(Verb::Post, path, payload).await?)
}

/// As `delete`, refused when the secret is not at this revision any more.
pub async fn delete_seen(path: &str, revision: u64) -> Result<(), Fail> {
    exchange(Verb::Delete, path, Payload::Seen(revision, None))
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

/// For files: the raw answer.
pub async fn get_raw(path: &str) -> Result<Zeroizing<Vec<u8>>, Fail> {
    exchange(Verb::Get, path, Payload::None).await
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
        Payload::Seen(revision, json) => {
            headers
                .set("If-Match", &format!("\"{revision}\""))
                .map_err(offline)?;
            if let Some(json) = json {
                headers
                    .set("Content-Type", "application/json")
                    .map_err(offline)?;
                init.set_body(&JsValue::from_str(json));
            }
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
