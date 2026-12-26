//! The only calls that leave the vault: this browser asks Microsoft (docs/adr/0001-oidc-existing-app-registration.md).
//! The CSP of the server allows them on the page "/signin/microsoft" and nowhere else.
use crate::entra::HOST;
use std::sync::atomic::{AtomicBool, Ordering};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Gone {
    /// The CSP of this page forbids it: nothing was tested.
    Forbidden,
    Unreachable,
}

const WAIT_MS: u32 = 12_000;
/// Key lists and tokens are far smaller.
const MOST: u32 = 1 << 20;
static FORBIDDEN: AtomicBool = AtomicBool::new(false);

/// The browser tells only here why a call was stopped.
pub fn watch() {
    leptos::prelude::window_event_listener_untyped("securitypolicyviolation", |e| {
        let blocked = e
            .dyn_ref::<web_sys::SecurityPolicyViolationEvent>()
            .is_some_and(|e| e.blocked_uri().starts_with(HOST));
        if blocked {
            FORBIDDEN.store(true, Ordering::Relaxed);
        }
    });
}

/// Status and body. Without cookies, without the address of the page, and not to any other host.
pub async fn call(url: &str, form: Option<&str>) -> Result<(u16, Zeroizing<Vec<u8>>), Gone> {
    if !url.starts_with(HOST) {
        return Err(Gone::Forbidden);
    }
    let answer = exchange(url, form).await;
    if answer.is_err() {
        // The message about the CSP can come a moment after the refused call.
        crate::browser::pause(60).await;
        if FORBIDDEN.swap(false, Ordering::Relaxed) {
            return Err(Gone::Forbidden);
        }
    }
    answer.map_err(|_| Gone::Unreachable)
}

async fn exchange(url: &str, form: Option<&str>) -> Result<(u16, Zeroizing<Vec<u8>>), JsValue> {
    let init = web_sys::RequestInit::new();
    init.set_cache(web_sys::RequestCache::NoStore);
    init.set_credentials(web_sys::RequestCredentials::Omit);
    init.set_redirect(web_sys::RequestRedirect::Error);
    init.set_referrer_policy(web_sys::ReferrerPolicy::NoReferrer);
    init.set_signal(Some(&web_sys::AbortSignal::timeout_with_u32(WAIT_MS)));
    if let Some(form) = form {
        let headers = web_sys::Headers::new()?;
        headers.set("Content-Type", "application/x-www-form-urlencoded")?;
        init.set_method("POST");
        init.set_headers(&headers);
        init.set_body(&JsValue::from_str(form));
    }
    let window = web_sys::window().ok_or(JsValue::NULL)?;
    let answer: web_sys::Response = JsFuture::from(window.fetch_with_str_and_init(url, &init))
        .await?
        .dyn_into()?;
    let view = js_sys::Uint8Array::new(&JsFuture::from(answer.array_buffer()?).await?);
    if view.length() > MOST {
        return Err(JsValue::NULL);
    }
    let body = Zeroizing::new(view.to_vec());
    view.fill(0, 0, view.length());
    Ok((answer.status(), body))
}
