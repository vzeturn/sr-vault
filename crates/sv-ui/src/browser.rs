//! Small wrappers around browser calls.
use crate::i18n::Lang;
use crate::state::Look;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{HtmlElement, Window};
use zeroize::Zeroizing;

pub fn window() -> Option<Window> {
    web_sys::window()
}

pub fn origin() -> String {
    window()
        .and_then(|w| w.location().origin().ok())
        .unwrap_or_default()
}
pub fn port() -> String {
    window()
        .and_then(|w| w.location().port().ok())
        .unwrap_or_default()
}
pub fn hash() -> String {
    window()
        .and_then(|w| w.location().hash().ok())
        .unwrap_or_default()
}
pub fn go(href: &str) {
    if let Some(w) = window()
        && w.location().set_hash(href).is_err()
    {
        leptos::logging::warn!("the address could not be changed");
    }
}

/// Path and query of the address, as the browser shows them.
pub fn address() -> (String, String) {
    let l = window().map(|w| w.location());
    let get = |f: fn(&web_sys::Location) -> Result<String, JsValue>| {
        l.as_ref().and_then(|l| f(l).ok()).unwrap_or_default()
    };
    (
        get(web_sys::Location::pathname),
        get(web_sys::Location::search),
    )
}
/// Shows another address without loading a page, and forgets the one before.
pub fn rename(address: &str) {
    let done = window().and_then(|w| w.history().ok()).is_some_and(|h| {
        h.replace_state_with_url(&JsValue::NULL, "", Some(address))
            .is_ok()
    });
    if !done {
        leptos::logging::warn!("the address could not be changed");
    }
}
/// Loads a page of this vault instead of the one that is shown. Anything else leads to the first page.
/// The same address once more, as a new certificate asks for it.
pub fn reload() {
    if window().is_none_or(|w| w.location().reload().is_err()) {
        leptos::logging::warn!("the page could not be reloaded");
    }
}

pub fn load(page: &str) {
    let page = if crate::entra::own_page(page) {
        page
    } else {
        "/"
    };
    if window().is_none_or(|w| w.location().replace(page).is_err()) {
        leptos::logging::warn!("the page could not be changed");
    }
}

/// Leaves the page for the identity provider. False when the address is not a web address or the browser refuses.
pub fn leave_for(url: &str) -> bool {
    crate::logic::provider_address_ok(url)
        && window().is_some_and(|w| w.location().assign(url).is_ok())
}

/// Goes to the server, which sends the browser on to the identity provider.
pub fn leave_for_start(address: &str) {
    if window().is_none_or(|w| w.location().assign(address).is_err()) {
        leptos::logging::warn!("the page could not be changed");
    }
}

/// Starts the write at once, so it still counts as part of the click. True when the browser did it.
pub fn clipboard_write(text: &str) -> impl Future<Output = bool> + 'static {
    let promise = window().and_then(|w| {
        let clipboard = w.navigator().clipboard();
        // Missing on pages without TLS.
        (!clipboard.is_undefined()).then(|| clipboard.write_text(text))
    });
    async move {
        match promise {
            Some(p) => JsFuture::from(p).await.is_ok(),
            None => false,
        }
    }
}

pub fn focused() -> Option<HtmlElement> {
    window()?.document()?.active_element()?.dyn_into().ok()
}

/// Opens the `<details>` that this element is in.
pub fn open_around(e: &web_sys::Element) {
    if let Ok(Some(closed)) = e.closest("details:not([open])")
        && closed.set_attribute("open", "").is_err()
    {
        leptos::logging::warn!("a part of the page did not open");
    }
}

pub fn focus_id(id: &str) {
    if let Some(e) = window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id(id))
        .and_then(|e| e.dyn_into::<HtmlElement>().ok())
        && e.focus().is_err()
    {
        leptos::logging::warn!("focus was refused");
    }
}

pub async fn pause(ms: i32) {
    let wait = js_sys::Promise::new(&mut |done, _| {
        let set =
            window().map(|w| w.set_timeout_with_callback_and_timeout_and_arguments_0(&done, ms));
        if !matches!(set, Some(Ok(_))) && done.call0(&JsValue::NULL).is_err() {
            leptos::logging::warn!("no timer");
        }
    });
    if JsFuture::from(wait).await.is_err() {
        leptos::logging::warn!("no timer");
    }
}

/// Settings of this browser. Never used for anything secret.
pub fn stored(key: &str) -> Option<String> {
    window()?.local_storage().ok()??.get_item(key).ok()?
}
pub fn store(key: &str, value: &str) {
    // Private windows may refuse; the choice then lasts until the page is closed.
    if let Some(Ok(Some(s))) = window().map(|w| w.local_storage())
        && s.set_item(key, value).is_err()
    {
        leptos::logging::warn!("the choice could not be stored");
    }
}

/// True only when the browser really keeps it.
pub fn store_for_sure(key: &str, value: &str) -> bool {
    store(key, value);
    stored(key).as_deref() == Some(value)
}
pub fn forget(key: &str) {
    if let Some(Ok(Some(s))) = window().map(|w| w.local_storage())
        && s.remove_item(key).is_err()
    {
        leptos::logging::warn!("the note could not be removed");
    }
}

/// A yes or no for this tab only. It outlives a reload and the way to the identity provider and back.
pub fn noted(key: &str) -> bool {
    let store = window().and_then(|w| w.session_storage().ok().flatten());
    store.is_some_and(|s| matches!(s.get_item(key), Ok(Some(_))))
}
pub fn note(key: &str, on: bool) {
    let Some(s) = window().and_then(|w| w.session_storage().ok().flatten()) else {
        return;
    };
    let done = if on {
        s.set_item(key, "1")
    } else {
        s.remove_item(key)
    };
    if done.is_err() {
        leptos::logging::warn!("a note of this tab could not be kept");
    }
}

/// A short text for this tab, used once: reading it takes it away.
pub fn keep_once(key: &str, value: &str) {
    if let Some(s) = window().and_then(|w| w.session_storage().ok().flatten())
        && s.set_item(key, value).is_err()
    {
        leptos::logging::warn!("a note of this tab could not be kept");
    }
}
pub fn take_kept(key: &str) -> Option<String> {
    let s = window()?.session_storage().ok()??;
    let kept = s.get_item(key).ok()?;
    note(key, false);
    kept
}

pub fn prefers_dark() -> bool {
    window()
        .and_then(|w| w.match_media("(prefers-color-scheme: dark)").ok().flatten())
        .is_some_and(|m| m.matches())
}

pub fn apply_page(lang: Lang, look: Look, title: &str) {
    let Some(doc) = window().and_then(|w| w.document()) else {
        return;
    };
    doc.set_title(title);
    let dark = look == Look::Dark || (look == Look::System && prefers_dark());
    if let Some(root) = doc.document_element() {
        let scheme = if dark { "dark" } else { "light" };
        if root
            .set_attribute("lang", lang.code())
            .and(root.set_attribute("data-color-scheme", scheme))
            .is_err()
        {
            leptos::logging::warn!("the page attributes could not be set");
        }
    }
}

pub fn remove_boot_text() {
    if let Some(e) = window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id("boot"))
    {
        e.remove();
    }
}

/// Random bytes from the browser, wiped after use.
pub fn random(n: usize) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(vec![0u8; n]);
    window()?
        .crypto()
        .ok()?
        .get_random_values_with_u8_array(&mut out)
        .ok()?;
    Some(out)
}

/// Lets the user save an answer as a file.
pub fn save(name: &str, body: &[u8]) -> bool {
    let run = || -> Result<(), JsValue> {
        let doc = window().and_then(|w| w.document()).ok_or(JsValue::NULL)?;
        let parts = js_sys::Array::of1(&js_sys::Uint8Array::from(body));
        let blob = web_sys::Blob::new_with_u8_array_sequence(&parts)?;
        let url = web_sys::Url::create_object_url_with_blob(&blob)?;
        let a: web_sys::HtmlAnchorElement =
            doc.create_element("a")?.dyn_into().map_err(JsValue::from)?;
        a.set_href(&url);
        a.set_download(name);
        a.click();
        web_sys::Url::revoke_object_url(&url)
    };
    run().is_ok()
}

/// Asks the browser to save what this address of the same server answers.
pub fn download(href: &str) -> bool {
    let run = || -> Result<(), JsValue> {
        let doc = window().and_then(|w| w.document()).ok_or(JsValue::NULL)?;
        let a: web_sys::HtmlAnchorElement =
            doc.create_element("a")?.dyn_into().map_err(JsValue::from)?;
        a.set_href(href);
        a.set_download("");
        a.click();
        Ok(())
    };
    run().is_ok()
}

/// The chosen file of an input element.
pub fn chosen_file(input: &web_sys::HtmlInputElement) -> Option<web_sys::File> {
    input.files()?.get(0)
}

pub async fn read_file(file: &web_sys::File) -> Option<Zeroizing<Vec<u8>>> {
    let buffer = JsFuture::from(file.array_buffer()).await.ok()?;
    let view = js_sys::Uint8Array::new(&buffer);
    let out = Zeroizing::new(view.to_vec());
    view.fill(0, 0, view.length());
    Some(out)
}

pub fn base64(body: &[u8]) -> Option<String> {
    let text: Zeroizing<String> = Zeroizing::new(body.iter().map(|b| char::from(*b)).collect());
    window()?.btoa(&text).ok()
}

pub fn set_favicon(href: &str) {
    let link = window()
        .and_then(|w| w.document())
        .and_then(|d| d.query_selector("link[rel=icon]").ok().flatten());
    if let Some(l) = link
        && l.set_attribute("href", href).is_err()
    {
        leptos::logging::warn!("the icon could not be changed");
    }
}
