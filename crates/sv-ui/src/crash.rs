//! What a person sees when the page itself has failed. Nothing of the page runs on reliably after that, the clock that hides
//! values included: so everything is taken off the screen, and links that need no program lead back.
use crate::i18n::{Lang, texts};
use std::sync::atomic::{AtomicBool, Ordering};
use wasm_bindgen::JsValue;

static SHOWN: AtomicBool = AtomicBool::new(false);

pub fn watch() {
    std::panic::set_hook(Box::new(|info| {
        console_error_panic_hook::hook(info);
        if !SHOWN.swap(true, Ordering::Relaxed) && show().is_err() {
            leptos::logging::error!("the message about the failure could not be shown");
        }
    }));
}

/// Signals may be the very thing that failed, so none is read here.
fn show() -> Result<(), JsValue> {
    let window = web_sys::window().ok_or(JsValue::NULL)?;
    let document = window.document().ok_or(JsValue::NULL)?;
    let body = document.body().ok_or(JsValue::NULL)?;
    let english = crate::browser::stored("lang").as_deref() == Some(Lang::En.code());
    let x = texts(if english { Lang::En } else { Lang::Vi });
    let make = |tag: &str, class: &str, text: &str| {
        let e = document.create_element(tag)?;
        e.set_class_name(class);
        e.set_text_content(Some(text));
        Ok::<_, JsValue>(e)
    };
    // Another address each time: with the same one the browser would only move within the page.
    let fresh = format!("/?again={}", js_sys::Date::now());
    let hash = window.location().hash().unwrap_or_default();
    let again = make("a", "btn primary", x.live.crash_again)?;
    again.set_attribute("href", &format!("{fresh}{hash}"))?;
    let home = make("a", "btn", x.live.missing_home)?;
    home.set_attribute("href", &fresh)?;
    let ways = make("p", "crash-ways", "")?;
    let page = make("main", "blank crash", "")?;
    page.set_attribute("role", "alert")?;
    body.set_text_content(None);
    ways.append_child(&again)?;
    ways.append_child(&home)?;
    for part in [
        make("h1", "", x.live.crash_title)?,
        make("p", "", x.live.crash_text)?,
        make("p", "", x.live.crash_clip)?,
        ways,
    ] {
        page.append_child(&part)?;
    }
    body.append_child(&page)?;
    Ok(())
}
