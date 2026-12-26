//! Puts the brand pack on the page: tokens through the CSSOM (the CSP allows no style text), fonts through FontFace,
//! logos only as <img>, so a script inside an uploaded SVG cannot run.
use crate::brand::{derive, usable};
use crate::browser;
use crate::state::{Look, app};
use leptos::prelude::*;
use leptos::task::spawn_local;
use sv_types::Brand;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;

pub fn asset_url(file: &str) -> String {
    format!("/brand/{file}?v={}", app().brand.with(|b| b.revision))
}

/// Whether the dark look is on. Reactive.
pub fn is_dark() -> bool {
    app().look.get() == Look::Dark || (app().look.get() == Look::System && browser::prefers_dark())
}

/// Follows the brand and the look.
pub fn follow() {
    Effect::new(move |_| {
        let dark = is_dark();
        app().brand.with(|b| tokens(b, dark));
    });
    Effect::new(move |_| app().brand.with(fonts));
    Effect::new(move |_| {
        if app().brand.with(|b| b.has_favicon) {
            browser::set_favicon(&asset_url("favicon"));
        } else {
            browser::set_favicon("/favicon.svg");
        }
    });
}

fn root_style() -> Option<web_sys::CssStyleDeclaration> {
    let root = browser::window()?.document()?.document_element()?;
    root.dyn_into::<web_sys::HtmlElement>()
        .ok()
        .map(|r| r.style())
}

fn tokens(b: &Brand, dark: bool) {
    let Some(style) = root_style() else { return };
    // The default colours are the ones in the style sheet.
    let custom = b.colours != Brand::default().colours && usable(&b.colours);
    let Some(made) = derive(&b.colours, dark).or_else(|| derive(&Brand::default().colours, dark))
    else {
        return;
    };
    let all = derive(&Brand::default().colours, false).unwrap_or_default();
    for (name, _) in all {
        if style.remove_property(name).is_err() {
            leptos::logging::warn!("a brand colour could not be removed");
        }
    }
    for (name, value) in made.into_iter().filter(|_| custom) {
        if style.set_property(name, &value.hex()).is_err() {
            leptos::logging::warn!("a brand colour could not be set");
        }
    }
}

fn fonts(b: &Brand) {
    for (on, var, family, file, fallback) in [
        (
            b.fonts.headline,
            "--font-head",
            "Brand Headline",
            "fonts/headline.woff2",
            "\"Inter\", system-ui, sans-serif",
        ),
        (
            b.fonts.subhead,
            "--font-sub",
            "Brand Subhead",
            "fonts/subhead.woff2",
            "\"Inter\", system-ui, sans-serif",
        ),
        (
            b.fonts.body,
            "--font",
            "Brand Body",
            "fonts/body.woff2",
            "\"Barlow\", system-ui, sans-serif",
        ),
    ] {
        let Some(style) = root_style() else { return };
        if !on {
            if style.remove_property(var).is_err() {
                leptos::logging::warn!("a brand font could not be removed");
            }
            continue;
        }
        let url = format!("url(\"/brand/{file}?v={}\")", b.revision);
        spawn_local(async move {
            let loaded = async {
                let face = web_sys::FontFace::new_with_str(family, &url).ok()?;
                JsFuture::from(face.load().ok()?).await.ok()?;
                browser::window()?.document()?.fonts().add(&face).ok()?;
                // Letters that the brand font does not have, such as Vietnamese ones, come from the bundled font.
                style
                    .set_property(var, &format!("\"{family}\", {fallback}"))
                    .ok()
            };
            if loaded.await.is_none() {
                leptos::logging::warn!("a brand font could not be loaded; the bundled font stays");
            }
        });
    }
}

/// Logo, or the product name in text while there is none. The slot keeps half the logo height free on all sides.
pub fn brand_slot(on_dark_ground: bool) -> impl IntoView {
    move || {
        app().brand.with(|b| {
            let has = if on_dark_ground { b.has_logo_dark } else { b.has_logo_light };
            let name = b.product_name.clone();
            if has {
                let file = if on_dark_ground { "logo-dark.svg" } else { "logo-light.svg" };
                view! { <span class="brand-slot"><img src=asset_url(file) alt=name /></span> }.into_any()
            } else {
                let organisation = (!b.organisation.is_empty()).then(|| b.organisation.clone());
                view! { <span class="brand-slot"><b>{name}</b>{organisation.map(|o| view! { <small>{o}</small> })}</span> }.into_any()
            }
        })
    }
}
