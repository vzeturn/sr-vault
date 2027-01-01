//! Name, colours, logos and fonts of the organisation that runs this server.
use crate::api::{self, Verb};
use crate::brand::{DARK_TEXT, Finding, Rgb, check, derive, look, usable};
use crate::forms::field;
use crate::i18n::{L, fill, t, tx};
use crate::icons::{Icon, icon};
use crate::labels::wire;
use crate::state::app;
use crate::ui::{Job, button, confirm, notice, submit, tag};
use crate::{browser, k, t};
use leptos::prelude::*;
use sv_types::*;
use wasm_bindgen::JsCast;

pub fn page() -> impl IntoView {
    let old = app().brand.get_untracked();
    let name = RwSignal::new(old.product_name);
    let organisation = RwSignal::new(old.organisation);
    // A vault that stored the former default has no colours of its own: the form shows those of today.
    let stored = if old.colours.is_default() {
        Brand::default().colours
    } else {
        old.colours
    };
    let (accent, ink, action) = (
        RwSignal::new(stored.accent),
        RwSignal::new(stored.ink),
        RwSignal::new(stored.action),
    );
    let colours = Memo::new(move |_| {
        let c = |s: RwSignal<String>| s.with(|s| s.trim().to_lowercase());
        BrandColours {
            accent: c(accent),
            ink: c(ink),
            action: c(action),
        }
    });
    let good = Memo::new(move |_| colours.with(usable));
    let (job, reset, resetting) = (Job::new(), Job::new(), RwSignal::new(false));
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        if !good.get_untracked() {
            return;
        }
        job.run(
            move || {
                let body = BrandInput {
                    product_name: name.get_untracked().trim().to_owned(),
                    organisation: organisation.get_untracked().trim().to_owned(),
                    colours: colours.get_untracked(),
                };
                async move { api::send::<_, Brand>(Verb::Put, "/settings/brand", &body).await }
            },
            |b| {
                app().brand.set(b);
                app().say(true, k!(saved));
            },
        );
    };
    let back = Callback::new(move |()| {
        reset.run(
            || async { api::send::<_, Brand>(Verb::Delete, "/settings/brand", &()).await },
            move |b| {
                resetting.set(false);
                name.set(b.product_name.clone());
                organisation.set(b.organisation.clone());
                accent.set(b.colours.accent.clone());
                ink.set(b.colours.ink.clone());
                action.set(b.colours.action.clone());
                app().brand.set(b);
                app().say(true, k!(brand_reset_done));
            },
        );
    });
    view! {
        <form class="sheet" on:submit=send>
            <h2>{t!(set_branding)}</h2>
            <p class="lead">{t!(brand_lead)}</p>
            <div class="row">
                {field("b-name", k!(brand_name), name).required().view()}
                {field("b-org", k!(brand_org), organisation).view()}
            </div>
            <fieldset class="colours">
                <legend>{t!(brand_colours)}</legend>
                {colour("b-accent", k!(brand_accent), k!(brand_accent_hint), accent)}
                {colour("b-ink", k!(brand_ink), k!(brand_ink_hint), ink)}
                {colour("b-action", k!(brand_action), k!(brand_action_hint), action)}
            </fieldset>
            <ul class="findings" aria-live="polite">
                {move || colours.with(check).into_iter().map(|(label, f)| finding(label, f)).collect_view()}
            </ul>
            {preview(name, organisation, colours)}
            {job.error_line()}
            <footer>
                {button("btn", k!(brand_reset), move || resetting.set(true))}
                <span class="grow"></span>
                {submit("btn primary", k!(save), job)}
            </footer>
        </form>
        <section class="sheet">
            <h2>{t!(brand_files)}</h2>
            <p class="lead">{t!(brand_files_text)}</p>
            <ul class="assets">
                {asset(BrandAsset::LogoDark, k!(brand_logo_dark), k!(brand_logo_dark_hint), ".svg", |b| b.has_logo_dark)}
                {asset(BrandAsset::LogoLight, k!(brand_logo_light), k!(brand_logo_light_hint), ".svg", |b| b.has_logo_light)}
                {asset(BrandAsset::Favicon, k!(brand_favicon), k!(brand_favicon_hint), ".svg,.png,.ico", |b| b.has_favicon)}
                {asset(BrandAsset::FontHeadline, k!(brand_font_head), k!(brand_font_hint), ".woff2", |b| b.fonts.headline)}
                {asset(BrandAsset::FontSubhead, k!(brand_font_sub), k!(brand_font_hint), ".woff2", |b| b.fonts.subhead)}
                {asset(BrandAsset::FontBody, k!(brand_font_body), k!(brand_font_hint), ".woff2", |b| b.fonts.body)}
            </ul>
            {notice("info", t!(brand_rights))}
        </section>
        {move || resetting.get().then(|| confirm(k!(brand_reset), k!(brand_reset_text), k!(brand_reset), reset,
            Callback::new(move |()| resetting.set(false)), back))}
    }
}

fn colour(id: &'static str, label: L, hint: L, value: RwSignal<String>) -> impl IntoView {
    view! {
        <div class="colour">
            <input type="color" aria-label=t(label) prop:value=move || Rgb::parse(value.get().trim()).map_or_else(|| "#000000".into(), Rgb::hex)
                on:input=move |e| value.set(event_target_value(&e)) />
            {field(id, label, value).mono().hint(hint).required().view()}
        </div>
    }
}

fn finding(label: L, f: Finding) -> impl IntoView {
    let (tone, word) = match f {
        Finding::Fine(_) => ("good", k!(brand_fine)),
        Finding::Changed(_) => ("info", k!(brand_changed)),
        Finding::Refused => ("bad", k!(brand_refused)),
    };
    let text = move || match f {
        Finding::Fine(r) => fill(tx().brand_ratio, &[("n", &format!("{r:.1}"))]),
        Finding::Changed(c) => fill(tx().brand_changed_text, &[("colour", &c.hex())]),
        Finding::Refused => tx().brand_refused_text.to_owned(),
    };
    view! { <li>{tag(tone, word)}<b>{t(label)}</b><span>{text}</span></li> }
}

/// A small copy of the real screen in the colours of the form, light and dark side by side. Drawn with SVG attributes,
/// because the CSP allows no style attribute.
fn preview(
    name: RwSignal<String>,
    organisation: RwSignal<String>,
    colours: Memo<BrandColours>,
) -> impl IntoView {
    let one = move |dark: bool| {
        move || {
            // A vault without its own colours shows the style sheet, so the preview does too.
            let made = colours.with(|c| {
                if c.is_default() {
                    Some(look(dark))
                } else if usable(c) {
                    derive(c, dark)
                } else {
                    None
                }
            })?;
            let get = move |n: &str| {
                made.iter()
                    .find(|(x, _)| *x == n)
                    .map(|(_, v)| v.hex())
                    .unwrap_or_default()
            };
            let ground = if dark {
                crate::brand::DARK
            } else {
                crate::brand::LIGHT
            };
            let text = if dark { DARK_TEXT.hex() } else { get("--text") };
            let line = |y: i32, w: i32, c: &str| view! { <rect x="112" y=y width=w height="6" fill=c.to_owned() fill-opacity="0.45" /> };
            Some(view! {
                <svg viewBox="0 0 320 170" role="img" aria-label=t(if dark { k!(look_dark) } else { k!(look_light) })>
                    <rect width="320" height="170" fill=ground[0].1.hex() />
                    <rect width="96" height="170" fill=get("--nav") />
                    <text x="12" y="24" font-size="11" font-weight="700" fill=get("--nav-on-text")>{move || name.get()}</text>
                    <text x="12" y="36" font-size="7" fill=get("--nav-text")>{move || organisation.get()}</text>
                    <rect y="50" width="96" height="20" fill=get("--nav-on") /><rect y="50" width="3" height="20" fill=get("--nav-mark") />
                    <text x="12" y="63" font-size="8" fill=get("--nav-on-text")>{t!(nav_secrets)}</text>
                    <text x="12" y="85" font-size="8" fill=get("--nav-text")>{t!(nav_audit)}</text>
                    <text x="112" y="26" font-size="13" font-weight="700" fill=text.clone()>{t!(nav_secrets)}</text>
                    <rect x="236" y="12" width="70" height="20" fill=get("--primary") />
                    <text x="271" y="25" font-size="8" font-weight="600" text-anchor="middle" fill=get("--on-primary")>{t!(save)}</text>
                    <rect x="104" y="44" width="202" height="112" fill=ground[1].1.hex() />
                    <text x="112" y="62" font-size="9" fill=get("--link")>"erp/prod/sql-app"</text>
                    {line(74, 120, &text)}{line(90, 160, &text)}{line(106, 90, &text)}{line(122, 140, &text)}
                </svg>
            })
        }
    };
    view! { <div class="previews">{one(false)}{one(true)}</div> }
}

fn asset(
    slot: BrandAsset,
    label: L,
    hint: L,
    accept: &'static str,
    has: fn(&Brand) -> bool,
) -> impl IntoView {
    let there = Memo::new(move |_| app().brand.with(has));
    let job = Job::new();
    let slot_name = wire(&slot).replace('_', "-");
    let path = StoredValue::new(format!("/settings/brand/assets/{slot_name}"));
    let id = format!("asset-{slot_name}");
    let done = |b: Brand| {
        app().brand.set(b);
        app().say(true, k!(saved));
    };
    let picked = move |e: leptos::ev::Event| {
        let Some(input) = e
            .target()
            .and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok())
        else {
            return;
        };
        let Some(file) = browser::chosen_file(&input) else {
            return;
        };
        let ending = file.name().to_lowercase();
        // The server checks the content; this only catches a wrong choice early.
        if file.size() > 1_000_000.0 || !accept.split(',').any(|a| ending.ends_with(a)) {
            app().say(false, k!(file_bad));
            return;
        }
        input.set_value("");
        let file = send_wrapper::SendWrapper::new(file);
        job.run(
            move || {
                let blob: web_sys::Blob = (*file).clone().into();
                async move { api::upload::<Brand>(Verb::Put, &path.get_value(), blob).await }
            },
            done,
        );
    };
    let remove = move || {
        job.run(move || async move { api::send::<_, Brand>(Verb::Delete, &path.get_value(), &()).await }, done)
    };
    let logo = match slot {
        BrandAsset::LogoLight => Some(("logo-light.svg", "logo-ground light")),
        BrandAsset::LogoDark => Some(("logo-dark.svg", "logo-ground dark")),
        _ => None,
    };
    view! {
        <li>
            <div><b>{t(label)}</b><p class="hint">{t(hint)}</p>{job.error_line()}</div>
            {move || logo.filter(|_| there.get()).map(|(file, class)| view! {
                <span class=class><img src=crate::brand_page::asset_url(file) alt=t(label) /></span>
            })}
            <span class="actions">
                {move || if there.get() { tag("good", k!(brand_in_use)) } else { tag("plain", k!(brand_not_set)) }}
                <label class="btn small" for=id.clone()>{icon(Icon::Plus)}<span>{t!(choose_file)}</span></label>
                <input class="sr-only" type="file" id=id accept=accept on:change=picked />
                {move || there.get().then(|| button("btn small", k!(remove), remove))}
            </span>
        </li>
    }
}
