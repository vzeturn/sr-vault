//! Numbers for a monitoring system: on or off, who may read them, and the token.
use crate::api;
use crate::forms::{check, field};
use crate::pages::settings::{form, prefilled, s};
use crate::ui::{Job, button, fetch, show};
use crate::util::lines;
use crate::{k, t};
use leptos::prelude::*;
use sv_types::watch::{MetricsSettings, MetricsToken};

const PATH: &str = "/settings/metrics";

pub fn page() -> impl IntoView {
    view! {
        {settings()}
        {token()}
    }
}

fn settings() -> impl IntoView {
    let now = fetch::<MetricsSettings>(|| PATH.into());
    show(now, |x: MetricsSettings| {
        let x = prefilled(PATH, x);
        let on = RwSignal::new(x.enabled);
        let networks = s(&x.networks.join("\n"));
        let ok = move || !on.get() || networks.with(|n| !lines(n).is_empty());
        let read = move || MetricsSettings {
            enabled: on.get_untracked(),
            networks: lines(&networks.get_untracked()),
            has_token: false,
        };
        form(
            k!(watch.metrics_tab),
            k!(watch.metrics_lead),
            PATH,
            false,
            ok,
            read,
            view! {
                {check("on", k!(watch.metrics_on), on, None)}
                {field("networks", k!(watch.metrics_networks), networks)
                    .area(4).mono().hint(k!(watch.metrics_networks_hint)).view()}
            },
        )
    })
}

/// The token is shown once, right after it is made.
fn token() -> impl IntoView {
    let shown = RwSignal::new(None::<String>);
    let job = Job::new();
    let make = move || {
        job.run(
            || async move {
                let path = "/settings/metrics/token";
                api::post::<_, MetricsToken>(path, &serde_json::json!({})).await
            },
            move |mut r: MetricsToken| shown.set(Some(std::mem::take(&mut r.token))),
        );
    };
    view! {
        <section class="sheet">
            <h2>{t!(watch.token)}</h2>
            <p class="lead">{t!(watch.token_lead)}</p>
            {move || shown.get().map(|token| view! {
                <p>{t!(watch.token_once)}</p>
                <p><code class="mono">{token}</code></p>
            })}
            {job.error_line()}
            <footer>{button("btn", k!(watch.token_new), make)}</footer>
        </section>
    }
}
