//! Network settings with commit-confirm: without a confirmation from the new address the old settings return.
use crate::api::{self, Verb};
use crate::forms::{dialog_end, field, problem};
use crate::i18n::{L, fill, tx};
use crate::icons::{Icon, countdown_ring, icon};
use crate::logic::{NetError, check_network, new_address_link, secs};
use crate::owner_only::owner_only;
use crate::state::app;
use crate::ui::{Job, code_block, dialog, fetch, notice, show};
use crate::util::lines;
use crate::{browser, k, t};
use leptos::prelude::*;
use sv_types::*;

const CONFIRM_MS: f64 = 120_000.0;

fn text_of(e: NetError) -> L {
    match e {
        NetError::Host => k!(net_bad_host),
        NetError::Address => k!(net_bad_address),
        NetError::HostBits => k!(net_bad_bits),
        NetError::Gateway => k!(net_bad_gateway),
        NetError::Dns => k!(net_bad_dns),
        NetError::Ntp => k!(net_bad_ntp),
        NetError::Vlan => k!(net_bad_vlan),
    }
}

/// The change that waits, and whether it has another gateway.
type Applied = (NetworkChange, bool);

pub fn page() -> impl IntoView {
    let now = fetch::<NetworkState>(|| "/settings/network".into());
    let change = RwSignal::new(None::<Applied>);
    move || match change.get() {
        Some((c, gateway)) => wait(
            c,
            gateway,
            Callback::new(move |()| {
                change.set(None);
                now.reload();
            }),
        )
        .into_any(),
        None => show(now, move |s: NetworkState| {
            view! {
                {s.pending.map(|_| notice("warn", t!(net_pending_elsewhere)))}
                {form(s.current, change)}
            }
        })
        .into_any(),
    }
}

fn form(old: NetworkSettings, change: RwSignal<Option<Applied>>) -> impl IntoView {
    let s = |v: &str| RwSignal::new(v.to_owned());
    let host = s(&old.hostname);
    let dhcp = old.dhcp;
    let address = s(old.address.as_deref().unwrap_or_default());
    let gateway = s(old.gateway.as_deref().unwrap_or_default());
    let (dns, search, ntp) = (
        s(&old.dns.join("\n")),
        s(&old.search_domains.join("\n")),
        s(&old.ntp.join("\n")),
    );
    let vlan = s(&old.vlan.map(|v| v.to_string()).unwrap_or_default());
    let interface = StoredValue::new(old.interface.clone());
    let some = |v: String| Some(v.trim().to_owned()).filter(|v| !v.is_empty());
    let read = Memo::new(move |_| NetworkSettings {
        interface: interface.get_value(),
        hostname: host.get().trim().to_owned(),
        // Only the console can keep a network with DHCP: nobody here would know the address to confirm on.
        dhcp: false,
        address: some(address.get()),
        gateway: some(gateway.get()),
        dns: lines(&dns.get()),
        search_domains: lines(&search.get()),
        ntp: lines(&ntp.get()),
        // Text that is not a number must fail the check, not disappear.
        vlan: some(vlan.get()).map(|v| v.parse().unwrap_or(0)),
    });
    let bad = move || read.with(|n| check_network(n).err());
    let before = StoredValue::new(old);
    let changed = move || read.with(|n| before.with_value(|b| b != n));
    let other_gateway = move || read.with(|n| before.with_value(|b| b.gateway != n.gateway));
    let asking = RwSignal::new(false);
    let closed = owner_only("/settings/network") && !app().is_owner();
    let job = Job::new();
    let close = Callback::new(move |()| asking.set(false));
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || async move {
                api::send::<_, NetworkChange>(Verb::Put, "/settings/network", &read.get_untracked())
                    .await
            },
            move |c| {
                asking.set(false);
                change.set(Some((c, other_gateway())));
            },
        );
    };
    view! {
        <form class="sheet" on:submit=move |e| { e.prevent_default(); if bad().is_none() && !closed { asking.set(true) } }>
            <h2>{t!(set_network)}</h2>
            <p class="lead">{t!(net_lead)}</p>
            {closed.then(|| notice("info", t!(set_owner_only)))}
            <fieldset class="fields" disabled=closed>
            {field("n-host", k!(net_host), host).mono().required().view()}
            {dhcp.then(|| notice("info", t!(net_dhcp_now)))}
            <div class="row">
                {field("n-addr", k!(net_address), address).mono().hint(k!(net_address_hint)).required().view()}
                {field("n-gw", k!(net_gateway), gateway).mono().view()}
            </div>
            <div class="row">
                {field("n-dns", k!(net_dns), dns).area(2).mono().hint(k!(one_per_line)).view()}
                {field("n-search", k!(net_search), search).area(2).mono().hint(k!(one_per_line)).view()}
            </div>
            <div class="row">
                {field("n-ntp", k!(ntp_servers), ntp).area(2).mono().hint(k!(one_per_line)).view()}
                {field("n-vlan", k!(net_vlan), vlan).number().hint(k!(net_vlan_hint)).view()}
            </div>
            </fieldset>
            {problem(move || bad().map(text_of))}
            {(!closed).then(|| view! {
                <footer><button type="submit" class="btn primary" disabled=move || bad().is_some() || !changed()>{t!(net_check)}</button></footer>
            })}
        </form>
        {move || asking.get().then(|| dialog(k!(net_apply_title), "", close, view! {
            <form on:submit=send>
                <dl class="facts wide">
                    {read.with_untracked(|n| before.with_value(|b| differences(b, n)))}
                </dl>
                {notice("warn", t!(net_apply_text))}
                {other_gateway().then(|| notice("warn", t!(net_gateway_check)))}
                {dialog_end(job, k!(net_apply), close)}
            </form>
        }))}
    }
}

fn differences(old: &NetworkSettings, new: &NetworkSettings) -> impl IntoView + use<> {
    let addr = |n: &NetworkSettings| {
        if n.dhcp {
            "DHCP".to_owned()
        } else {
            n.address.clone().unwrap_or_default()
        }
    };
    let rows: [(L, String, String); 7] = [
        (k!(net_host), old.hostname.clone(), new.hostname.clone()),
        (k!(net_address), addr(old), addr(new)),
        (
            k!(net_gateway),
            old.gateway.clone().unwrap_or_default(),
            new.gateway.clone().unwrap_or_default(),
        ),
        (k!(net_dns), old.dns.join(", "), new.dns.join(", ")),
        (
            k!(net_search),
            old.search_domains.join(", "),
            new.search_domains.join(", "),
        ),
        (k!(ntp_servers), old.ntp.join(", "), new.ntp.join(", ")),
        (
            k!(net_vlan),
            old.vlan.map(|v| v.to_string()).unwrap_or_default(),
            new.vlan.map(|v| v.to_string()).unwrap_or_default(),
        ),
    ];
    let shown = |v: String| if v.is_empty() { "-".to_owned() } else { v };
    rows.into_iter()
        .filter(|(_, a, b)| a != b)
        .map(|(l, a, b)| {
            view! {
                <dt>{crate::i18n::t(l)}</dt>
                <dd class="mono change"><s>{shown(a)}</s>{icon(Icon::Arrow)}<b>{shown(b)}</b></dd>
            }
        })
        .collect_view()
}

/// The 120 seconds after the change. This page still has the old address, so the confirmation comes from the link.
fn wait(c: NetworkChange, gateway: bool, back: Callback<()>) -> impl IntoView {
    let end = c.pending.confirm_before;
    let link = new_address_link(&c.pending.settings, &browser::port(), &c.confirm_token);
    let rest = Memo::new(move |_| (end - app().now()).max(0));
    let over = Memo::new(move |_| rest.get() == 0);
    view! {
        <section class="sheet confirm-net" aria-labelledby="net-wait">
            <h2 id="net-wait">{move || if over.get() { tx().net_over_title } else { tx().net_wait_title }}</h2>
            {move || if over.get() {
                view! {
                    <p class="lead">{t!(net_over_text)}</p>
                    <footer><button type="button" class="btn primary" on:click=move |_| back.run(())>{t!(net_over_back)}</button></footer>
                }.into_any()
            } else {
                let link = link.clone();
                view! {
                    <p class="big-count" role="timer">
                        {countdown_ring(move || rest.get() as f64 / CONFIRM_MS)}
                        <span>{move || fill(tx().net_wait_left, &[("n", &secs(rest.get()).to_string())])}</span>
                    </p>
                    {link.map(|l| {
                        let copy = l.clone();
                        view! {
                            <p>{t!(net_wait_text)}</p>
                            {gateway.then(|| notice("warn", t!(net_gateway_check)))}
                            <p><a class="btn primary" href=l target="_blank" rel="noopener noreferrer">{t!(net_wait_open)}{icon(Icon::Arrow)}</a></p>
                            {code_block(Signal::derive(move || copy.clone()), false)}
                            <p class="hint">{t!(net_wait_cert)}</p>
                        }
                    })}
                }.into_any()
            }}
        </section>
    }
}
