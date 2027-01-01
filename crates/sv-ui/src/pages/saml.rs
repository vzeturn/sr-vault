//! SAML: the second choice. Two values go to the identity provider, one file comes back.
use super::microsoft::auto_sheet;
use super::require_sso;
use super::settings::{form, prefilled, s, text};
use crate::entra::tenant_of;
use crate::forms::{check, field, problem};
use crate::i18n::{fill, tx};
use crate::ui::{button, code_block, fetch, notice, show, when};
use crate::{browser, k, t};
use leptos::prelude::*;
use leptos::task::spawn_local;
use sv_types::*;

pub fn page() -> impl IntoView {
    let now = fetch::<SamlSettings>(|| "/settings/saml".into());
    view! {
        {show(now, content)}
        {auto_sheet()}
        {require_sso::sheet()}
    }
}

/// "https://host:port" of an address; None for a name that is no web address.
pub fn origin_of(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let end = rest.find('/').unwrap_or(rest.len());
    Some(&url[..url.len() - rest.len() + end])
}

/// The name that the server takes when none is given. Shown, so that nobody has to look for it.
const GROUPS: &str = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups";

#[derive(Clone, Copy, PartialEq, Eq)]
enum File {
    None,
    Read,
    Refused,
}

fn content(x: SamlSettings) -> impl IntoView {
    let x = prefilled("/settings/saml", x);
    let on = RwSignal::new(x.enabled);
    let (label, entity, acs, xml, group, guid) = (
        s(&x.label),
        s(&x.entity_id),
        s(&x.acs_url),
        s(&x.idp_metadata_xml),
        s(if x.group_attribute.is_empty() {
            GROUPS
        } else {
            &x.group_attribute
        }),
        x.object_guid_claim.clone(),
    );
    let guid = StoredValue::new(guid);
    let tolerance = x.step_up_tolerance_seconds;
    let expiry = x.idp_cert_expiry.clone();
    let file = RwSignal::new(File::None);
    let read = move || SamlSettings {
        enabled: on.get_untracked(),
        label: text(label),
        entity_id: text(entity),
        acs_url: text(acs),
        idp_metadata_xml: text(xml),
        group_attribute: text(group),
        object_guid_claim: guid.get_value(),
        idp_cert_expiry: vec![],
        step_up_tolerance_seconds: tolerance,
    };
    let take = move |e: leptos::ev::Event| {
        let input = event_target::<web_sys::HtmlInputElement>(&e);
        let Some(chosen) = browser::chosen_file(&input) else {
            return;
        };
        spawn_local(async move {
            let body = browser::read_file(&chosen).await;
            let new = body
                .and_then(|b| String::from_utf8(b.to_vec()).ok())
                .filter(|t| t.contains("EntityDescriptor") && t.contains("entityID"));
            file.try_set(if new.is_some() {
                File::Read
            } else {
                File::Refused
            });
            if let Some(new) = new {
                xml.try_set(new.trim_start_matches('\u{feff}').to_owned());
            }
        });
    };
    let tenant = move || xml.with(|x| tenant_of(x).map(str::to_owned));
    let dates = move || {
        if file.get() == File::Read {
            view! { <dd>{t!(ms.saml_expiry_later)}</dd> }.into_any()
        } else if expiry.is_empty() {
            view! { <dd>{t!(ms.saml_no_tenant)}</dd> }.into_any()
        } else {
            expiry
                .iter()
                .map(|e| view! { <dd>{when(*e)}</dd> })
                .collect_view()
                .into_any()
        }
    };
    let vault = fetch::<VaultAddress>(|| "/tls/address".into());
    // Values saved for an earlier address: the identity provider would send people where the vault is no longer.
    let old_address = move || {
        let new = vault.ready()?.url;
        let new = new.trim_end_matches('/').to_owned();
        let old = [acs, entity]
            .into_iter()
            .filter_map(|v| v.with(|v| origin_of(v).map(str::to_owned)))
            .find(|o| !o.eq_ignore_ascii_case(&new))?;
        (!new.is_empty()).then_some((old, new))
    };
    let use_new = move || {
        if let Some((old, new)) = old_address() {
            for v in [acs, entity] {
                v.update(|v| {
                    if let Some(rest) = v.strip_prefix(old.as_str()) {
                        *v = format!("{new}{rest}");
                    }
                });
            }
        }
    };
    let ready = move || !on.get() || xml.with(|x| !x.trim().is_empty());
    form(
        k!(set_saml),
        k!(ms.saml_lead),
        "/settings/saml",
        true,
        ready,
        read,
        view! {
            {check("on", k!(saml_on), on, Some(k!(ms.on_hint)))}
            {move || old_address().map(|(old, new)| view! {
                {notice("warn", fill(tx().start.moved, &[("old", &old), ("new", &new)]))}
                <div>{button("btn", k!(start.moved_use), use_new)}</div>
            })}
            <h3>{t!(ms.saml_copy)}</h3>
            <div class="stack">
                <p class="copy-name">{t!(saml_entity)}</p>
                {code_block(entity.into(), false)}
                <p class="copy-name">{t!(saml_acs)}</p>
                {code_block(acs.into(), false)}
            </div>
            <div class="field">
                <label for="xml-file">{t!(ms.saml_file)}</label>
                <input id="xml-file" type="file" accept=".xml,text/xml,application/xml" on:change=take />
            </div>
            {move || match file.get() {
                File::None => None,
                File::Read => Some(notice("good", t!(ms.saml_file_ok)).into_any()),
                File::Refused => Some(notice("bad", t!(ms.saml_file_bad)).into_any()),
            }}
            <h3>{t!(ms.saml_read)}</h3>
            <dl class="facts">
                <dt>{t!(ms.saml_tenant)}</dt>
                <dd class="mono breaks">{move || tenant().unwrap_or_else(|| crate::i18n::tx().ms.saml_no_tenant.to_owned())}</dd>
                <dt>{t!(saml_certs)}</dt>
                {dates}
            </dl>
            {field("label", k!(saml_label), label).hint(k!(saml_label_hint)).required().view()}
            <details>
                <summary>{t!(ms.saml_by_hand)}</summary>
                <div class="stack">
                    {field("entity", k!(saml_entity), entity).mono().hint(k!(saml_entity_hint)).required().view()}
                    {field("acs", k!(saml_acs), acs).mono().hint(k!(saml_acs_hint)).required().view()}
                    {field("xml", k!(saml_xml), xml).area(6).mono().hint(k!(saml_xml_hint)).view()}
                    {field("group", k!(saml_group), group).mono().hint(k!(saml_group_hint)).required().view()}
                    <p><a href="/api/v1/auth/saml/metadata" download="sr-vault-metadata.xml">{t!(saml_own_xml)}</a></p>
                </div>
            </details>
            {problem(move || (!ready()).then_some(k!(ms.saml_file)))}
        },
    )
}
