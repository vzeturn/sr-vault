pub mod access;
pub mod access_requests;
pub mod accounts;
pub mod acme;
pub mod approvals;
pub mod audit;
pub mod backup;
pub mod branding;
pub mod changes;
pub mod config_changes;
pub mod controls;
pub mod dashboard;
pub mod developers;
pub mod evidence;
pub mod group_check;
pub mod guide;
pub mod guide_sign_in;
pub mod guide_ways;
pub mod handover;
pub mod links;
pub mod machines;
pub mod metrics;
pub mod microsoft;
pub mod network;
pub mod notices;
pub mod outside;
pub mod people;
pub mod readers;
pub mod readiness;
pub mod recovery;
pub mod require_sso;
pub mod restore;
pub mod reveal;
pub mod reviews;
pub mod rotation;
pub mod rotation_edit;
pub mod saml;
pub mod secret_delete;
pub mod secret_deleted;
pub mod secret_edit;
pub mod secret_panel;
pub mod secret_rules;
pub mod secret_versions;
pub mod secret_who;
pub mod secrets;
pub mod services;
pub mod settings;
pub mod start;
pub mod system;
pub mod tls;
pub mod use_in_code;

use crate::icons::Icon;
use crate::ui::{blank, page_head};
use crate::{k, t};
use leptos::prelude::*;

/// For an address without a page, and for the pages of parts that this release does not have.
pub fn missing() -> impl IntoView {
    view! {
        {page_head(k!(live.missing), k!(live.missing_lead), ())}
        {blank(Icon::Search, k!(live.missing_title), k!(live.missing_text), view! { <a class="btn" href="#/">{t!(live.missing_home)}</a> })}
    }
}
