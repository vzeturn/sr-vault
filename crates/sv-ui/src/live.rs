//! A page that keeps itself current while the vault works: it asks again behind the content and stops by itself.
use crate::api;
use crate::logic::{Watch, watch};
use crate::state::app;
use crate::ui::{Fetch, Load};
use leptos::leptos_dom::helpers::IntervalHandle;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::de::DeserializeOwned;
use std::time::Duration;
use wasm_bindgen::JsCast;
use web_sys::HtmlElement;

/// Where a refresh happens, to give the focus back there.
#[derive(Clone, Copy)]
pub enum Place {
    /// The panel of a secret. Nothing changes under an open dialog: it would take what a person types with it.
    Panel,
    Dialog,
}

fn typing() -> bool {
    matches!(document().query_selector("dialog[open]"), Ok(Some(_)))
}

fn controls(place: Place) -> Option<web_sys::NodeList> {
    let within = match place {
        Place::Panel => "#panel",
        Place::Dialog => "dialog",
    };
    let all = ["button", "a[href]", "input", "select", "textarea"]
        .map(|x| format!("{within} {x}"))
        .join(", ");
    document().query_selector_all(&all).ok()
}

/// The place of the control that has the focus.
fn held(place: Place) -> Option<(u32, web_sys::Element)> {
    let focused = document().active_element()?;
    let all = controls(place)?;
    (0..all.length())
        .find(|i| all.item(*i).is_some_and(|n| n.is_same_node(Some(&focused))))
        .map(|i| (i, focused))
}

/// The content was built again: the control at the same place takes the focus, without scrolling.
fn give_back(place: Place, at: u32, old: &web_sys::Element) {
    if old.is_connected() {
        return;
    }
    let next = controls(place)
        .and_then(|all| all.item(at))
        .and_then(|n| n.dyn_into::<HtmlElement>().ok());
    if let Some(e) = next {
        let options = web_sys::FocusOptions::new();
        options.set_prevent_scroll(true);
        if e.focus_with_options(&options).is_err() {
            leptos::logging::warn!("focus could not return");
        }
    }
}

/// Asks again behind the content. The page changes only when the answer differs; a failed request keeps what is
/// there. An answer that a newer request overtook is dropped.
pub fn refresh<T>(f: Fetch<T>, path: String, place: Place, changed: impl FnOnce() + 'static)
where
    T: DeserializeOwned + Clone + PartialEq + Send + Sync + 'static,
{
    let round = f.round.try_get_untracked();
    spawn_local(async move {
        let Ok(new) = api::get::<T>(&path).await else {
            return;
        };
        let old = f.data.try_with_untracked(|d| match d {
            Load::Ready(v) => Some(*v != new),
            _ => None,
        });
        let under_dialog = matches!(place, Place::Panel) && typing();
        if old != Some(Some(true)) || f.round.try_get_untracked() != round || under_dialog {
            return;
        }
        let focus = held(place);
        f.data.try_set(Load::Ready(new));
        changed();
        if let Some((at, old)) = focus {
            request_animation_frame(move || give_back(place, at, &old));
        }
    });
}

/// While `running`, calls `step` every two seconds: `Watch::Reload`, then once `Watch::Last` when the run ended.
/// Stops after three minutes and with the view that asked for it.
pub fn watching(running: Memo<bool>, place: Place, step: impl Fn(Watch) + Copy + 'static) {
    let timer = StoredValue::new_local(None::<IntervalHandle>);
    let since = StoredValue::new(0i64);
    let stop = move || {
        if let Some(h) = timer.try_update_value(Option::take).flatten() {
            h.clear();
        }
    };
    let tick = move || {
        let (Some(run), Some(from)) = (running.try_get_untracked(), since.try_get_value()) else {
            return;
        };
        let waited = untrack(|| app().now()) - from;
        match watch(run, waited, matches!(place, Place::Panel) && typing()) {
            Watch::Reload => step(Watch::Reload),
            Watch::Wait => {}
            Watch::Last => {
                stop();
                step(Watch::Last);
            }
            Watch::Stop => stop(),
        }
    };
    Effect::new(move |_| {
        if !running.get() {
            return;
        }
        since.set_value(untrack(|| app().now()));
        if timer.with_value(Option::is_none) {
            timer.set_value(set_interval_with_handle(tick, Duration::from_secs(2)).ok());
        }
    });
    on_cleanup(stop);
}
