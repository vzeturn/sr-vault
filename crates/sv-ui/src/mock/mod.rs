//! In-memory API with made-up data, for work on the screens and for screenshots. Never part of a release build.
//! ?mock=setup | sealed | signin | empty | error | noperm | offline | confirm | damaged | compared | auto | autosaml | onlysso | mslink | mskey | onlylocal | msoff | mstested | msfail | msnoway | lateclock | slowrestart | onlyprovider | acmeon | acmefail in the address chooses the situation.
mod answer;
mod auth;
mod certificate;
mod change;
mod controls;
mod data;
mod extra;
mod machines;
mod outside;
mod probe;
mod ready;
mod review;
mod rotation;
mod rules;
mod second;
mod setup;
mod uses;
mod watch;

use crate::api::{Answer, Fail, Verb};
use data::Store;
use std::cell::{Cell, RefCell};
use zeroize::Zeroizing;

thread_local! { static STORE: RefCell<Option<Store>> = const { RefCell::new(None) }; }

thread_local! { static SENT: RefCell<Vec<(String, String)>> = const { RefCell::new(vec![]) }; }
/// What the page sent to addresses that begin like this, one body a line. An empty one was sent without a body.
fn sent(start: &str) -> String {
    let bodies = |all: &Vec<(String, String)>| {
        let found = all.iter().filter(|(path, _)| path.starts_with(start));
        found.map(|(_, body)| format!("{body}\n")).collect()
    };
    SENT.with(|s| bodies(&s.borrow()))
}

thread_local! { static AHEAD: Cell<i64> = const { Cell::new(0) }; }

/// How far the clock of the page was moved, so that a test need not wait for a countdown.
pub fn ahead() -> i64 {
    AHEAD.with(Cell::get)
}
fn later(ms: i64) {
    AHEAD.with(|a| a.set(a.get() + ms));
}

thread_local! { static EVERY_PART: Cell<bool> = const { Cell::new(true) }; }
/// False with "parts=release" in the address: then the page has what a release has.
pub fn every_part() -> bool {
    EVERY_PART.with(Cell::get)
}

/// Reads the situation before the page tidies its address.
pub fn open() {
    EVERY_PART.with(|e| e.set(param("parts") != "release"));
    probe::open();
    let now = crate::util::pc_now();
    STORE.with(|s| *s.borrow_mut() = Some(Store::new(&scene(), now)));
}

fn scene() -> String {
    param("mock")
}

fn param(name: &str) -> String {
    let search = web_sys::window()
        .and_then(|w| w.location().search().ok())
        .unwrap_or_default();
    search
        .trim_start_matches('?')
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find_map(|(k, v)| (k == name).then_some(v))
        .unwrap_or_default()
        .to_owned()
}

pub async fn exchange(verb: Verb, path: &str, json: &str) -> Answer {
    SENT.with(|s| s.borrow_mut().push((path.to_owned(), json.to_owned())));
    // Long enough to see the loading state.
    let wait = js_sys::Promise::new(&mut |done, _| {
        if let Some(w) = web_sys::window()
            && w.set_timeout_with_callback_and_timeout_and_arguments_0(&done, 120)
                .is_err()
        {
            leptos::logging::warn!("no timer");
        }
    });
    if wasm_bindgen_futures::JsFuture::from(wait).await.is_err() {
        return Err(Fail::new("offline"));
    }
    let now = crate::util::pc_now();
    STORE.with(|s| {
        let mut s = s.borrow_mut();
        let store = s.get_or_insert_with(|| Store::new(&scene(), now));
        if store.scene == "offline" {
            return Err(Fail::new("offline"));
        }
        // The server ends: asked about the restore, the old one says once that it is done; then nothing answers for
        // a moment, then the new one does.
        if store.second.away > 0 {
            if !(matches!(verb, Verb::Get) && path.ends_with("/restore")) {
                return Err(Fail::new("offline"));
            }
            store.second.away = store.second.away.saturating_sub(1);
            if store.second.away < second::AWAY - 1 && store.second.away > 0 {
                return Err(Fail::new("offline"));
            }
        }
        let (status, body) = store.handle(verb, path, json, now);
        Ok((status, Zeroizing::new(body.into_bytes())))
    })
}
