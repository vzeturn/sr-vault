//! Browser UI of SR Vault. All state lives in memory; only the language and the look are stored in the browser.
#[cfg(all(feature = "mock", not(debug_assertions)))]
compile_error!("the mock API must not be part of a release build");

pub mod actions;
pub mod api;
pub mod brand;
mod brand_page;
mod browser;
pub mod calls;
mod crash;
pub mod entra;
mod forms;
mod gate;
pub mod guide;
pub mod i18n;
mod icons;
mod labels;
mod live;
pub mod logic;
mod microsoft;
#[cfg(feature = "mock")]
pub mod mock;
mod outside;
pub mod owner_only;
mod pages;
pub mod parts;
pub mod route;
pub mod rows;
pub mod rules_logic;
pub mod said;
pub mod secret_logic;
mod shares;
mod shell;
mod signin;
mod state;
mod ui;
pub mod util;

pub use ui::is_known;

use i18n::Lang;
use leptos::prelude::*;
use route::Route;
use state::{App, Look, app};

/// Reads the address once and takes out of it what must not stay there: the code of a sign-in, a reason.
fn arrive(a: App) {
    let (path, query) = browser::address();
    #[cfg(feature = "mock")]
    mock::open();
    let entry = entra::entry(&path, &query);
    match &entry {
        entra::Entry::Microsoft(entra::Arrival::Code { .. } | entra::Arrival::Trouble(..)) => {
            browser::rename(entra::PAGE);
        }
        entra::Entry::Refused(_) => browser::rename(&format!("/{}", browser::hash())),
        entra::Entry::Usual => {
            if let Some(to) = entra::as_hash(&path, &query) {
                browser::rename(&to);
            }
        }
        _ => {}
    }
    a.entry.set(entry);
}

pub fn start() {
    crash::watch();
    browser::remove_boot_text();
    mount_to_body(|| {
        let a = app();
        if browser::stored("lang").as_deref() == Some("en") {
            a.lang.set(Lang::En);
        }
        a.look.set(match browser::stored("look").as_deref() {
            Some("light") => Look::Light,
            Some("dark") => Look::Dark,
            _ => Look::System,
        });
        arrive(a);
        outside::watch();
        a.route.set(Route::parse(&browser::hash()));
        window_event_listener(leptos::ev::hashchange, move |_| {
            a.route.set(Route::parse(&browser::hash()))
        });
        window_event_listener(leptos::ev::pointerdown, move |_| a.used.set(util::pc_now()));
        window_event_listener(leptos::ev::keydown, move |_| a.used.set(util::pc_now()));
        Effect::new(move |_| {
            let screen = shell::title(&a.route.get())(i18n::tx());
            browser::apply_page(
                a.lang.get(),
                a.look.get(),
                &a.brand.with(|b| format!("{screen} | {}", b.product_name)),
            );
        });
        brand_page::follow();
        if set_interval_with_handle(move || a.tick(), std::time::Duration::from_millis(500))
            .is_err()
        {
            // Without the clock no value would ever be hidden, so nothing may be opened.
            a.unreachable.set(true);
        } else {
            a.load_brand();
            a.load_status();
        }
        shell::window()
    });
}
