//! Browser UI of SR Vault. All state lives in memory; only the language and the look are stored in the browser.
#[cfg(all(feature = "mock", not(debug_assertions)))]
compile_error!("the mock API must not be part of a release build");

pub mod api;
pub mod brand;
mod brand_page;
mod browser;
pub mod entra;
mod forms;
mod gate;
pub mod i18n;
mod icons;
mod labels;
pub mod logic;
#[cfg(feature = "mock")]
pub mod mock;
mod pages;
pub mod route;
pub mod samples;
mod shares;
mod shell;
mod signin;
mod state;
mod ui;
pub mod util;

use i18n::Lang;
use leptos::prelude::*;
use route::Route;
use state::{Look, app};

pub fn start() {
    console_error_panic_hook::set_once();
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
