//! One typed catalogue. A key without a text in both languages does not compile.
//! An area with many texts has a file of its own: its keys are `area.key`, for example `t!(ready.title)`.

/// First the areas that are part of this list, then one line per key.
macro_rules! catalogue { ([$($m:ident)*] $($k:ident: $vi:literal | $en:literal;)*) => {
    pub struct Texts { $(pub $m: super::$m::Texts,)* $(pub $k: &'static str),* }
    pub const VI: Texts = Texts { $($m: super::$m::VI,)* $($k: $vi),* };
    pub const EN: Texts = Texts { $($m: super::$m::EN,)* $($k: $en),* };
    /// Key, Vietnamese, English. For the tests.
    pub const ALL: &[(&str, &str, &str)] = &[$((stringify!($k), $vi, $en)),*];
}; }

mod bak;
mod help;
mod live;
mod ms;
mod place;
mod ready;
mod rec;
mod setup;
mod texts;
pub use texts::{EN, Texts, VI};

/// Key, Vietnamese, English of every text.
pub fn all_texts() -> &'static [(&'static str, &'static str, &'static str)] {
    static ALL: OnceLock<Vec<(&str, &str, &str)>> = OnceLock::new();
    ALL.get_or_init(|| {
        [
            texts::ALL,
            bak::ALL,
            help::ALL,
            live::ALL,
            ms::ALL,
            place::ALL,
            ready::ALL,
            rec::ALL,
            setup::ALL,
        ]
        .concat()
    })
}

use crate::state::app;
use leptos::prelude::*;
use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    Vi,
    En,
}

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Lang::Vi => "vi",
            Lang::En => "en",
        }
    }
}

/// Picks one text of the catalogue.
pub type L = fn(&'static Texts) -> &'static str;

pub fn texts(lang: Lang) -> &'static Texts {
    match lang {
        Lang::Vi => &VI,
        Lang::En => &EN,
    }
}

/// The catalogue of the language in use. Reactive.
pub fn tx() -> &'static Texts {
    texts(app().lang.get())
}

pub fn t(l: L) -> impl Fn() -> &'static str + Copy + Send + Sync + 'static {
    move || l(tx())
}

/// Replaces "{name}" marks.
pub fn fill(text: &str, parts: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    let mut rest = text;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let tail = &rest[start + 1..];
        let Some(end) = tail.find('}') else {
            rest = &rest[start..];
            break;
        };
        let name = &tail[..end];
        match parts.iter().find(|(k, _)| *k == name) {
            Some((_, v)) => out.push_str(v),
            None => out.push_str(&rest[start..start + end + 2]),
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

/// `t!(key)`: a reactive text for a view. `k!(key)`: the key itself, to hand to a function.
#[macro_export]
macro_rules! t {
    ($($k:ident).+) => {
        (move || $crate::i18n::tx().$($k).+)
    };
}
#[macro_export]
macro_rules! k {
    ($($k:ident).+) => {
        (|x: &'static $crate::i18n::Texts| x.$($k).+) as $crate::i18n::L
    };
}

#[cfg(test)]
mod place_tests {
    /// Another form of the product has no console screen: only `place.*` says where a code or the recovery is found,
    /// or names what to choose on that screen.
    #[test]
    fn only_the_place_texts_send_a_person_to_the_screen_of_the_server_for_a_code_or_the_recovery() {
        let elsewhere: Vec<_> = super::all_texts()
            .iter()
            .filter(|(_, vi, _)| {
                let low = vi.to_lowercase();
                low.contains("màn hình của máy chủ")
                    && ["mã", "khôi phục", "đổi mạng"]
                        .iter()
                        .any(|w| low.contains(w))
                    && !super::place::ALL.iter().any(|(_, own, _)| own == vi)
            })
            .collect();
        assert!(elsewhere.is_empty(), "{elsewhere:?}");
    }

    /// A text that names a way through the pages uses the names the pages show.
    #[test]
    fn the_ways_named_in_the_help_are_the_names_on_the_pages() {
        for x in [&super::VI, &super::EN] {
            for name in [x.nav_access, x.people, x.enrol_make] {
                assert!(x.help.enrol_who.contains(name), "{name}");
            }
            for name in [x.nav_access, x.local_accounts] {
                assert!(x.help.password_local.contains(name), "{name}");
            }
            // The way in with a local account has one name: the link, the title behind it and every text
            // that sends a person there.
            assert_eq!(x.emergency_title, x.emergency_link);
            for text in [x.help.send_text, x.ms.back_2] {
                assert!(text.contains(x.emergency_link), "{text}");
            }
        }
    }

    /// The account the vault holds itself has one name, the local account.
    #[test]
    fn the_local_account_has_one_name() {
        for (key, vi, en) in super::all_texts() {
            for other in ["tài khoản khẩn cấp", "truy cập khẩn cấp"] {
                assert!(!vi.to_lowercase().contains(other), "{key}");
            }
            for other in ["emergency account", "emergency access"] {
                assert!(!en.to_lowercase().contains(other), "{key}");
            }
        }
    }

    /// The text for a new person has the address, the name, the code and its end, and no password value.
    #[test]
    fn the_text_for_a_new_person_has_no_place_for_a_password() {
        for x in [&super::VI, &super::EN] {
            let mut marks: Vec<_> = x
                .help
                .send_text
                .split('{')
                .skip(1)
                .filter_map(|p| p.split_once('}').map(|(m, _)| m))
                .collect();
            marks.sort_unstable();
            assert_eq!(marks, ["address", "code", "name", "time"]);
        }
    }
}
