//! One typed catalogue. A key without a text in both languages does not compile.
mod texts;
pub use texts::{EN, Texts, VI};

/// Key, Vietnamese, English of every text.
pub fn all_texts() -> &'static [(&'static str, &'static str, &'static str)] {
    texts::ALL
}

use crate::state::app;
use leptos::prelude::*;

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
    ($k:ident) => {
        (move || $crate::i18n::tx().$k)
    };
}
#[macro_export]
macro_rules! k {
    ($k:ident) => {
        (|x: &'static $crate::i18n::Texts| x.$k) as $crate::i18n::L
    };
}
