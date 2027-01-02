//! All texts, Vietnamese and English, by key. A text can hold placeholders such as "{host}". Show the
//! result as text, never as HTML.
mod advice;
mod labels;
mod meanings;
mod repairs;

use crate::Values;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    Vi,
    En,
}

#[derive(Debug, Clone, Copy)]
pub struct Text {
    pub key: &'static str,
    pub vi: &'static str,
    pub en: &'static str,
}

pub fn all() -> impl Iterator<Item = &'static Text> {
    [
        labels::LABELS,
        meanings::MEANINGS,
        repairs::REPAIRS,
        advice::ADVICE,
    ]
    .into_iter()
    .flatten()
}

pub fn text(key: &str) -> Option<&'static Text> {
    all().find(|t| t.key == key)
}

/// Names between braces.
pub fn placeholders(text: &'static str) -> Vec<&'static str> {
    text.split('{')
        .skip(1)
        .filter_map(|p| p.split_once('}').map(|(name, _)| name))
        .collect()
}

/// A name that may stand in a command: no space, quote or sign that a shell reads.
fn plain(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_:".contains(c))
}

/// The text with its values. A value that is not known shows as "<name>". Commands ("cmd.") take only
/// plain names, so a hostile name cannot bring in a command of its own.
pub fn render(key: &str, lang: Lang, values: &Values) -> String {
    let Some(text) = text(key) else {
        return key.to_owned();
    };
    let mut rest = match lang {
        Lang::Vi => text.vi,
        Lang::En => text.en,
    };
    let command = key.starts_with("cmd.");
    let mut out = String::with_capacity(rest.len());
    while let Some((before, after)) = rest.split_once('{') {
        let Some((name, after)) = after.split_once('}') else {
            break;
        };
        out.push_str(before);
        match values.get(name).filter(|v| !command || plain(v)) {
            Some(v) => out.push_str(v),
            None => out.extend(["<", name, ">"]),
        }
        rest = after;
    }
    out.push_str(rest);
    out
}
