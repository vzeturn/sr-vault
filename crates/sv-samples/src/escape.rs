//! Names in the code. Whatever a name holds, it stays one string of the language.
use crate::Lang;

/// Characters that change how code looks without being seen, or end a line in some languages.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

pub fn good_text(text: &str) -> bool {
    !text.trim().is_empty() && text.len() <= 512 && !text.chars().any(hidden)
}

/// Any text that can be shown, with parts that no client changes on the way: "a/../b" would be another secret.
pub fn good_name(name: &str) -> bool {
    good_text(name)
        && !name
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
}

/// "https://", a host name or address, an optional port. Nothing else, so it needs no escape in any language.
pub fn good_origin(origin: &str) -> bool {
    let Some(rest) = origin.strip_prefix("https://") else {
        return false;
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (host, port) = match rest.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => (host, Some(port)),
        _ => (rest, None),
    };
    let host_ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(v6) => {
            v6.contains(':')
                && v6
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || b":.".contains(&b))
        }
        None => host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)),
    };
    let port_ok = port.is_none_or(|p| p.parse::<u16>().is_ok_and(|n| n > 0) && !p.starts_with('+'));
    !host.is_empty() && host.len() <= 253 && host_ok && port_ok
}

/// The name in an address: everything but unreserved characters is written as %XX, "/" stays.
pub fn path(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for b in name.bytes() {
        match b {
            b'/' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ if b.is_ascii_alphanumeric() => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// The text as a string of the language, with its quotes.
pub fn quote(lang: Lang, text: &str) -> String {
    match lang {
        // PowerShell takes the typographic quotes as quotes too.
        Lang::PowerShell => wrap(text, '\'', |c| match c {
            '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}' => Some(format!("{c}{c}")),
            _ => None,
        }),
        Lang::Bash => wrap(text, '\'', |c| (c == '\'').then(|| r"'\''".to_owned())),
        Lang::Php => wrap(text, '\'', |c| "'\\".contains(c).then(|| format!("\\{c}"))),
        _ => double(text),
    }
}

/// Quotes and backslash the way of C#, Java, Python, TypeScript, Go, Rust and jq.
pub fn double(text: &str) -> String {
    wrap(text, '"', |c| "\"\\".contains(c).then(|| format!("\\{c}")))
}

fn wrap(text: &str, quote: char, escape: impl Fn(char) -> Option<String>) -> String {
    let mut out = String::from(quote);
    for c in text.chars() {
        match escape(c) {
            Some(s) => out.push_str(&s),
            None => out.push(c),
        }
    }
    out.push(quote);
    out
}
