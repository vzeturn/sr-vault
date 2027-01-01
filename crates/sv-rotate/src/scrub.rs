//! Removes secret values from texts that come from a target. Error texts can hold the statement,
//! also cut in the middle, so every run of 6 characters shared with a secret is masked.
use crate::connstr::{percent_decode_lossy, percent_encode};
use crate::secret::Secret;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

const RUN: usize = 6;
const MAX_TEXT: usize = 400;
/// More than this is never read: a hostile target must not make us work on a huge text.
const MAX_INPUT: usize = 8_000;

#[derive(Default)]
pub struct Scrubber {
    forms: Vec<Zeroizing<Vec<char>>>,
}

/// A secret as it can stand in a text: plain, with the escapes of the usual formats, Base64.
fn forms(value: &str) -> Vec<Zeroizing<String>> {
    let json = Zeroizing::new(serde_json::to_string(value).unwrap_or_default());
    let xml = value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let mut out: Vec<Zeroizing<String>> = [
        value.to_owned(),
        value.replace('\'', "''"),
        value.replace('"', "\"\""),
        value.replace('}', "}}"),
        value.replace(']', "]]"),
        value.replace('\\', "\\\\").replace('\'', "\\'"),
        percent_encode(value),
        percent_encode(value).to_lowercase(),
        json.trim_matches('"').to_owned(),
        xml.replace('"', "&quot;").replace('\'', "&apos;"),
        xml.replace('"', "&#34;").replace('\'', "&#39;"),
        xml,
    ]
    .into_iter()
    .map(Zeroizing::new)
    .collect();
    // Base64 of a longer text that holds the value: three ways to be aligned. The first and last
    // signs also depend on the neighbours and are left out.
    for before in 0..3 {
        let mut bytes = Zeroizing::new(vec![0; before]);
        bytes.extend_from_slice(value.as_bytes());
        for engine in [STANDARD_NO_PAD, URL_SAFE_NO_PAD] {
            let text = Zeroizing::new(engine.encode(&bytes));
            let core = text.get((before * 8).div_ceil(6)..bytes.len() * 8 / 6);
            if let Some(core) = core.filter(|c| c.len() >= RUN) {
                out.push(Zeroizing::new(core.to_owned()));
            }
        }
    }
    out
}

/// True when the text holds the whole secret, plain or encoded in a usual way, also when only a
/// part of its signs is percent-encoded.
pub fn holds(text: &str, secret: &Secret) -> bool {
    if secret.is_empty() {
        return false;
    }
    let plus = Zeroizing::new(text.replace('+', " "));
    let texts = [
        Zeroizing::new(text.to_owned()),
        percent_decode_lossy(text),
        percent_decode_lossy(&plus),
    ];
    forms(secret.expose())
        .iter()
        .any(|f| texts.iter().any(|t| t.contains(f.as_str())))
}

impl Scrubber {
    pub fn new<'a>(secrets: impl IntoIterator<Item = &'a Secret>) -> Self {
        Self::default().with(secrets)
    }

    /// Hides these as well.
    #[must_use]
    pub fn with<'a>(mut self, secrets: impl IntoIterator<Item = &'a Secret>) -> Self {
        for s in secrets {
            let v = s.expose();
            if v.is_empty() {
                continue;
            }
            for form in crate::scrub::forms(v) {
                let form = Zeroizing::new(form.chars().collect::<Vec<_>>());
                if !self.forms.contains(&form) {
                    self.forms.push(form);
                }
            }
        }
        self
    }

    /// Safe to store, log and show.
    pub fn clean(&self, text: &str) -> String {
        let chars: Zeroizing<Vec<char>> = Zeroizing::new(
            text.chars()
                .take(MAX_INPUT)
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect(),
        );
        let mut hidden = vec![false; chars.len()];
        for form in &self.forms {
            let run = form.len().min(RUN);
            for piece in form.windows(run) {
                for (at, window) in chars.windows(run).enumerate() {
                    if window == piece {
                        hidden[at..at + run].fill(true);
                    }
                }
            }
        }
        let mut out = String::new();
        let mut masked = false;
        for (c, hide) in chars.iter().zip(&hidden) {
            if *hide {
                if !masked {
                    out.push_str("***");
                }
            } else {
                out.push(*c);
            }
            masked = *hide;
            if out.len() >= MAX_TEXT {
                out.push_str("...");
                break;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hides_every_form_and_cut_pieces() {
        let random = crate::password::generate(&crate::password::PasswordRules::MSSQL, 16, "");
        let random = random.map(|r| r.expose().to_owned()).unwrap_or_default();
        assert_eq!(random.len(), 16);
        let pw = format!("Ab'c]d\"e}}f\\g%h {random}");
        let pw = pw.as_str();
        let s = Scrubber::new([&Secret::new(pw)]);
        let texts = [
            format!("near '{pw}'"),
            format!(
                "ALTER LOGIN [a] WITH PASSWORD = N'{}'",
                pw.replace('\'', "''")
            ),
            format!("url {}", percent_encode(pw)),
            serde_json::json!({ "p": pw }).to_string(),
            format!("syntax near '{}", &pw[12..]),
            format!("syntax near '{}", &pw[..9]),
        ];
        for t in texts {
            let out = s.clean(&t);
            let list: Vec<char> = pw.chars().collect();
            for w in list.windows(RUN) {
                let piece: String = w.iter().collect();
                assert!(!out.contains(&piece), "a piece is left");
            }
            assert!(out.contains("***"));
        }
    }

    #[test]
    fn finds_every_encoding() {
        let pw = "p@s'\"s\\w <ö>&}]1";
        let secret = Secret::new(pw);
        let xml = "p@s&apos;&quot;s\\w &lt;ö&gt;&amp;}]1";
        let mut texts = vec![
            format!("a={pw};"),
            format!("url {}", percent_encode(pw)),
            format!("part {}", pw.replace(' ', "+").replace('<', "%3c")),
            serde_json::json!({ "p": pw }).to_string(),
            xml.to_owned(),
        ];
        for before in ["", "u", "us", "user:"] {
            let all = format!("{before}{pw}{before}");
            texts.push(STANDARD_NO_PAD.encode(&all));
            texts.push(URL_SAFE_NO_PAD.encode(&all));
        }
        for t in &texts {
            assert!(holds(t, &secret), "{t}");
        }
        assert!(!holds("p@s's another text", &secret) && !holds("x", &Secret::new("")));
    }

    #[test]
    fn short_secret_control_characters_and_length() {
        let s = Scrubber::new([&Secret::new("abc")]);
        assert_eq!(s.clean("x abc y\r\n\u{1b}[31m"), "x *** y   [31m");
        assert!(s.clean(&"z".repeat(100_000)).len() <= MAX_TEXT + 3);
        assert_eq!(Scrubber::default().clean("plain"), "plain");
    }
}
