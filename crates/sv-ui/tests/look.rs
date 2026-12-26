//! The styles, computed: contrast of all colour pairs, one file with colours, the brand grounds, the glyph ranges of the fonts.
use std::collections::BTreeMap;
use sv_ui::brand::{self, DARK, LIGHT, PAIRS, Rgb, contrast};
use sv_ui::i18n::{EN, VI, all_texts};

const TOKENS: &str = include_str!("../styles/tokens.css");
const BASE: &str = include_str!("../styles/base.css");
const APP: &str = include_str!("../styles/app.css");

fn block(start: &str) -> BTreeMap<String, String> {
    let body = TOKENS
        .split_once(start)
        .and_then(|(_, r)| r.split_once("\n}"))
        .map(|(b, _)| b)
        .unwrap_or_default();
    body.split(';')
        .filter_map(|l| l.trim().split_once(": "))
        .filter(|(k, _)| k.starts_with("--"))
        .map(|(k, v)| (k.into(), v.into()))
        .collect()
}
fn looks() -> [(&'static str, BTreeMap<String, String>); 2] {
    [
        ("light", block(":root {\n  color-scheme: light;")),
        ("dark", block("[data-color-scheme=\"dark\"] {")),
    ]
}

#[test]
fn every_pair_has_enough_contrast() {
    for (look, tokens) in looks() {
        let get = |n: &str| tokens.get(n).and_then(|v| Rgb::parse(v));
        for (front, back, min) in PAIRS {
            assert!(
                get(front).is_some() && get(back).is_some(),
                "{look}: {front} or {back} is missing"
            );
            let (Some(f), Some(b)) = (get(front), get(back)) else {
                continue;
            };
            let c = contrast(f, b);
            eprintln!("{look:5} {front:>16} on {back:<16} {c:5.2} (needs {min})");
            assert!(
                c >= *min,
                "{look}: {front} on {back} is {c:.2}, needs {min}"
            );
        }
    }
}

#[test]
fn both_looks_have_the_same_tokens() {
    let [(_, light), (_, dark)] = looks();
    assert!(light.len() > 40);
    assert_eq!(
        light.keys().collect::<Vec<_>>(),
        dark.keys().collect::<Vec<_>>()
    );
}

#[test]
fn colours_live_in_one_file() {
    for (name, css) in [("base.css", BASE), ("app.css", APP)] {
        for (i, line) in css.lines().enumerate() {
            let hex = line.split('#').skip(1).any(|r| {
                r.chars().take_while(char::is_ascii_hexdigit).count() >= 3 && line.contains(':')
            });
            let other = ["rgb(", "rgba(", "hsl(", "color-mix("]
                .iter()
                .any(|f| line.contains(f));
            assert!(!hex && !other, "{name}:{}: {line}", i + 1);
        }
    }
}

#[test]
fn every_token_in_use_exists() {
    let known: Vec<&str> = TOKENS
        .lines()
        .filter_map(|l| l.trim().strip_prefix("--"))
        .filter_map(|l| l.split(':').next())
        .collect();
    for used in [BASE, APP]
        .iter()
        .flat_map(|c| c.split("var(--").skip(1))
        .filter_map(|r| r.split([')', ',']).next())
    {
        assert!(known.contains(&used), "--{used} is not in tokens.css");
    }
}

/// "input:not([type=...])" is stronger than ".search input". It once took away the room for the icon.
#[test]
fn general_field_rules_give_way_to_classes() {
    for line in BASE.lines().filter(|l| l.starts_with("input")) {
        assert!(
            !line.contains(":not(") || line.contains(":where(:not("),
            "{line}"
        );
    }
}

#[test]
fn text_has_no_shadow_and_is_not_slanted() {
    for css in [BASE, APP] {
        assert!(
            !css.contains("text-shadow") && !css.contains("italic") && !css.contains("oblique")
        );
    }
    assert!(
        BASE.contains("font-style: normal"),
        "em, address and cite are slanted by the browser"
    );
}

#[test]
fn the_brand_code_knows_the_grounds() {
    for ((look, tokens), grounds) in looks().iter().zip([LIGHT, DARK]) {
        for (name, value) in grounds {
            assert_eq!(tokens.get(name), Some(&value.hex()), "{look} {name}");
        }
    }
}

/// The derived tones of the default colours pass with all the fixed tokens around them.
#[test]
fn the_derived_default_fits_the_fixed_tokens() {
    for (look, mut tokens) in looks() {
        let made =
            brand::derive(&sv_types::Brand::default().colours, look == "dark").unwrap_or_default();
        assert!(!made.is_empty());
        for (name, value) in made {
            assert!(
                tokens.insert(name.to_owned(), value.hex()).is_some(),
                "{name} is not in tokens.css"
            );
        }
        for (front, back, min) in PAIRS {
            let get = |n: &str| {
                tokens
                    .get(n)
                    .and_then(|v| Rgb::parse(v))
                    .unwrap_or(Rgb(0, 0, 0))
            };
            assert!(
                contrast(get(front), get(back)) >= *min,
                "{look}: {front} on {back}"
            );
        }
    }
}

/// Every letter of both languages lies in a range of every bundled family.
#[test]
fn the_fonts_cover_every_letter() {
    let mut ranges: BTreeMap<&str, Vec<(u32, u32)>> = BTreeMap::new();
    for face in TOKENS.split("@font-face").skip(1) {
        let family = face
            .split("font-family: \"")
            .nth(1)
            .and_then(|r| r.split('"').next())
            .unwrap_or_default();
        let list = face
            .split("unicode-range: ")
            .nth(1)
            .and_then(|r| r.split(';').next())
            .unwrap_or_default();
        for r in list.split(',') {
            let r = r.trim().trim_start_matches("U+");
            let (a, b) = r.split_once('-').unwrap_or((r, r));
            if let (Ok(a), Ok(b)) = (u32::from_str_radix(a, 16), u32::from_str_radix(b, 16)) {
                ranges.entry(family).or_default().push((a, b));
            }
        }
    }
    assert_eq!(ranges.len(), 3, "{:?}", ranges.keys());
    let letters = "ăâđêôơưàảãáạằẳẵắặầẩẫấậèẻẽéẹềểễếệìỉĩíịòỏõóọồổỗốộờởỡớợùủũúụừửữứựỳỷỹýỵ";
    let texts = all_texts()
        .iter()
        .flat_map(|(_, vi, en)| vi.chars().chain(en.chars()));
    for c in texts
        .chain(letters.chars())
        .chain(letters.to_uppercase().chars())
    {
        for (family, list) in &ranges {
            assert!(
                list.iter().any(|(a, b)| (*a..=*b).contains(&(c as u32))),
                "{family} has no {c}"
            );
        }
    }
    assert_ne!(VI.restore_word, EN.restore_word);
}
