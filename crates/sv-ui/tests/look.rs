//! The look: black, white and one yellow accent with straight edges. Colour values live in styles/tokens.css; these
//! tests read that file and check every pair of colours that is used, in the light and in the dark look.
#![allow(clippy::expect_used, clippy::print_stdout)]
use std::collections::BTreeMap;
use sv_types::{Brand, BrandColours};
use sv_ui::brand::{DARK, DARK_TEXT, LIGHT, PAIRS, Rgb, contrast, derive, look};

const TOKENS: &str = include_str!("../styles/tokens.css");
const STYLES: [(&str, &str); 2] = [
    ("base.css", include_str!("../styles/base.css")),
    ("app.css", include_str!("../styles/app.css")),
];

type Colours = BTreeMap<String, Rgb>;

fn block(start: &str) -> Colours {
    let from = TOKENS.find(start).expect("block in tokens.css");
    let body = &TOKENS[from..];
    let body = &body[..body.find('}').expect("end of block")];
    body.lines()
        .filter_map(|line| {
            let (name, value) = line.trim().strip_suffix(';')?.split_once(": ")?;
            Some((name.to_owned(), Rgb::parse(value)?))
        })
        .collect()
}

/// Both looks; the dark one takes over what it does not set itself.
fn looks() -> [(&'static str, Colours); 2] {
    let light = block(":root {\n  color-scheme: light");
    let mut dark = light.clone();
    dark.extend(block("[data-color-scheme=\"dark\"] {"));
    [("light", light), ("dark", dark)]
}

fn too_weak(name: &str, colours: &Colours) -> Vec<String> {
    PAIRS
        .iter()
        .filter_map(|(front, back, min)| {
            let (Some(a), Some(b)) = (colours.get(*front), colours.get(*back)) else {
                return Some(format!("{name}: {front} or {back} has no #rrggbb value"));
            };
            let ratio = contrast(*a, *b);
            (ratio < *min).then(|| format!("{name}: {front} on {back} is {ratio:.2}, needs {min}"))
        })
        .collect()
}

#[test]
fn the_approved_values() {
    let [(_, light), (_, dark)] = looks();
    for (colours, name, value) in [
        (&light, "--bg", "#ffffff"),
        (&light, "--surface", "#ffffff"),
        (&light, "--text", "#000000"),
        (&light, "--primary", "#ffb91d"),
        (&light, "--nav", "#000000"),
        (&dark, "--bg", "#0d0d0d"),
        (&dark, "--text", "#ffffff"),
        (&dark, "--primary", "#ffb91d"),
    ] {
        assert_eq!(
            colours.get(name).map(|c| c.hex()).as_deref(),
            Some(value),
            "{name}"
        );
    }
    assert!(
        TOKENS.contains("--r1: 0;") && TOKENS.contains("--r2: 0;"),
        "straight edges"
    );
}

#[test]
fn every_used_pair_has_its_contrast() {
    let weak: Vec<String> = looks()
        .iter()
        .flat_map(|(name, colours)| too_weak(name, colours))
        .collect();
    assert!(weak.is_empty(), "{}", weak.join("\n"));
}

/// `cargo test -p sv-ui --test look -- --nocapture figures` prints the table.
#[test]
fn figures() {
    let [(_, light), (_, dark)] = looks();
    for (front, back, min) in PAIRS {
        let ratio = |c: &Colours| contrast(c[*front], c[*back]);
        println!(
            "{front} on {back}: light {:.2}, dark {:.2}, needs {min}",
            ratio(&light),
            ratio(&dark)
        );
    }
}

#[test]
fn brand_code_knows_the_same_colours() {
    for ((name, colours), (grounds, is_dark)) in looks().iter().zip([(LIGHT, false), (DARK, true)])
    {
        for (token, value) in grounds.iter().copied().chain(look(is_dark)) {
            assert_eq!(colours.get(token), Some(&value), "{name} {token}");
        }
    }
    assert_eq!(looks()[1].1.get("--text"), Some(&DARK_TEXT));
}

#[test]
fn own_brand_colours_keep_the_contrast() {
    for (accent, ink, action) in [
        ("#ffb91d", "#000000", "#000000"),
        ("#c00000", "#1a1a40", "#6a1b9a"),
        ("#ffffff", "#003300", "#ffee00"),
    ] {
        let brand = BrandColours {
            accent: accent.into(),
            ink: ink.into(),
            action: action.into(),
        };
        for ((name, mut colours), is_dark) in looks().into_iter().zip([false, true]) {
            for (token, value) in derive(&brand, is_dark).expect("usable colours") {
                colours.insert(token.to_owned(), value);
            }
            let weak = too_weak(name, &colours);
            assert!(
                weak.is_empty(),
                "{accent} {ink} {action}\n{}",
                weak.join("\n")
            );
        }
    }
}

#[test]
fn the_new_and_the_former_default_count_as_no_own_colours() {
    let colours = |accent: &str, ink: &str, action: &str| BrandColours {
        accent: accent.into(),
        ink: ink.into(),
        action: action.into(),
    };
    let now = Brand::default().colours;
    assert_eq!(now, colours("#ffb91d", "#000000", "#000000"));
    let [(_, light), _] = looks();
    assert_eq!(Rgb::parse(&now.accent), light.get("--primary").copied());
    assert!(now.is_default());
    // What a vault may have stored before the new look, in any letter case.
    assert!(colours("#fdb913", "#152b39", "#0082c4").is_default());
    assert!(colours("#FDB913", "#152B39", "#0082C4").is_default());
    // Only a whole triple: one colour of its own is a brand, and nothing is not a default.
    assert!(!colours("#fdb913", "#000000", "#000000").is_default());
    assert!(!colours("#ffb91d", "#000000", "#0082c4").is_default());
    assert!(!colours("", "", "").is_default());
}

#[test]
fn colours_and_corners_come_from_the_tokens() {
    for (file, text) in STYLES {
        for (n, line) in text.lines().enumerate() {
            let place = format!("{file}:{}: {line}", n + 1);
            let value = line.split('#').skip(1).any(|after| {
                let hex = after.chars().take_while(char::is_ascii_hexdigit).count();
                let ends = after
                    .chars()
                    .nth(hex)
                    .is_none_or(|c| !c.is_alphanumeric() && c != '-');
                matches!(hex, 3 | 4 | 6 | 8) && ends
            });
            assert!(
                !value && !line.contains("rgb") && !line.contains("hsl("),
                "{place}"
            );
            for rule in line.split("border-radius:").skip(1) {
                assert!(rule.trim_start().starts_with("var(--r"), "{place}");
            }
            for yellow in ["var(--primary)", "var(--nav-mark)"] {
                for start in ["{ ", "; "] {
                    // Yellow is a ground or a marker, never the colour of a text.
                    assert!(
                        !line.contains(&format!("{start}color: {yellow}")),
                        "{place}"
                    );
                }
            }
        }
    }
}

#[test]
fn the_icon_uses_the_colours_of_the_look() {
    let [(_, light), _] = looks();
    let icon = include_str!("../favicon.svg");
    for part in icon.split('"').filter(|p| p.starts_with('#')) {
        let colour = Rgb::parse(part).expect("#rrggbb");
        assert!(light.values().any(|c| *c == colour), "{part}");
    }
}

#[test]
fn no_file_of_the_look_is_too_long() {
    for (file, text) in STYLES.into_iter().chain([("tokens.css", TOKENS)]) {
        assert!(text.lines().count() <= 800, "{file}");
    }
}
