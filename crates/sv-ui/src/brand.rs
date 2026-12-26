//! Brand pack: three base colours, a name, logos and fonts from the server. All tones are derived from the base colours,
//! so text stays readable (WCAG 2.2 AA) whatever is chosen; a choice that cannot work is refused with a reason.
use crate::i18n::L;
use crate::k;
use sv_types::BrandColours;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rgb(pub u8, pub u8, pub u8);

const WHITE: Rgb = Rgb(255, 255, 255);
const BLACK: Rgb = Rgb(0, 0, 0);

impl Rgb {
    pub fn parse(text: &str) -> Option<Rgb> {
        let h = text
            .strip_prefix('#')
            .filter(|h| h.len() == 6 && h.bytes().all(|b| b.is_ascii_hexdigit()))?;
        let part = |i: usize| u8::from_str_radix(&h[i..i + 2], 16).ok();
        Some(Rgb(part(0)?, part(2)?, part(4)?))
    }
    pub fn hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.0, self.1, self.2)
    }
    /// Relative luminance, WCAG 2.2.
    fn light(self) -> f64 {
        let c = |v: u8| {
            let v = f64::from(v) / 255.0;
            if v <= 0.040_45 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * c(self.0) + 0.7152 * c(self.1) + 0.0722 * c(self.2)
    }
    fn mix(self, other: Rgb, share: f64) -> Rgb {
        let m = |a: u8, b: u8| (f64::from(a) + (f64::from(b) - f64::from(a)) * share).round() as u8;
        Rgb(m(self.0, other.0), m(self.1, other.1), m(self.2, other.2))
    }
}

pub fn contrast(a: Rgb, b: Rgb) -> f64 {
    let (a, b) = (a.light() + 0.05, b.light() + 0.05);
    if a > b { a / b } else { b / a }
}

/// Grounds of the two looks. tests/look.rs checks that they are the ones in styles/tokens.css.
pub const LIGHT: [(&str, Rgb); 3] = [
    ("--bg", Rgb(0xf3, 0xf5, 0xf6)),
    ("--surface", WHITE),
    ("--raised", Rgb(0xe8, 0xec, 0xee)),
];
pub const DARK: [(&str, Rgb); 3] = [
    ("--bg", Rgb(0x0d, 0x1c, 0x26)),
    ("--surface", Rgb(0x15, 0x2b, 0x39)),
    ("--raised", Rgb(0x1f, 0x38, 0x48)),
];

/// Moves a colour towards another one until it reaches the contrast on every ground.
fn until(start: Rgb, towards: Rgb, grounds: &[(&str, Rgb)], min: f64) -> Rgb {
    (0..=50)
        .map(|i| start.mix(towards, f64::from(i) / 50.0))
        .find(|c| grounds.iter().all(|(_, g)| contrast(*c, *g) >= min))
        .unwrap_or(towards)
}

/// Values for the tokens that follow the brand.
pub fn derive(c: &BrandColours, dark: bool) -> Option<Vec<(&'static str, Rgb)>> {
    let (accent, ink, action) = (
        Rgb::parse(&c.accent)?,
        Rgb::parse(&c.ink)?,
        Rgb::parse(&c.action)?,
    );
    let on = [ink, WHITE, BLACK]
        .into_iter()
        .find(|x| contrast(*x, accent) >= 4.5)
        .unwrap_or(BLACK);
    let hover = accent.mix(if dark { WHITE } else { BLACK }, 0.08);
    let hover = if contrast(on, hover) >= 4.5 {
        hover
    } else {
        accent
    };
    let grounds = if dark { &DARK } else { &LIGHT };
    let away = if dark { WHITE } else { BLACK };
    let link = until(action, away, grounds, if dark { 4.5 } else { 7.0 });
    let nav = if dark { ink.mix(BLACK, 0.5) } else { ink };
    let nav_on = ink.mix(WHITE, 0.1);
    let mut out = vec![
        ("--primary", accent),
        ("--primary-hover", hover),
        ("--on-primary", on),
        ("--link", link),
        ("--focus", until(action, away, grounds, 3.0)),
        ("--nav", nav),
        (
            "--nav-text",
            until(ink.mix(WHITE, 0.78), WHITE, &[("", nav)], 4.5),
        ),
        ("--nav-on", nav_on),
        ("--nav-on-text", WHITE),
        (
            "--nav-mark",
            until(accent, WHITE, &[("", nav), ("", nav_on)], 3.0),
        ),
    ];
    if !dark {
        out.push(("--text", ink));
        out.push(("--ink", ink));
        out.push(("--on-ink", WHITE));
    }
    Some(out)
}

/// Every pair of a text or marker token and the token under it, with the contrast it needs.
pub const PAIRS: &[(&str, &str, f64)] = &[
    ("--text", "--bg", 4.5),
    ("--text", "--surface", 4.5),
    ("--text", "--raised", 4.5),
    ("--text-2", "--bg", 4.5),
    ("--text-2", "--surface", 4.5),
    ("--text-2", "--raised", 4.5),
    ("--text-3", "--bg", 4.5),
    ("--text-3", "--surface", 4.5),
    ("--link", "--bg", 4.5),
    ("--link", "--surface", 4.5),
    ("--link", "--raised", 4.5),
    ("--on-primary", "--primary", 4.5),
    ("--on-primary", "--primary-hover", 4.5),
    ("--on-ink", "--ink", 4.5),
    ("--on-danger", "--danger", 4.5),
    ("--on-danger", "--danger-hover", 4.5),
    ("--danger", "--surface", 4.5),
    ("--danger", "--bg", 4.5),
    ("--ok-text", "--ok-soft", 4.5),
    ("--warn-text", "--warn-soft", 4.5),
    ("--danger-text", "--danger-soft", 4.5),
    ("--info-text", "--info-soft", 4.5),
    ("--accent-text", "--accent-soft", 4.5),
    ("--ok-text", "--surface", 4.5),
    ("--nav-text", "--nav", 4.5),
    ("--nav-on-text", "--nav-on", 4.5),
    ("--code-text", "--code", 4.5),
    ("--code-dim", "--code", 4.5),
    ("--nav-mark", "--nav-on", 3.0),
    ("--nav-mark", "--nav", 3.0),
    ("--line-strong", "--surface", 3.0),
    ("--line-strong", "--bg", 3.0),
    ("--focus", "--bg", 3.0),
    ("--focus", "--surface", 3.0),
    ("--focus", "--raised", 3.0),
    ("--ring-on", "--ring-off", 3.0),
    ("--ring-on", "--surface", 3.0),
];

/// What the branding page shows about one of the colours.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Finding {
    Fine(f64),
    /// Works after a change of tone; the tone in use.
    Changed(Rgb),
    Refused,
}

pub fn check(c: &BrandColours) -> [(L, Finding); 3] {
    let refused = |l| (l, Finding::Refused);
    let accent = match Rgb::parse(&c.accent) {
        Some(a) => (
            k!(brand_accent),
            Finding::Fine(
                [Rgb::parse(&c.ink).unwrap_or(BLACK), WHITE, BLACK]
                    .map(|x| contrast(x, a))
                    .into_iter()
                    .fold(0.0, f64::max),
            ),
        ),
        None => refused(k!(brand_accent)),
    };
    let ink = match Rgb::parse(&c.ink).map(|i| {
        LIGHT
            .iter()
            .map(|(_, g)| contrast(i, *g))
            .fold(f64::MAX, f64::min)
    }) {
        // The colour is both the text and the ground under white text, so it has to be dark.
        Some(r) if r >= 7.0 => (k!(brand_ink), Finding::Fine(r)),
        _ => refused(k!(brand_ink)),
    };
    let action = match (Rgb::parse(&c.action), derive(c, false)) {
        (Some(a), Some(d)) => match d.iter().find(|(n, _)| *n == "--link") {
            Some((_, l)) if *l != a => (k!(brand_action), Finding::Changed(*l)),
            _ => (k!(brand_action), Finding::Fine(contrast(a, LIGHT[2].1))),
        },
        (Some(a), None) => (k!(brand_action), Finding::Fine(contrast(a, WHITE))),
        _ => refused(k!(brand_action)),
    };
    [accent, ink, action]
}

pub fn usable(c: &BrandColours) -> bool {
    check(c).iter().all(|(_, f)| *f != Finding::Refused)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn colours(accent: &str, ink: &str, action: &str) -> BrandColours {
        BrandColours {
            accent: accent.into(),
            ink: ink.into(),
            action: action.into(),
        }
    }

    #[test]
    fn contrast_of_known_pairs() {
        assert!((contrast(WHITE, BLACK) - 21.0).abs() < 0.01);
        assert!((contrast(Rgb(0x76, 0x76, 0x76), WHITE) - 4.54).abs() < 0.01);
    }

    #[test]
    fn only_plain_hex_is_a_colour() {
        for bad in [
            "",
            "red",
            "#fff",
            "#12345g",
            "#1234567",
            "url(x)",
            "#+12345",
            "#12345é",
            "#ff00aa;x",
        ] {
            assert_eq!(Rgb::parse(bad), None, "{bad}");
        }
        assert_eq!(
            Rgb::parse("#FDB913").map(Rgb::hex).as_deref(),
            Some("#fdb913")
        );
    }

    /// The whole class: any accent and any action colour, with any ink that is accepted, gives readable text.
    #[test]
    fn every_accepted_palette_is_readable() {
        let steps = [0u8, 64, 128, 192, 255];
        let all: Vec<String> = (0..125)
            .map(|i| Rgb(steps[i / 25], steps[i / 5 % 5], steps[i % 5]).hex())
            .collect();
        let mut accepted = 0;
        for (i, accent) in all.iter().enumerate() {
            for ink in &all {
                let c = colours(accent, ink, &all[(i * 7 + 3) % all.len()]);
                if !usable(&c) {
                    continue;
                }
                accepted += 1;
                for (dark, grounds) in [(false, &LIGHT), (true, &DARK)] {
                    let made = derive(&c, dark).unwrap_or_default();
                    let get = |n: &str| {
                        made.iter()
                            .chain(grounds.iter())
                            .find(|(x, _)| *x == n)
                            .map(|(_, v)| *v)
                    };
                    for (fg, bg, min) in PAIRS {
                        if let (Some(f), Some(b)) = (get(fg), get(bg)) {
                            assert!(
                                contrast(f, b) >= *min,
                                "{fg} on {bg}: {:.2} with {c:?} dark {dark}",
                                contrast(f, b)
                            );
                        }
                    }
                }
            }
        }
        assert!(accepted > 1000, "{accepted}");
    }

    #[test]
    fn a_light_ink_is_refused() {
        assert!(!usable(&colours("#fdb913", "#fdb913", "#0082c4")));
        assert!(!usable(&colours("nonsense", "#152b39", "#0082c4")));
        assert!(usable(&sv_types::Brand::default().colours));
    }
}
