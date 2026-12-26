//! Names, colours, logos and fonts of the organisation. The page shows them before the unseal too, so a copy lies in a
//! plain file; the original is in the vault, where a backup takes it along.
use crate::error::Fail;
use crate::routes::settings::CHANGE;
use crate::settings;
use crate::state::App;
use crate::tls::write_private;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};
use sv_core::{AuditEvent, Context, KvOp, SecretBytes};
use sv_types::{Brand, BrandAsset, BrandColours, BrandFonts, BrandInput, Outcome};

const NAME: &str = "brand";
/// Files of the brand, one record per slot.
pub(crate) const COLLECTION: &str = "brand";
pub const MAX_FILE: u64 = 1_000_000;
const ALL: [(BrandAsset, &str); 6] = [
    (BrandAsset::LogoLight, "logo-light.svg"),
    (BrandAsset::LogoDark, "logo-dark.svg"),
    (BrandAsset::Favicon, "favicon"),
    (BrandAsset::FontHeadline, "fonts/headline.woff2"),
    (BrandAsset::FontSubhead, "fonts/subhead.woff2"),
    (BrandAsset::FontBody, "fonts/body.woff2"),
];

/// The name under which a file is served and stored.
#[must_use]
pub fn file_name(slot: &BrandAsset) -> &'static str {
    ALL.iter().find(|(s, _)| s == slot).map_or("", |(_, n)| n)
}

#[derive(Debug, Default, Clone)]
pub struct Look {
    pub brand: Brand,
    files: BTreeMap<String, Bytes>,
}

/// The copy on the disk.
#[derive(Serialize, Deserialize)]
struct Copy {
    brand: Brand,
    files: BTreeMap<String, String>,
}

impl Look {
    fn flags(&mut self) {
        let has = |slot| self.files.contains_key(file_name(&slot));
        let fonts = BrandFonts {
            headline: has(BrandAsset::FontHeadline),
            subhead: has(BrandAsset::FontSubhead),
            body: has(BrandAsset::FontBody),
        };
        let logos = (has(BrandAsset::LogoLight), has(BrandAsset::LogoDark));
        let icon = has(BrandAsset::Favicon);
        let b = &mut self.brand;
        (b.has_logo_light, b.has_logo_dark) = logos;
        (b.has_favicon, b.fonts) = (icon, fonts);
    }
    /// The file and its type. Only names of the list exist: there is no path to walk out of.
    #[must_use]
    pub fn file(&self, name: &str) -> Option<(Bytes, &'static str)> {
        let data = self.files.get(name)?;
        let kind = if name.ends_with(".woff2") {
            "font/woff2"
        } else if data.starts_with(PNG) {
            "image/png"
        } else if data.starts_with(ICO) {
            "image/x-icon"
        } else {
            "image/svg+xml"
        };
        Some((data.clone(), kind))
    }
}

#[derive(Default)]
pub struct Shown(RwLock<Arc<Look>>);
impl Shown {
    #[must_use]
    pub fn get(&self) -> Arc<Look> {
        Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner))
    }
    fn set(&self, look: Look) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(look);
    }
}

fn copy_of(app: &App) -> PathBuf {
    app.config.data_dir.join("brand.json")
}

/// At the start, before anybody unseals. The copy is checked like an upload: whoever can write files of the server
/// must not get script into the page this way.
pub fn load(app: &App) {
    let Ok(text) = std::fs::read(copy_of(app)) else {
        return; // none yet
    };
    let read = || {
        let copy: Copy = serde_json::from_slice(&text).ok()?;
        let mut look = Look {
            brand: copy.brand,
            files: BTreeMap::new(),
        };
        check_colours(&look.brand.colours).ok()?;
        for (slot, name) in &ALL {
            if let Some(data) = copy.files.get(*name) {
                let data = STANDARD.decode(data).ok()?;
                check_file(slot, &data).ok()?;
                look.files.insert((*name).to_owned(), data.into());
            }
        }
        look.flags();
        Some(look)
    };
    match read() {
        Some(look) => app.look.set(look),
        None => tracing::warn!("the copy of the brand cannot be used; the neutral look is shown"),
    }
}

/// After the unseal: the vault knows better than the copy, above all after a restore.
pub fn sync(app: &App) {
    let read = || -> Result<Look, Fail> {
        let brand = settings::get(&app.vault, NAME)?.unwrap_or_default();
        let mut look = Look {
            brand,
            files: BTreeMap::new(),
        };
        for item in app.vault.kv_list(COLLECTION, None, ALL.len())? {
            let data = Bytes::copy_from_slice(item.value.expose());
            look.files.insert(item.key, data);
        }
        look.flags();
        Ok(look)
    };
    match read() {
        Ok(look) => keep(app, look),
        Err(f) => tracing::error!(code = f.code, "the brand cannot be read"),
    }
}

fn keep(app: &App, look: Look) {
    let copy = Copy {
        brand: look.brand.clone(),
        files: look
            .files
            .iter()
            .map(|(k, v)| (k.clone(), STANDARD.encode(v)))
            .collect(),
    };
    app.look.set(look);
    let text = serde_json::to_vec(&copy).unwrap_or_default();
    let path = copy_of(app);
    if std::fs::read(&path).is_ok_and(|old| old == text) {
        return;
    }
    if let Err(e) = write_private(&path, &text) {
        tracing::warn!(kind = %e.kind(), "the copy of the brand cannot be written; a sealed vault shows the old look");
    }
}

fn save(
    app: &App,
    ctx: &Context,
    mut look: Look,
    mut ops: Vec<KvOp>,
    change: &str,
) -> Result<Brand, Fail> {
    look.flags();
    look.brand.revision += 1;
    ops.push(settings::op(NAME, &look.brand)?);
    let event = AuditEvent::new(CHANGE, Outcome::Success)
        .target(NAME, None)
        .detail("changed", change);
    app.vault.kv_write(ctx, ops, vec![event])?;
    let brand = look.brand.clone();
    keep(app, look);
    Ok(brand)
}

pub fn change(app: &App, ctx: &Context, input: BrandInput) -> Result<Brand, Fail> {
    let text = |t: &str, max: usize| {
        let t = t.trim().to_owned();
        let good = t.chars().count() <= max && !t.chars().any(char::is_control);
        good.then_some(t).ok_or_else(Fail::invalid)
    };
    let name = text(&input.product_name, 60)?;
    if name.is_empty() {
        return Err(Fail::invalid_because("The product needs a name."));
    }
    check_colours(&input.colours)?;
    let organisation = text(&input.organisation, 80)?;
    let _one = app.changes();
    let mut look = (*app.look.get()).clone();
    look.brand.product_name = name;
    look.brand.organisation = organisation;
    look.brand.colours = input.colours;
    save(app, ctx, look, Vec::new(), "names and colours")
}

/// Back to the neutral look. The revision goes on, so that browsers do not keep an old file.
pub fn reset(app: &App, ctx: &Context) -> Result<Brand, Fail> {
    let _one = app.changes();
    let old = app.look.get();
    let mut look = Look::default();
    look.brand.revision = old.brand.revision;
    let ops = ALL.iter().map(|(_, name)| delete(name)).collect();
    save(app, ctx, look, ops, "reset")
}

/// None removes the file.
pub fn asset(
    app: &App,
    ctx: &Context,
    slot: &BrandAsset,
    data: Option<Vec<u8>>,
) -> Result<Brand, Fail> {
    if let Some(d) = &data {
        check_file(slot, d)?;
    }
    let name = file_name(slot);
    let _one = app.changes();
    let mut look = (*app.look.get()).clone();
    let op = match data {
        None => {
            look.files.remove(name);
            delete(name)
        }
        Some(d) => {
            look.files
                .insert(name.to_owned(), Bytes::copy_from_slice(&d));
            KvOp::Put {
                collection: COLLECTION.into(),
                key: name.into(),
                value: SecretBytes::new(d),
                expires_at: None,
                expected: None,
            }
        }
    };
    save(app, ctx, look, vec![op], name)
}

fn delete(name: &str) -> KvOp {
    KvOp::Delete {
        collection: COLLECTION.into(),
        key: name.into(),
        expected: None,
    }
}

fn check_colours(c: &BrandColours) -> Result<(), Fail> {
    let good = |t: &String| {
        t.len() == 7 && t.starts_with('#') && t[1..].bytes().all(|b| b.is_ascii_hexdigit())
    };
    if [&c.accent, &c.ink, &c.action].into_iter().all(good) {
        return Ok(());
    }
    Err(Fail::invalid_because("A colour is written as #rrggbb."))
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
const ICO: &[u8] = &[0, 0, 1, 0];

fn check_file(slot: &BrandAsset, data: &[u8]) -> Result<(), Fail> {
    if data.len() as u64 > MAX_FILE {
        return Err(Fail::too_large());
    }
    match slot {
        BrandAsset::FontHeadline | BrandAsset::FontSubhead | BrandAsset::FontBody => data
            .starts_with(b"wOF2")
            .then_some(())
            .ok_or(Fail::invalid_because("A font must be a WOFF2 file.")),
        BrandAsset::Favicon if data.starts_with(PNG) || data.starts_with(ICO) => Ok(()),
        _ => safe_svg(data).ok_or(Fail::invalid_because(
            "The picture must be a plain SVG: no script, no links to other places, no embedded pages. \
             In a drawing program choose \"plain SVG\".",
        )),
    }
}

/// Shapes, text, colours and gradients. Everything that is not on the list is refused, not removed.
const ELEMENTS: [&str; 27] = [
    "svg",
    "g",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "text",
    "tspan",
    "defs",
    "linearGradient",
    "radialGradient",
    "stop",
    "clipPath",
    "mask",
    "pattern",
    "symbol",
    "use",
    "title",
    "desc",
    "style",
    "marker",
    "filter",
    "feGaussianBlur",
    "feOffset",
];

fn safe_svg(data: &[u8]) -> Option<()> {
    let text = std::str::from_utf8(data).ok()?;
    let mut r = Reader::from_str(text);
    r.config_mut().check_end_names = true;
    let (mut depth, mut roots, mut in_style) = (0_u32, 0, false);
    loop {
        match r.read_event().ok()? {
            Event::Start(_) | Event::Empty(_) if in_style => return None,
            Event::Start(e) => {
                if depth == 0 {
                    roots += 1;
                }
                depth += 1;
                in_style = element(&e, depth == 1)?;
            }
            Event::Empty(e) => {
                if depth == 0 {
                    roots += 1;
                }
                element(&e, depth == 0)?;
            }
            Event::End(_) => {
                depth = depth.checked_sub(1)?;
                in_style = false;
            }
            Event::Text(t) => {
                let t: &str = &t;
                if in_style {
                    harmless(t)?;
                } else if depth == 0 && !t.trim().is_empty() {
                    return None;
                }
            }
            Event::CData(t) => harmless(&t)?,
            // "&lt;" and its like in a text. In a style they could hide a word.
            Event::GeneralRef(_) if !in_style && depth > 0 => {}
            Event::Comment(_) | Event::Decl(_) => {}
            Event::Eof => return (depth == 0 && roots == 1).then_some(()),
            // A document type can define entities; an instruction can name a style sheet.
            Event::DocType(_) | Event::PI(_) | Event::GeneralRef(_) => return None,
        }
    }
}

/// Some(true) for a style element.
fn element(e: &BytesStart<'_>, first: bool) -> Option<bool> {
    let name = e.name();
    let name: &str = name.as_ref();
    if !ELEMENTS.contains(&name) || first && name != "svg" {
        return None;
    }
    for a in e.attributes() {
        let a = a.ok()?;
        let key = a.key.as_ref().to_lowercase();
        let value = a.normalized_value(XmlVersion::Implicit1_0).ok()?;
        if key == "xmlns" || key.starts_with("xmlns:") {
            continue;
        }
        if key.starts_with("on") || key.rsplit(':').next()?.starts_with("on") {
            return None;
        }
        if key.rsplit(':').next()? == "href" && !value.trim().starts_with('#') {
            return None;
        }
        if key != "d" && key != "points" {
            harmless(&value)?;
        }
    }
    Some(name == "style")
}

/// No address except one inside the picture, and nothing that hides one.
fn harmless(text: &str) -> Option<()> {
    let text: String = text.to_lowercase().split_whitespace().collect();
    let bad = [
        "\\",
        "@import",
        "javascript:",
        "data:",
        "expression(",
        "-moz-binding",
    ];
    if bad.iter().any(|b| text.contains(b)) {
        return None;
    }
    let inside = |rest: &str| rest.trim_start_matches(['"', '\'']).starts_with('#');
    text.split("url(").skip(1).all(inside).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_logo_is_taken() {
        for good in [
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 9 9"><path d="M0 0h9v9z" fill="#fdb913"/></svg>"##,
            r##"<?xml version="1.0"?><!-- made here --><svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><defs><linearGradient id="a"><stop offset="0"/></linearGradient></defs><style>.x{fill:url(#a)}</style><use xlink:href="#a"/><text>A &amp; B</text></svg>"##,
        ] {
            assert!(safe_svg(good.as_bytes()).is_some(), "{good}");
        }
    }

    #[test]
    fn a_logo_that_does_something_is_refused() {
        for bad in [
            "",
            "<html/>",
            "<g><svg/></g>",
            "<svg/><svg/>",
            "<svg>",
            "<svg></g>",
            "<svg><script>1</script></svg>",
            "<svg><SCRIPT>1</SCRIPT></svg>",
            "<svg><x:script xmlns:x='http://www.w3.org/2000/svg'>1</x:script></svg>",
            "<svg onload='x()'/>",
            "<svg><g OnClick='x()'/></svg>",
            "<svg><foreignObject><iframe/></foreignObject></svg>",
            "<svg><image href='https://other.example/x.png'/></svg>",
            "<svg><use href='https://other.example/x.svg#a'/></svg>",
            "<svg><use href='&#104;ttps://other.example/#a'/></svg>",
            "<svg><use xlink:href='data:image/svg+xml;base64,AA=='/></svg>",
            "<svg><a href='javascript:x()'/></svg>",
            "<svg><set attributeName='href' to='javascript:x()'/></svg>",
            "<svg><style>@import 'https://other.example'</style></svg>",
            "<svg><style>.a{fill:url(https://other.example)}</style></svg>",
            "<svg><style>.a{fill:u&#114;l(https://other.example)}</style></svg>",
            "<svg><style><![CDATA[.a{fill:url( 'https://other.example')}]]></style></svg>",
            "<svg><style>.a{fill:\\75rl(https://other.example)}</style></svg>",
            "<svg><style><g></g>.a{fill:url(https://other.example)}</style></svg>",
            "<svg><rect fill='url(//other.example/#a)'/></svg>",
            "<!DOCTYPE svg [<!ENTITY a SYSTEM 'file:///etc/passwd'>]><svg><text>&a;</text></svg>",
            "<?xml-stylesheet href='https://other.example/x.css'?><svg/>",
        ] {
            assert!(safe_svg(bad.as_bytes()).is_none(), "{bad}");
        }
        assert!(safe_svg(&[0xff, 0xfe]).is_none());
    }

    #[test]
    fn every_slot_takes_its_own_kind_only() {
        let svg = b"<svg/>".as_slice();
        for (slot, data, good) in [
            (BrandAsset::Favicon, ICO, true),
            (BrandAsset::Favicon, PNG, true),
            (BrandAsset::Favicon, svg, true),
            (BrandAsset::Favicon, b"<html/>", false),
            (BrandAsset::LogoLight, svg, true),
            (BrandAsset::LogoLight, PNG, false),
            (BrandAsset::FontBody, b"wOF2....", true),
            (BrandAsset::FontBody, b"OTTO....", false),
        ] {
            assert_eq!(check_file(&slot, data).is_ok(), good, "{slot:?}");
        }
    }
}
