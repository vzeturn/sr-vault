//! What the browser tests ask the page: its measurements, and the few steps of a person. Part of the made-up API only.
use js_sys::{Function, Reflect};
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
use web_sys::{
    CssStyleDeclaration, Document, DomRect, Element, Event, EventInit, HtmlElement,
    HtmlInputElement, HtmlSelectElement, HtmlTextAreaElement, Window,
};

/// Puts `probe(what, a, b)` into the page.
pub fn open() {
    let probe = Closure::<dyn FnMut(String, String, String) -> String>::new(
        |what: String, a: String, b: String| {
            web_sys::window()
                .and_then(|w| Some((w.document()?, w)))
                .and_then(|(d, w)| answer(&w, &d, &what, &a, &b))
                .unwrap_or_default()
        },
    );
    if let Some(w) = web_sys::window()
        && Reflect::set(&w, &"probe".into(), probe.as_ref()).is_ok()
    {
        probe.forget();
    }
}

/// None and an empty text both mean "not there".
fn answer(w: &Window, d: &Document, what: &str, a: &str, b: &str) -> Option<String> {
    match what {
        "measure" => Some(Look::new(w.clone(), d)?.measure().join("\n")),
        "text" => d.body().map(|b| b.inner_text()),
        "count" => Some(all(&d.body()?.into(), a).len().to_string()),
        "texts" => {
            let found = all(&d.body()?.into(), a);
            let whole = |e: &Element| {
                let text = e.unchecked_ref::<HtmlElement>().inner_text();
                text.split_whitespace().collect::<Vec<_>>().join(" ")
            };
            Some(found.iter().map(whole).collect::<Vec<_>>().join("\n"))
        }
        "sent" => Some(super::sent(a)),
        "later" => {
            super::later(a.parse().ok()?);
            Some("done".into())
        }
        "able" => {
            let off = button(d, a, b)?.has_attribute("disabled");
            Some(if off { "no" } else { "yes" }.into())
        }
        "press" => {
            let found = button(d, a, b)?;
            if found.has_attribute("disabled") {
                return Some("disabled".into());
            }
            found.unchecked_ref::<HtmlElement>().click();
            Some("done".into())
        }
        "value" => {
            let e = d.get_element_by_id(a)?;
            if let Some(s) = e.dyn_ref::<HtmlSelectElement>() {
                return Some(s.value());
            }
            Some(match e.dyn_ref::<HtmlTextAreaElement>() {
                Some(t) => t.value(),
                None => e.dyn_ref::<HtmlInputElement>()?.value(),
            })
        }
        "fill" => {
            let e = d.get_element_by_id(a)?;
            if let Some(i) = e.dyn_ref::<HtmlInputElement>() {
                i.set_value(b);
            } else if let Some(t) = e.dyn_ref::<HtmlTextAreaElement>() {
                t.set_value(b);
            } else {
                e.dyn_ref::<HtmlSelectElement>()?.set_value(b);
            }
            let how = EventInit::new();
            how.set_bubbles(true);
            for name in ["input", "change"] {
                e.dispatch_event(&Event::new_with_event_init_dict(name, &how).ok()?)
                    .ok()?;
            }
            Some("done".into())
        }
        _ => None,
    }
}

/// The last button or link with this name in the window on top. With a line: only in a row of a list that holds all its
/// texts, separated by "|".
fn button(d: &Document, name: &str, line: &str) -> Option<Element> {
    let places = if line.is_empty() {
        vec![root(d)?]
    } else {
        let has_all = |e: &Element| {
            let text = e.unchecked_ref::<HtmlElement>().inner_text();
            line.split('|').all(|l| text.contains(l))
        };
        let mut rows = all(&root(d)?, "li, tr, form, section");
        rows.retain(has_all);
        rows
    };
    places.iter().rev().find_map(|place| {
        all(place, "button, a, summary, label")
            .into_iter()
            .rfind(|e| {
                shown(e)
                    && (say(e) == name || e.get_attribute("aria-label").as_deref() == Some(name))
            })
    })
}

/// The dialog on top, or the whole page.
fn root(d: &Document) -> Option<Element> {
    all(&d.body()?.into(), "dialog[open]")
        .pop()
        .or_else(|| d.body().map(Into::into))
}
fn all(from: &Element, selector: &str) -> Vec<Element> {
    let Ok(list) = from.query_selector_all(selector) else {
        return vec![];
    };
    (0..list.length())
        .filter_map(|i| list.item(i)?.dyn_into().ok())
        .collect()
}
fn say(e: &Element) -> String {
    short(&e.unchecked_ref::<HtmlElement>().inner_text())
}
fn short(text: &str) -> String {
    let words: Vec<_> = text.split_whitespace().collect();
    words.join(" ").chars().take(60).collect()
}
fn shown(e: &Element) -> bool {
    let how = js_sys::Object::new();
    for k in ["visibilityProperty", "opacityProperty"] {
        if Reflect::set(&how, &k.into(), &JsValue::TRUE).is_err() {
            return false;
        }
    }
    Reflect::get(e, &"checkVisibility".into())
        .ok()
        .and_then(|f| f.dyn_into::<Function>().ok())
        .and_then(|f| f.call1(e, &how).ok())
        .is_some_and(|v| v.is_truthy())
}
fn matches(e: &Element, selector: &str) -> bool {
    matches!(e.closest(selector), Ok(Some(_)))
}

#[derive(Clone, Copy)]
struct Area {
    left: f64,
    right: f64,
    top: f64,
    bottom: f64,
}
impl From<DomRect> for Area {
    fn from(r: DomRect) -> Self {
        Self {
            left: r.left(),
            right: r.right(),
            top: r.top(),
            bottom: r.bottom(),
        }
    }
}
impl Area {
    fn of(e: &Element) -> Self {
        e.get_bounding_client_rect().into()
    }
    /// Two boxes that touch by rounding, or line boxes whose empty edges meet, do not count.
    fn meets(&self, o: &Self) -> bool {
        self.right.min(o.right) - self.left.max(o.left) > 2.0
            && self.bottom.min(o.bottom) - self.top.max(o.top) > 5.0
    }
}

/// One line of text as it is seen.
struct Line {
    text: String,
    area: Area,
    of: Element,
    layer: Option<Element>,
}

struct Look {
    w: Window,
    d: Document,
    root: Element,
    out: Vec<String>,
}
impl Look {
    fn new(w: Window, d: &Document) -> Option<Self> {
        Some(Self {
            w,
            d: d.clone(),
            root: root(d)?,
            out: vec![],
        })
    }
    fn found(&mut self, what: String) {
        if !self.out.contains(&what) {
            self.out.push(what);
        }
    }
    fn style(&self, e: &Element) -> Option<CssStyleDeclaration> {
        self.w.get_computed_style(e).ok().flatten()
    }
    fn is(&self, e: &Element, name: &str) -> String {
        self.style(e)
            .and_then(|s| s.get_property_value(name).ok())
            .unwrap_or_default()
    }
    fn px(&self, e: &Element, name: &str) -> f64 {
        self.is(e, name)
            .trim_end_matches("px")
            .parse()
            .unwrap_or(0.0)
    }
    fn width(&self) -> f64 {
        self.w
            .inner_width()
            .ok()
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0)
    }
    /// A bar that stays while the page moves below it covers text on purpose: only one layer is compared.
    fn layer(&self, e: &Element) -> Option<Element> {
        let mut at = Some(e.clone());
        while let Some(a) = at {
            if ["fixed", "sticky"].contains(&self.is(&a, "position").as_str()) {
                return Some(a);
            }
            at = a.parent_element();
        }
        None
    }

    fn measure(mut self) -> Vec<String> {
        if let Some(page) = self.d.document_element() {
            let (is, may) = (page.scroll_width(), page.client_width());
            if is > may {
                self.found(format!("the page scrolls sideways: {is} in {may}"));
            }
        }
        let lines = self.lines();
        self.overlaps(&lines);
        let icons: Vec<_> = all(&self.root, "svg.icon, svg.ring")
            .into_iter()
            // The ring of the shares goes around its number.
            .filter(|i| shown(i) && !matches(i, ".share-ring"))
            .map(|i| (Area::of(&i), self.layer(&i)))
            .collect();
        for (area, layer) in &icons {
            for l in &lines {
                if area.meets(&l.area) && *layer == l.layer {
                    self.found(format!("icon over text: \"{}\"", l.text));
                }
            }
        }
        self.fields(&icons);
        self.grids();
        self.boxes();
        self.out
    }

    fn lines(&mut self) -> Vec<Line> {
        const SHOW_TEXT: u32 = 4;
        let mut lines = vec![];
        let Ok(walk) = self
            .d
            .create_tree_walker_with_what_to_show(&self.root, SHOW_TEXT)
        else {
            self.found("the texts could not be read".into());
            return lines;
        };
        while let Ok(Some(node)) = walk.next_node() {
            let text = short(&node.text_content().unwrap_or_default());
            let Some(of) = node.parent_element() else {
                continue;
            };
            // Clipped away: a name for the screen reader only.
            if text.is_empty()
                || !shown(&of)
                || matches(&of, ".sr-only, .skip, option, noscript")
                || self.is(&of, "clip-path") == "inset(50%)"
            {
                continue;
            }
            let Ok(range) = self.d.create_range() else {
                continue;
            };
            let Some(list) = range
                .select_node_contents(&node)
                .ok()
                .and_then(|()| range.get_client_rects())
            else {
                continue;
            };
            let layer = self.layer(&of);
            for area in (0..list.length())
                .filter_map(|i| list.item(i))
                .map(Area::from)
            {
                if area.right - area.left < 1.0 || area.bottom - area.top < 1.0 {
                    continue;
                }
                if self.in_sight(&of, &area, &text) {
                    lines.push(Line {
                        text: text.clone(),
                        area,
                        of: of.clone(),
                        layer: layer.clone(),
                    });
                }
            }
        }
        lines
    }

    /// False for what was moved out of a box that scrolls. Text that a box cuts off without scrolling is a finding.
    fn in_sight(&mut self, of: &Element, area: &Area, text: &str) -> bool {
        let mut at = Some(of.clone());
        while let Some(a) = at {
            let place = Area::of(&a);
            let cuts = |way: String| way == "hidden" || way == "clip";
            let (x, y) = (self.is(&a, "overflow-x"), self.is(&a, "overflow-y"));
            if x != "visible" && (area.right > place.right + 1.0 || area.left < place.left - 1.0) {
                if cuts(x) {
                    self.found(format!("cut off: \"{text}\""));
                }
                return false;
            }
            if y != "visible" && (area.bottom > place.bottom + 4.0 || area.top < place.top - 4.0) {
                if cuts(y) {
                    self.found(format!("cut off below: \"{text}\""));
                }
                return false;
            }
            at = a.parent_element().filter(|p| p.tag_name() != "HTML");
        }
        if area.right > self.width() + 1.0 || area.left < -1.0 {
            self.found(format!("outside the window: \"{text}\""));
        }
        true
    }

    fn overlaps(&mut self, lines: &[Line]) {
        for (i, a) in lines.iter().enumerate() {
            for b in &lines[i + 1..] {
                if a.of != b.of && a.area.meets(&b.area) && a.layer == b.layer {
                    self.found(format!("text over text: \"{}\" / \"{}\"", a.text, b.text));
                }
            }
        }
    }

    /// What is typed is no text in the page: its place is the field without its padding.
    fn fields(&mut self, icons: &[(Area, Option<Element>)]) {
        const FIELDS: &str =
            "input:not([type=checkbox], [type=radio], [type=file], [type=color]), select, textarea";
        for f in all(&self.root, FIELDS).iter().filter(|f| shown(f)) {
            let weight = self.is(f, "font-weight");
            if weight != "400" {
                self.found(format!("field in weight {weight}: {}", f.id()));
            }
            let mut room = Area::of(f);
            room.left += self.px(f, "padding-left");
            room.right -= self.px(f, "padding-right");
            if icons.iter().any(|(i, _)| room.meets(i)) {
                self.found(format!("icon over what is typed: {}", f.id()));
            }
            // What is longer than a wide field moves inside of it.
            let narrow = f.tag_name() == "INPUT" && f.client_width() < 300;
            if narrow && f.scroll_width() > f.client_width() + 1 {
                self.found(format!("field too narrow for its text: {}", f.id()));
            }
        }
    }

    /// Figures stand in a grid with lines: a row that ends early leaves an empty cell.
    fn grids(&mut self) {
        for grid in all(&self.root, ".figures").iter().filter(|g| shown(g)) {
            let edge = Area::of(grid).right - self.px(grid, "padding-right");
            let cells = all(grid, ":scope > *");
            for (i, c) in cells.iter().enumerate() {
                if say(c).is_empty() {
                    self.found("figure without content".into());
                }
                let (here, next) = (Area::of(c), cells.get(i + 1).map(Area::of));
                let last = next.is_none_or(|n| n.top > here.top + 2.0);
                if last && here.right < edge - 2.0 {
                    self.found(format!("empty cell after \"{}\"", say(c)));
                }
            }
        }
    }

    fn boxes(&mut self) {
        for e in all(&self.root, "*").iter().filter(|e| shown(e)) {
            let way = self.is(e, "overflow-x");
            if ["auto", "scroll"].contains(&way.as_str())
                && !matches(e, "pre, textarea")
                && e.scroll_width() > e.client_width() + 1
            {
                self.found(format!(
                    "scrolls sideways: {}.{} {} in {}",
                    e.tag_name(),
                    e.class_name(),
                    e.scroll_width(),
                    e.client_width()
                ));
            }
        }
        for e in all(&self.root, "button, a, input, select, textarea, summary") {
            let kind = e.get_attribute("type").unwrap_or_default();
            let a = Area::of(&e);
            let (wide, high) = (a.right - a.left, a.bottom - a.top);
            if (wide < 23.5 || high < 23.5)
                && shown(&e)
                && self.is(&e, "display") != "inline"
                && !["checkbox", "radio"].contains(&kind.as_str())
                && !matches(&e, ".skip, .sr-only")
            {
                self.found(format!(
                    "small target {wide:.0}x{high:.0}: {}{}",
                    say(&e),
                    e.id()
                ));
            }
        }
    }
}
