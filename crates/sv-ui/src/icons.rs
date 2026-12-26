//! Line icons, 24 by 24, drawn for this app. All are decoration: the text next to them carries the meaning.
use leptos::prelude::*;

macro_rules! icons { ($($n:ident: $d:literal;)*) => {
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Icon { $($n),* }
    impl Icon { fn path(self) -> &'static str { match self { $(Icon::$n => $d),* } } }
}; }

icons! {
    Home: "M4 11l8-7 8 7v9h-5v-6H9v6H4z";
    Key: "M14.5 9.5a4 4 0 1 0-3.6 4L13 15.5h2.5V18H18v2.5h3V17l-6.6-6.5M9 9.5h.01";
    Check: "M5 12.5l4.5 4.5L19 7.5";
    Server: "M4 5h16v6H4zM4 13h16v6H4zM7.5 8h.01M7.5 16h.01M12 8h5M12 16h5";
    Rotate: "M20 11a8 8 0 0 0-14.3-4L4 9M4 4v5h5M4 13a8 8 0 0 0 14.3 4L20 15M20 20v-5h-5";
    List: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01";
    People: "M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7M2.5 20a6.5 6.5 0 0 1 13 0M16 4.5a3.5 3.5 0 0 1 0 6.5M18 14.5a6.5 6.5 0 0 1 3.5 5.5";
    Sliders: "M4 7h9M17 7h3M4 17h3M11 17h9M15 4.5v5M9 14.5v5";
    Disk: "M4 7c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 7v10c0 1.7 3.6 3 8 3s8-1.3 8-3V7M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3";
    Search: "M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13M15.5 15.5L20 20";
    Folder: "M3 6h6l2 2.5h10V19H3z";
    Eye: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6";
    EyeOff: "M4 4l16 16M9.5 5.9A9 9 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a17 17 0 0 1-3 3.6M6.3 7.6A16 16 0 0 0 2.5 12S6 18.5 12 18.5c1.500 0 2.800-.4 4-1M10 10a3 3 0 0 0 4 4";
    Copy: "M9 9h11v11H9zM5 15H4V4h11v1";
    Plus: "M12 5v14M5 12h14";
    Close: "M6 6l12 12M18 6L6 18";
    Alert: "M12 4L2.500 20h19zM12 10v4.500M12 17.200h.01";
    Info: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18M12 11v5.500M12 7.700h.01";
    Lock: "M6 11h12v9H6zM8.500 11V8a3.500 3.500 0 0 1 7 0v3M12 14.500v2.500";
    Out: "M10 4H4v16h6M9 12h11M16 8l4 4-4 4";
    Menu: "M4 6h16M4 12h16M4 18h16";
    Sun: "M12 16.500a4.500 4.500 0 1 0 0-9 4.500 4.500 0 0 0 0 9M12 2.500v2M12 19.500v2M2.500 12h2M19.500 12h2M5.300 5.300l1.400 1.400M17.300 17.300l1.400 1.400M5.300 18.700l1.400-1.400M17.300 6.700l1.400-1.400";
    Download: "M12 4v11M7.500 11l4.500 4.500 4.500-4.500M4 20h16";
    Edit: "M4 20l1-4.500L16 4.500l3.500 3.500L8.500 19z";
    Trash: "M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13";
    Clock: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18M12 7v5.500l3.500 2";
    Arrow: "M5 12h14M13 6l6 6-6 6";
    Pulse: "M3 12h4l2.500-6 4 12 2.500-6h5";
    Question: "M9 9.500a3 3 0 1 1 4 2.800c-.7.300-1 .8-1 1.700v.5M12 17.500h.01";
    Minus: "M6 12h12";
}

pub fn icon(i: Icon) -> impl IntoView {
    view! {
        <svg class="icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor"
            stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
            <path d=i.path() />
        </svg>
    }
}

/// The mark of the product: a ring cut into as many parts as there are key shares, with the needed ones filled.
/// The same ring shows the shares at unseal and the time left while a value is on the page.
pub fn ring(parts: u32, filled: u32, class: &'static str) -> impl IntoView {
    let parts = parts.clamp(1, 16);
    let gap = if parts == 1 { 0.0 } else { 0.16 };
    let step = std::f64::consts::TAU / f64::from(parts);
    let arcs = (0..parts)
        .map(|i| {
            let from = f64::from(i) * step - std::f64::consts::FRAC_PI_2 + gap / 2.0;
            let to = from + step - gap;
            let at = |a: f64| (24.0 + 19.0 * a.cos(), 24.0 + 19.0 * a.sin());
            let ((x1, y1), (x2, y2)) = (at(from), at(to - if parts == 1 { 0.001 } else { 0.0 }));
            let large = u8::from(to - from > std::f64::consts::PI);
            let d = format!("M{x1:.2} {y1:.2}A19 19 0 {large} 1 {x2:.2} {y2:.2}");
            view! { <path d=d class=if i < filled { "on" } else { "off" } /> }
        })
        .collect_view();
    view! {
        <svg class=format!("ring {class}") viewBox="0 0 48 48" fill="none" stroke-width="6" aria-hidden="true">
            {arcs}
        </svg>
    }
}

/// Share of the time that is left, 0 to 1.
pub fn countdown_ring(share: impl Fn() -> f64 + Send + Sync + 'static) -> impl IntoView {
    view! {
        <svg class="ring small" viewBox="0 0 48 48" fill="none" stroke-width="7" aria-hidden="true">
            <circle cx="24" cy="24" r="19" class="off" />
            <circle cx="24" cy="24" r="19" class="on" pathLength="100" transform="rotate(-90 24 24)"
                stroke-dasharray=move || format!("{:.1} 100", share().clamp(0.0, 1.0) * 100.0) />
        </svg>
    }
}
