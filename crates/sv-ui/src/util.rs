//! Clock, encoding and formatting. Pure parts are tested on the host.
use crate::i18n::{Lang, fill, texts};

/// Clock of this PC, Unix milliseconds.
pub fn pc_now() -> i64 {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::now() as i64 + ahead()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }
}

#[cfg(all(target_arch = "wasm32", feature = "mock"))]
use crate::mock::ahead;
#[cfg(all(target_arch = "wasm32", not(feature = "mock")))]
const fn ahead() -> i64 {
    0
}

/// Percent encoding of everything outside the RFC 3986 unreserved set.
pub fn enc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Path form: keeps the slashes between folders.
pub fn enc_path(text: &str) -> String {
    text.split('/').map(enc).collect::<Vec<_>>().join("/")
}

pub fn dec(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| char::from(c).to_digit(16).map(|d| d as u8);
        if b[i] == b'%'
            && let (Some(h), Some(l)) = (
                b.get(i + 1).copied().and_then(hex),
                b.get(i + 2).copied().and_then(hex),
            )
        {
            out.push(h * 16 + l);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Query string from pairs; empty values are left out.
pub fn query(pairs: &[(&str, &str)]) -> String {
    let parts: Vec<String> = pairs
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{k}={}", enc(v)))
        .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

/// (year, month, day, hour, minute, second) in the time zone of this PC.
pub fn local_parts(ms: i64) -> [u32; 6] {
    #[cfg(target_arch = "wasm32")]
    {
        let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ms as f64));
        [
            d.get_full_year(),
            d.get_month() + 1,
            d.get_date(),
            d.get_hours(),
            d.get_minutes(),
            d.get_seconds(),
        ]
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        utc_parts(ms)
    }
}

pub fn utc_parts(ms: i64) -> [u32; 6] {
    let secs = ms.rem_euclid(86_400_000) / 1000;
    let (y, m, d) = civil(ms.div_euclid(86_400_000));
    [
        y as u32,
        m,
        d,
        (secs / 3600) as u32,
        (secs / 60 % 60) as u32,
        (secs % 60) as u32,
    ]
}

fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        yoe + era * 400 + i64::from(month <= 2),
        month as u32,
        (doy - (153 * mp + 2) / 5 + 1) as u32,
    )
}

pub fn date_time(ms: i64, lang: Lang) -> String {
    let [y, m, d, h, mi, _] = local_parts(ms);
    match lang {
        Lang::Vi => format!("{d:02}/{m:02}/{y} {h:02}:{mi:02}"),
        Lang::En => format!("{y}-{m:02}-{d:02} {h:02}:{mi:02}"),
    }
}

pub fn date_time_s(ms: i64, lang: Lang) -> String {
    format!("{}:{:02}", date_time(ms, lang), local_parts(ms)[5])
}

/// "3 minutes ago", "in 2 days".
pub fn relative(ms: i64, now: i64, lang: Lang) -> String {
    let x = texts(lang);
    let diff = ms.saturating_sub(now);
    let mins = diff.unsigned_abs() / 60_000;
    let (n, unit) = match mins {
        0 => return x.time_now.to_owned(),
        1..=59 => (mins, x.unit_minute),
        60..=1439 => (mins / 60, x.unit_hour),
        _ => (mins / 1440, x.unit_day),
    };
    let unit = if lang == Lang::En && n > 1 {
        format!("{unit}s")
    } else {
        unit.to_owned()
    };
    fill(
        if diff < 0 { x.time_ago } else { x.time_in },
        &[("n", &n.to_string()), ("unit", &unit)],
    )
}

pub fn bytes(n: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < units.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", units[i])
    }
}

pub fn lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Splits "erp/prod/sql-app" into ("erp/prod/", "sql-app").
pub fn split_name(name: &str) -> (&str, &str) {
    name.rfind('/').map_or(("", name), |i| name.split_at(i + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_cannot_add_a_parameter() {
        let q = query(&[
            ("folder", "a&kind=note#x%"),
            ("q", "Mật khẩu"),
            ("kind", ""),
        ]);
        assert_eq!(
            q,
            "?folder=a%26kind%3Dnote%23x%25&q=M%E1%BA%ADt%20kh%E1%BA%A9u"
        );
        assert_eq!(dec("M%E1%BA%ADt%20kh%E1%BA%A9u"), "Mật khẩu");
    }

    #[test]
    fn a_broken_percent_code_does_not_panic() {
        assert_eq!(dec("%"), "%");
        assert_eq!(dec("%4"), "%4");
        assert_eq!(dec("%zz%41ệ"), "%zzAệ");
        assert_eq!(dec("%ff"), "\u{fffd}");
    }

    #[test]
    fn paths_keep_slashes_only() {
        assert_eq!(enc_path("erp/prod/a b?c"), "erp/prod/a%20b%3Fc");
    }

    #[test]
    fn times_and_sizes() {
        let ms = 1_798_182_300_000; // 2026-12-25 07:05 UTC
        assert_eq!(date_time(ms, Lang::Vi), "25/12/2026 07:05");
        assert_eq!(date_time(ms, Lang::En), "2026-12-25 07:05");
        assert_eq!(relative(ms - 3 * 60_000, ms, Lang::Vi), "3 phút trước");
        assert_eq!(relative(ms + 2 * 86_400_000, ms, Lang::En), "in 2 days");
        assert_eq!(relative(ms, ms, Lang::En), "just now");
        assert!(!relative(i64::MIN, i64::MAX, Lang::En).is_empty());
        assert_eq!(bytes(1536), "1.5 KB");
        assert_eq!(split_name("a/b/c"), ("a/b/", "c"));
        assert_eq!(split_name("c"), ("", "c"));
    }
}
