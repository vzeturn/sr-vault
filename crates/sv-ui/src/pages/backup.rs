//! The backup the vault makes every day by itself, on its own disk.

use crate::forms::{check, field, problem};
use crate::i18n::{fill, tx};
use crate::pages::settings::{form, prefilled, s};
use crate::state::app;
use crate::ui::{fetch, notice, show};
use crate::util::local_parts;
use crate::{k, t};
use leptos::prelude::*;
use sv_types::admin::BackupSettings;

/// The server takes 1 to this many.
const MOST: u32 = 60;
const DAY_MS: i64 = 86_400_000;

fn digits(text: &str, len: std::ops::RangeInclusive<usize>) -> Option<u32> {
    let plain = len.contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit());
    plain.then(|| text.parse().ok()).flatten()
}

/// "02:00" as hour and minute. Anything else, "7:5" and "24:00" among it, is no time.
fn parse_time(text: &str) -> Option<(u8, u8)> {
    let (hour, minute) = text.trim().split_once(':')?;
    let (hour, minute) = (digits(hour, 1..=2)?, digits(minute, 2..=2)?);
    (hour < 24 && minute < 60).then_some((u8::try_from(hour).ok()?, u8::try_from(minute).ok()?))
}

fn parse_keep(text: &str) -> Option<u32> {
    digits(text.trim(), 1..=2).filter(|n| (1..=MOST).contains(n))
}

/// What the clock of this PC shows when it is `hour:minute` UTC on the day of `now`.
fn here(now: i64, hour: u8, minute: u8) -> String {
    let at = now.div_euclid(DAY_MS) * DAY_MS + (i64::from(hour) * 60 + i64::from(minute)) * 60_000;
    let [_, _, _, h, m, _] = local_parts(at);
    format!("{h:02}:{m:02}")
}

pub fn page() -> impl IntoView {
    let now = fetch::<BackupSettings>(|| "/settings/backup".into());
    show(now, |x: BackupSettings| {
        let x = prefilled("/settings/backup", x);
        let stored = (x.hour, x.minute, x.keep);
        let daily = RwSignal::new(x.enabled);
        let time = s(&format!("{:02}:{:02}", x.hour, x.minute));
        let keep = s(&x.keep.to_string());
        let time_ok = move || time.with(|v| parse_time(v).is_some());
        let keep_ok = move || keep.with(|v| parse_keep(v).is_some());
        let ok = move || time_ok() && keep_ok();
        // Only asked for when `ok` holds; the stored values stand in so that there is nothing to unwrap.
        let read = move || {
            let (hour, minute) = time
                .with_untracked(|v| parse_time(v))
                .unwrap_or((stored.0, stored.1));
            BackupSettings {
                enabled: daily.get_untracked(),
                hour,
                minute,
                keep: keep.with_untracked(|v| parse_keep(v)).unwrap_or(stored.2),
            }
        };
        let in_local = move || {
            let (hour, minute) = time.with(|v| parse_time(v))?;
            let text = here(app().now(), hour, minute);
            Some(fill(tx().bak.time_here, &[("time", &text)]))
        };
        view! {
            {notice("warn", view! { {t!(bak.same_disk)}" "<a href="#/system">{t!(bak.to_system)}</a> })}
            {form(
                k!(bak.tab),
                k!(bak.lead),
                "/settings/backup",
                false,
                ok,
                read,
                view! {
                    {check("backup-daily", k!(bak.daily), daily, None)}
                    {field("backup-time", k!(bak.time), time).mono().required().view()}
                    <p class="hint">{in_local}</p>
                    {problem(move || (!time_ok()).then_some(k!(bak.time_bad)))}
                    {field("backup-keep", k!(bak.keep), keep).required().hint(k!(bak.keep_hint)).view()}
                    {problem(move || (!keep_ok()).then_some(k!(bak.keep_bad)))}
                },
            )}
            {super::outside::card()}
        }
    })
}
