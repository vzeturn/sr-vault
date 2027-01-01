//! Decides whether a rotation is due. A pure function: no clock, no storage, no random source.
use crate::store::RunRecord;
use sv_types::expression::Rule;
use sv_types::{RotationConfig, RotationSchedule, RotationState, TimeMs};

const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
const FIRST_BACKOFF: i64 = 5 * MINUTE;
const MAX_BACKOFF: i64 = 6 * HOUR;
const MAX_JITTER: i64 = 6 * HOUR;
/// Two clocks may differ by so much. A stored time further in the future comes from a clock that
/// was wrong: it says nothing, and what waits for it is due.
const SKEW: i64 = HOUR;

#[derive(Debug, Clone, Copy)]
pub struct Input<'a> {
    pub now: TimeMs,
    /// Local time minus UTC at `now`; the window is in local time.
    pub utc_offset_minutes: i32,
    pub config: &'a RotationConfig,
    /// Spreads the load; gives the same jitter for the same secret every time.
    pub secret_id: &'a str,
    /// When rotation was switched on for this secret.
    pub managed_since: TimeMs,
    pub last_success: Option<TimeMs>,
    pub last_attempt: Option<TimeMs>,
    /// Failed runs in a row.
    pub failures: u32,
    /// A run stopped with a value that may be live.
    pub unfinished: bool,
    /// Last time a person saw the value, and how long that person may use it.
    pub last_reveal: Option<TimeMs>,
    pub reveal_grace_ms: i64,
    pub manual: bool,
}

impl<'a> Input<'a> {
    pub fn new(
        now: TimeMs,
        config: &'a RotationConfig,
        secret_id: &'a str,
        managed_since: TimeMs,
        run: &RunRecord,
        has_pending: bool,
    ) -> Self {
        let running = matches!(
            run.state,
            RotationState::Pending | RotationState::Set | RotationState::Tested
        );
        Self {
            now,
            utc_offset_minutes: 0,
            config,
            secret_id,
            managed_since,
            last_success: run.last_success,
            last_attempt: run.last_attempt,
            failures: run.failures,
            unfinished: has_pending || running,
            last_reveal: None,
            reveal_grace_ms: 0,
            manual: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Manual,
    /// Finish what was started; does not wait for the window.
    Resume,
    Interval,
    AfterReveal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Due(Reason),
    NotDue {
        next: TimeMs,
    },
    /// No timer and nothing to finish.
    Never,
    /// The window is not usable; the rotation must not start at a guessed time.
    InvalidWindow,
}

/// A stored time that can be used: not in the future, or `None` when it cannot be true.
fn past(i: &Input<'_>, t: TimeMs) -> Option<TimeMs> {
    (t <= i.now.saturating_add(SKEW)).then_some(t.min(i.now))
}

pub fn decide(i: &Input<'_>) -> Decision {
    if i.manual {
        return Decision::Due(Reason::Manual);
    }
    let retry_at = i
        .last_attempt
        .and_then(|t| past(i, t))
        .map_or(i64::MIN, |t| {
            t.saturating_add(backoff(i.failures, i.secret_id))
        });
    if i.unfinished {
        return if i.now >= retry_at {
            Decision::Due(Reason::Resume)
        } else {
            Decision::NotDue { next: retry_at }
        };
    }
    if i.config.paused {
        return Decision::Never;
    }
    if let Some(schedule) = &i.config.schedule {
        return by_expression(i, schedule, retry_at);
    }
    let window = match i.config.window {
        Some((start, hours)) if start < 24 && (1..=24).contains(&hours) => {
            Some((i64::from(start) * HOUR, i64::from(hours) * HOUR))
        }
        Some(_) => return Decision::InvalidWindow,
        None => None,
    };
    let base = past(i, i.last_success.unwrap_or(i.managed_since)).unwrap_or(i64::MIN);
    let by_interval = (i.config.interval_days > 0).then(|| {
        let interval = i64::from(i.config.interval_days) * DAY;
        // Jitter makes a rotation earlier, never later than the interval.
        let jitter = spread(i.secret_id, "interval", (interval / 10).min(MAX_JITTER));
        (base.saturating_add(interval - jitter), Reason::Interval)
    });
    let by_reveal = i
        .last_reveal
        .filter(|r| i.config.after_reveal && *r >= base)
        .map(|r| {
            (
                past(i, r).map_or(i64::MIN, |r| r.saturating_add(i.reveal_grace_ms.max(0))),
                Reason::AfterReveal,
            )
        });
    let Some((due, reason)) = by_interval.into_iter().chain(by_reveal).min_by_key(|d| d.0) else {
        return Decision::Never;
    };
    let earliest = due.max(retry_at);
    let start = match window {
        Some(w) => next_in_window(i, w, earliest),
        None => earliest,
    };
    if i.now >= start {
        Decision::Due(reason)
    } else {
        Decision::NotDue { next: start }
    }
}

/// The windows of the expression are the only times. A value that a person saw is changed in the next one, as
/// every value is, so `after_reveal` adds nothing here.
fn by_expression(i: &Input<'_>, schedule: &RotationSchedule, retry_at: TimeMs) -> Decision {
    let Ok((rule, hours)) = Rule::with_window(schedule) else {
        return Decision::InvalidWindow;
    };
    // A schedule that was set after the last change does not make up for the time before it.
    let last = i
        .last_success
        .and_then(|t| past(i, t))
        .max(past(i, i.managed_since))
        .unwrap_or(i.now - i64::from(hours) * HOUR);
    let from = i.now.max(retry_at);
    let Some(w) = rule.window(last, from, hours) else {
        return Decision::Never;
    };
    let delay = spread(i.secret_id, "window", (w.end - w.start) / 2);
    let start = (w.start + delay).max(retry_at);
    if i.now >= start {
        Decision::Due(Reason::Interval)
    } else {
        Decision::NotDue { next: start }
    }
}

/// First moment from max(now, earliest) that lies in a window, after this secret's own delay
/// inside the first half of the window.
fn next_in_window(i: &Input<'_>, (start, length): (i64, i64), earliest: i64) -> i64 {
    let offset = i64::from(i.utc_offset_minutes) * MINUTE;
    let from = earliest.max(i.now);
    let local_day = from.saturating_add(offset).div_euclid(DAY);
    let delay = spread(i.secret_id, "window", length / 2);
    for day in local_day - 1..=local_day + 1 {
        let open = day * DAY + start - offset;
        let slot = (open + delay).max(from);
        if slot < open + length {
            return slot;
        }
    }
    from.saturating_add(DAY) // not reachable: one of three days always fits
}

/// 5 minutes, doubled for each failure in a row, at most 6 hours, plus up to a quarter.
fn backoff(failures: u32, secret_id: &str) -> i64 {
    if failures == 0 {
        return 0;
    }
    let step = FIRST_BACKOFF
        .saturating_mul(1i64 << (failures - 1).min(20))
        .min(MAX_BACKOFF);
    step + spread(secret_id, "retry", step / 4)
}

/// A stable value in 0..max for this secret (FNV-1a; not for security).
fn spread(secret_id: &str, label: &str, max: i64) -> i64 {
    let mut h = 0xcbf2_9ce4_8422_2325_u64;
    for b in label.bytes().chain([0]).chain(secret_id.bytes()) {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 32;
    if max <= 0 {
        0
    } else {
        i64::try_from(h % max.unsigned_abs()).unwrap_or(0)
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;
    use sv_types::{RotationDriver, RotationStrategy};

    const NOW: i64 = 1_800_000_000_000 / DAY * DAY; // midnight UTC

    fn config(interval_days: u16, window: Option<(u8, u8)>) -> RotationConfig {
        RotationConfig {
            driver: RotationDriver::Mssql,
            strategy: RotationStrategy::SingleUser,
            target_id: "t".into(),
            interval_days,
            window,
            password_length: 32,
            after_reveal: false,
            schedule: None,
            paused: false,
        }
    }
    fn input<'a>(config: &'a RotationConfig, now: i64, last: Option<i64>) -> Input<'a> {
        let run = RunRecord {
            last_success: last,
            ..RunRecord::default()
        };
        Input::new(now, config, "secret-1", NOW - 400 * DAY, &run, false)
    }

    #[test]
    fn interval_with_jitter_never_late_and_stable() {
        let c = config(30, None);
        assert!(matches!(
            decide(&input(&c, NOW, Some(NOW - DAY))),
            Decision::NotDue { .. }
        ));
        assert_eq!(
            decide(&input(&c, NOW, Some(NOW - 30 * DAY))),
            Decision::Due(Reason::Interval)
        );
        let mut seen = std::collections::BTreeSet::new();
        for n in 0..200 {
            let id = format!("secret-{n}");
            let mut i = input(&c, NOW, Some(NOW));
            i.secret_id = &id;
            let d = decide(&i);
            assert_eq!(d, decide(&i));
            if let Decision::NotDue { next } = d {
                assert!(next <= NOW + 30 * DAY && next > NOW + 30 * DAY - MAX_JITTER);
                seen.insert(next);
            }
        }
        assert!(seen.len() > 190);
    }

    #[test]
    fn window_also_across_midnight_and_offset() {
        for (window, offset) in [((2, 3), 0), ((22, 4), 0), ((1, 2), 420), ((0, 24), -300)] {
            let c = config(1, Some(window));
            let mut runs = 0;
            for m in 0..(24 * 60) {
                let now = NOW + m * MINUTE;
                let mut i = input(&c, now, Some(NOW - 10 * DAY));
                i.utc_offset_minutes = offset;
                let local = (now + i64::from(offset) * MINUTE).rem_euclid(DAY);
                let since = (local - i64::from(window.0) * HOUR).rem_euclid(DAY);
                let inside = since < i64::from(window.1) * HOUR;
                match decide(&i) {
                    Decision::Due(_) => {
                        assert!(inside, "{window:?} at minute {m}");
                        runs += 1;
                    }
                    Decision::NotDue { next } => {
                        assert!(next > now && next <= now + DAY);
                        i.now = next;
                        assert_eq!(decide(&i), Decision::Due(Reason::Interval));
                    }
                    other => panic!("{other:?}"),
                }
            }
            assert!(runs >= i64::from(window.1) * 30, "{window:?}: {runs}");
        }
    }

    #[test]
    fn invalid_window_is_reported() {
        for w in [(24, 1), (2, 0), (3, 25), (255, 255)] {
            let c = config(1, Some(w));
            assert_eq!(decide(&input(&c, NOW, None)), Decision::InvalidWindow);
        }
    }

    #[test]
    fn backoff_doubles_and_is_capped() {
        let c = config(1, None);
        let mut last = 0;
        for failures in 1..60 {
            let mut i = input(&c, NOW, Some(NOW - 10 * DAY));
            i.failures = failures;
            i.last_attempt = Some(NOW);
            let Decision::NotDue { next } = decide(&i) else {
                panic!("must wait");
            };
            let wait = next - NOW;
            assert!(wait >= last.min(MAX_BACKOFF) && wait <= MAX_BACKOFF * 5 / 4);
            last = wait;
        }
        assert!(last >= MAX_BACKOFF);
    }

    #[test]
    fn unfinished_ignores_the_window_but_not_the_backoff() {
        let c = config(30, Some((2, 1)));
        let mut i = input(&c, NOW + 12 * HOUR, Some(NOW - DAY));
        i.unfinished = true;
        assert_eq!(decide(&i), Decision::Due(Reason::Resume));
        i.failures = 1;
        i.last_attempt = Some(i.now);
        assert!(matches!(decide(&i), Decision::NotDue { .. }));
    }

    #[test]
    fn reveal_manual_never_and_clock_moved_back() {
        let mut c = config(0, None);
        assert_eq!(decide(&input(&c, NOW, None)), Decision::Never);
        c.after_reveal = true;
        let mut i = input(&c, NOW, Some(NOW - DAY));
        i.last_reveal = Some(NOW - HOUR);
        i.reveal_grace_ms = 2 * HOUR;
        assert_eq!(decide(&i), Decision::NotDue { next: NOW + HOUR });
        i.reveal_grace_ms = HOUR;
        assert_eq!(decide(&i), Decision::Due(Reason::AfterReveal));
        i.last_reveal = Some(NOW - 2 * DAY); // rotated since then
        assert_eq!(decide(&i), Decision::Never);
        i.manual = true;
        assert_eq!(decide(&i), Decision::Due(Reason::Manual));
    }

    /// The clock ran ahead, a rotation was stored, the clock was corrected.
    #[test]
    fn a_time_in_the_future_is_due() {
        let c = config(1, None);
        for ahead in [2 * HOUR, 300 * DAY, 9000 * DAY, i64::MAX - NOW] {
            let mut i = input(&c, NOW, Some(NOW + ahead));
            i.last_attempt = i.last_success;
            i.failures = 3;
            assert_eq!(decide(&i), Decision::Due(Reason::Interval), "{ahead}");
            i.unfinished = true;
            assert_eq!(decide(&i), Decision::Due(Reason::Resume), "{ahead}");
        }
        // In the window only, also then.
        let c = config(1, Some((2, 3)));
        let i = input(&c, NOW + 12 * HOUR, Some(NOW + 300 * DAY));
        assert!(matches!(decide(&i), Decision::NotDue { next } if next < NOW + 30 * HOUR));
        // A small difference of two clocks starts nothing.
        let c = config(1, None);
        let i = input(&c, NOW, Some(NOW + MINUTE));
        assert!(matches!(decide(&i), Decision::NotDue { .. }));
        let mut c = config(0, None);
        c.after_reveal = true;
        let mut i = input(&c, NOW, Some(NOW - DAY));
        i.last_reveal = Some(NOW + 300 * DAY);
        i.reveal_grace_ms = HOUR;
        assert_eq!(decide(&i), Decision::Due(Reason::AfterReveal));
    }

    fn by(expression: &str, hours: Option<u8>) -> RotationConfig {
        RotationConfig {
            schedule: Some(RotationSchedule {
                expression: expression.into(),
                hours,
            }),
            ..config(30, None)
        }
    }
    /// Every start of the timer over 20 days of minutes, each run good at once.
    fn starts(c: &RotationConfig, off: std::ops::Range<i64>) -> Vec<i64> {
        let (mut last, mut runs) = (Some(NOW - DAY), Vec::new());
        for minute in 0..20 * 24 * 60 {
            let now = NOW + minute * MINUTE;
            let mut i = input(c, now, last);
            i.managed_since = NOW - DAY;
            if !off.contains(&now) && matches!(decide(&i), Decision::Due(_)) {
                runs.push(now);
                last = Some(now);
            }
        }
        runs
    }

    #[test]
    fn an_expression_runs_once_in_each_window() {
        let c = by("cron(0 2 * * ? *)", Some(3));
        let runs = starts(&c, 0..0);
        assert_eq!(runs.len(), 20);
        for t in &runs {
            assert!((2..5).contains(&(t.rem_euclid(DAY) / HOUR)), "{t}");
        }
        // Off for four days and a half, back at noon: nothing until the next window, and there only one.
        let runs = starts(&c, NOW + 5 * DAY..NOW + 9 * DAY + 12 * HOUR);
        assert_eq!(runs.len(), 15);
        assert!(runs.windows(2).all(|w| w[1] - w[0] > 20 * HOUR));
        // Every four hours, the shortest.
        let runs = starts(&by("rate(4 hours)", None), 0..0);
        assert!((116..=120).contains(&runs.len()), "{}", runs.len());
        assert!(runs.windows(2).all(|w| w[1] - w[0] >= 3 * HOUR));
    }

    #[test]
    fn an_expression_tries_again_in_the_window_and_then_waits_for_the_next() {
        let c = by("cron(0 2 * * ? *)", Some(3));
        let mut i = input(&c, NOW + 4 * HOUR, Some(NOW - DAY));
        i.failures = 1;
        i.last_attempt = Some(i.now - 2 * MINUTE);
        let Decision::NotDue { next } = decide(&i) else {
            panic!("no pause after a failure")
        };
        assert!(next > i.now && next < i.now + 10 * MINUTE);
        i.now = next;
        assert_eq!(decide(&i), Decision::Due(Reason::Interval));
        // The window is over.
        i.now = NOW + 5 * HOUR;
        i.last_attempt = Some(i.now - 2 * MINUTE);
        let Decision::NotDue { next } = decide(&i) else {
            panic!("outside the window")
        };
        assert!((NOW + DAY + 2 * HOUR..NOW + DAY + 5 * HOUR).contains(&next));
    }

    #[test]
    fn a_new_expression_does_not_make_up_for_the_past() {
        // Changed 100 days ago, the schedule is from now on.
        let c = by("rate(10 days)", None);
        let mut i = input(&c, NOW, Some(NOW - 100 * DAY));
        i.managed_since = NOW;
        let Decision::NotDue { next } = decide(&i) else {
            panic!("due at once")
        };
        assert!((NOW + 10 * DAY..NOW + 11 * DAY).contains(&next));
    }

    #[test]
    fn paused_finishes_only_what_was_started() {
        for c in [config(1, None), by("rate(1 day)", None)] {
            let c = RotationConfig { paused: true, ..c };
            let mut i = input(&c, NOW, Some(NOW - 90 * DAY));
            assert_eq!(decide(&i), Decision::Never);
            i.unfinished = true;
            assert_eq!(decide(&i), Decision::Due(Reason::Resume));
            (i.unfinished, i.manual) = (false, true);
            assert_eq!(decide(&i), Decision::Due(Reason::Manual));
        }
    }

    #[test]
    fn a_damaged_expression_never_starts() {
        for c in [
            by("rate(1 hour)", None),
            by("x", None),
            by("rate(1 day)", Some(25)),
        ] {
            assert_eq!(decide(&input(&c, NOW, None)), Decision::InvalidWindow);
        }
    }
}
