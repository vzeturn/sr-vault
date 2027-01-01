//! By which way a secret is changed and whether that works (docs/tests/watch.md, NR). The list's filter and the
//! dashboard's four numbers ask the same function. What cannot be read counts as overdue.
use super::link;
use crate::error::Fail;
use crate::state::App;
use sv_types::expression::Rule;
use sv_types::*;

const DAY: i64 = 86_400_000;
/// A change that runs a little late is not overdue yet.
const GRACE: i64 = DAY;
/// A stored time this far ahead of the clock cannot be true.
const SKEW: i64 = 300_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationFilter {
    Automatic,
    Manual,
    Overdue,
    Failed,
}

impl RotationFilter {
    /// The value of `rotation=` in the list.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "auto" => Some(Self::Automatic),
            "manual" => Some(Self::Manual),
            "overdue" => Some(Self::Overdue),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Class {
    pub automatic: bool,
    pub overdue: bool,
    pub failed: bool,
}

impl Class {
    pub fn is(self, filter: RotationFilter) -> bool {
        match filter {
            RotationFilter::Automatic => self.automatic,
            RotationFilter::Manual => !self.automatic,
            RotationFilter::Overdue => self.overdue,
            RotationFilter::Failed => self.failed,
        }
    }

    fn add_to(self, counts: &mut RotationCounts) {
        counts.automatic += u64::from(self.automatic);
        counts.manual += u64::from(!self.automatic);
        counts.overdue += u64::from(self.overdue);
        counts.failed += u64::from(self.failed);
    }
}

/// `last` is the last good change, `since` the moment from which the schedule counts.
fn overdue(config: &RotationConfig, since: TimeMs, last: Option<TimeMs>, now: TimeMs) -> bool {
    let ahead = now.saturating_add(SKEW);
    if since > ahead || last.is_some_and(|t| t > ahead) {
        return true;
    }
    let Some(schedule) = &config.schedule else {
        if config.interval_days == 0 {
            return false;
        }
        let interval = i64::from(config.interval_days) * DAY;
        return now > last.unwrap_or(since).saturating_add(interval + GRACE);
    };
    let Ok((rule, hours)) = Rule::with_window(schedule) else {
        return true;
    };
    let base = last.map_or(since, |t| t.max(since));
    rule.window(base, base, hours).is_none_or(|w| w.end < now)
}

pub fn classify(
    config: Option<&RotationConfig>,
    since: TimeMs,
    last: Option<TimeMs>,
    failed: bool,
    now: TimeMs,
) -> Class {
    let timed = config
        .filter(|c| !c.paused && (c.schedule.is_some() || c.interval_days > 0 || c.after_reveal));
    Class {
        automatic: timed.is_some(),
        overdue: timed.is_some_and(|c| overdue(c, since, last, now)),
        failed,
    }
}

pub fn of(app: &App, secret: &str, now: TimeMs) -> Result<Class, Fail> {
    let link = link::of(app, secret)?.map(|l| l.0);
    let run = link::run_of(app, secret)?;
    let record = &run.record;
    let failed = record.last_error.is_some()
        || record.state == RotationState::Failed
        || (record.state == RotationState::Idle && !run.retained.is_empty());
    let config = link.as_ref().and_then(|l| l.config.as_ref());
    let since = link.as_ref().map_or(0, |l| l.managed_since);
    Ok(classify(config, since, record.last_success, failed, now))
}

/// The four numbers over these secrets. The caller passes only what the person may see.
pub fn counts<'a>(
    app: &App,
    secrets: impl IntoIterator<Item = &'a SecretMeta>,
    now: TimeMs,
) -> Result<RotationCounts, Fail> {
    let mut counts = RotationCounts::default();
    for secret in secrets {
        if secret.deleted_at.is_none() {
            of(app, &secret.id, now)?.add_to(&mut counts);
        }
    }
    Ok(counts)
}

/// For the numbers of the monitoring system: every secret, as the server itself sees them.
pub fn all_counts(app: &App) -> Result<RotationCounts, Fail> {
    let ctx = sv_core::Context::system("metrics");
    let secrets = listed(app, &ctx)?;
    counts(app, &secrets, app.now())
}

/// Every secret that `ctx` may list, without the removed ones.
pub fn listed(app: &App, ctx: &sv_core::Context) -> Result<Vec<SecretMeta>, Fail> {
    let (mut all, mut cursor) = (Vec::new(), None);
    loop {
        let filter = sv_core::SecretFilter::default();
        let page = app
            .vault
            .list_secrets(ctx, &filter, cursor.as_deref(), 1000)?;
        all.extend(page.items);
        cursor = page.next_cursor;
        if cursor.is_none() {
            return Ok(all);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(days: u16, schedule: Option<&str>) -> RotationConfig {
        RotationConfig {
            driver: RotationDriver::Mssql,
            strategy: RotationStrategy::SingleUser,
            target_id: String::new(),
            interval_days: days,
            window: None,
            password_length: 32,
            after_reveal: false,
            schedule: schedule.map(|e| RotationSchedule {
                expression: e.to_owned(),
                hours: None,
            }),
            paused: false,
        }
    }

    const T0: TimeMs = 1_000 * DAY;

    #[test]
    fn days_with_one_day_of_grace() {
        let c = config(30, None);
        let at = |now| classify(Some(&c), T0, None, false, now).overdue;
        assert!(!at(T0 + 31 * DAY));
        assert!(at(T0 + 31 * DAY + 1));
        let later = classify(Some(&c), T0, Some(T0 + 10 * DAY), false, T0 + 31 * DAY + 1);
        assert!(!later.overdue && later.automatic);
    }

    #[test]
    fn an_expression_after_its_first_window() {
        let c = config(30, Some("rate(10 days)"));
        let at = |now| classify(Some(&c), T0, None, false, now).overdue;
        assert!(!at(T0 + 9 * DAY));
        assert!(at(T0 + 12 * DAY));
    }

    #[test]
    fn off_and_paused_are_by_hand() {
        let mut paused = config(30, None);
        paused.paused = true;
        for c in [None, Some(&paused), Some(&config(0, None))] {
            let class = classify(c, T0, None, true, T0 + 100 * DAY);
            assert_eq!(
                class,
                Class {
                    automatic: false,
                    overdue: false,
                    failed: true
                }
            );
        }
    }

    #[test]
    fn what_cannot_be_true_is_overdue() {
        let c = config(30, None);
        assert!(classify(Some(&c), T0, Some(T0 + DAY), false, T0).overdue);
        assert!(classify(Some(&c), T0 + DAY, None, false, T0).overdue);
        let bad = config(30, Some("every now and then"));
        assert!(classify(Some(&bad), T0, None, false, T0).overdue);
    }

    #[test]
    fn only_the_four_words() {
        assert_eq!(
            RotationFilter::parse("auto"),
            Some(RotationFilter::Automatic)
        );
        for text in ["", "all", "Auto", "other"] {
            assert_eq!(RotationFilter::parse(text), None, "{text}");
        }
    }
}
