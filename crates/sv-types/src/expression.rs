//! The schedule expressions of AWS Secrets Manager: `rate(10 days)`, `cron(0 8 1 * ? *)`. Always in UTC.
//! Read here for the server, which follows them, and for the page, which shows the next times before they are saved.
use crate::{RotationSchedule, TimeMs};

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
/// Longer text is no expression.
const MAX_LENGTH: usize = 256;
const SHORTEST_HOURS: i64 = 4;
const LONGEST_DAYS: i64 = 999;
/// So many months are searched: enough for 29 February, also around the year 2100.
const MONTHS: i64 = 108;
const MONTH_NAMES: [&str; 12] = [
    "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
];
const DAY_NAMES: [&str; 7] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleError {
    /// Neither `rate(...)` nor `cron(...)` with the right number of fields.
    Form,
    /// A value, name or sign that this field does not take.
    Value,
    TooOften,
    TooSeldom,
    /// The minutes must be 0 and the year `*`.
    FixedFields,
    /// Exactly one of day of month and day of week must be `?`.
    OneDayField,
    /// No such day comes, for example 31 February.
    Never,
    /// The window is empty or reaches into the next one.
    Window,
}

impl RuleError {
    pub fn text(self) -> &'static str {
        match self {
            Self::Form => "The schedule must be rate(...) or cron(...) with six fields.",
            Self::Value => "The schedule holds a value that its field does not take.",
            Self::TooOften => "The shortest distance between two changes is 4 hours.",
            Self::TooSeldom => "The longest distance between two changes is 999 days.",
            Self::FixedFields => "The minutes must be 0 and the year must be *.",
            Self::OneDayField => "One of day of month and day of week must be ?, the other not.",
            Self::Never => "No day fits this schedule.",
            Self::Window => "The window must not reach into the next one or past midnight UTC.",
        }
    }
}

/// An expression that was read and can be followed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule(When);

#[derive(Debug, Clone, PartialEq, Eq)]
enum When {
    Hours(i64),
    Days(i64),
    Cron { hours: u32, months: u32, day: Day },
}

/// Weekdays count from 0, Sunday.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Day {
    Dates(u32),
    LastDate,
    Weekdays(u32),
    Nth(i64, i64),
    LastOf(i64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub start: TimeMs,
    pub end: TimeMs,
}

fn has(mask: u32, bit: i64) -> bool {
    u32::try_from(bit).is_ok_and(|b| mask.checked_shr(b).unwrap_or(0) & 1 == 1)
}

/// Hours between two starts of the set that are closest, from the last one of a day to the first of the next too.
fn smallest_gap(hours: u32) -> i64 {
    let set: Vec<i64> = (0..24).filter(|h| has(hours, *h)).collect();
    let next = set.iter().skip(1).copied();
    let next = next.chain(set.first().map(|h| h + 24));
    set.iter().zip(next).map(|(a, b)| b - a).min().unwrap_or(24)
}

/// Digits only: no sign, no blank, no endless number.
fn number(text: &str) -> Result<i64, RuleError> {
    if text.is_empty() || text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RuleError::Value);
    }
    text.parse().map_err(|_| RuleError::Value)
}

/// What one field of a cron expression takes.
struct Field {
    low: i64,
    high: i64,
    names: &'static [&'static str],
}

const DATES: Field = Field {
    low: 1,
    high: 31,
    names: &[],
};
const MONTH: Field = Field {
    low: 1,
    high: 12,
    names: &MONTH_NAMES,
};
const WEEKDAY: Field = Field {
    low: 1,
    high: 7,
    names: &DAY_NAMES,
};
const HOURS: Field = Field {
    low: 0,
    high: 23,
    names: &[],
};

impl Field {
    fn value(&self, text: &str) -> Result<i64, RuleError> {
        let named = (self.low..)
            .zip(self.names)
            .find(|(_, name)| name.eq_ignore_ascii_case(text));
        let value = match named {
            Some((value, _)) => value,
            None => number(text)?,
        };
        if (self.low..=self.high).contains(&value) {
            Ok(value)
        } else {
            Err(RuleError::Value)
        }
    }

    /// `a/n`, `/n` and `*/n`: first value and step.
    fn steps(&self, text: &str) -> Result<Option<(i64, i64)>, RuleError> {
        let Some((first, step)) = text.split_once('/') else {
            return Ok(None);
        };
        let first = match first {
            "" | "*" => self.low,
            first => self.value(first)?,
        };
        let step = number(step)?;
        if !(1..=self.high).contains(&step) {
            return Err(RuleError::Value);
        }
        Ok(Some((first, step)))
    }

    /// Lists, ranges, steps and `*`.
    fn mask(&self, text: &str) -> Result<u32, RuleError> {
        if text == "*" {
            return Ok((self.low..=self.high).fold(0, |m, v| m | 1 << v));
        }
        let mut mask = 0;
        for part in text.split(',') {
            let (from, to, step) = if let Some((first, step)) = self.steps(part)? {
                (first, self.high, step)
            } else if let Some((from, to)) = part.split_once('-') {
                (self.value(from)?, self.value(to)?, 1)
            } else {
                let value = self.value(part)?;
                (value, value, 1)
            };
            if from > to {
                return Err(RuleError::Value);
            }
            let mut value = from;
            while value <= to {
                mask |= 1 << value;
                value += step;
            }
        }
        Ok(mask)
    }
}

/// `SUNL`: the last Sunday of the month.
fn last_of(text: &str) -> Result<Option<Day>, RuleError> {
    match text.strip_suffix(['L', 'l']) {
        Some("") | None => Ok(None),
        Some(day) => Ok(Some(Day::LastOf(WEEKDAY.value(day)? - 1))),
    }
}

fn day(date: &str, weekday: &str) -> Result<Day, RuleError> {
    match (date, weekday) {
        ("?", "?") => Err(RuleError::OneDayField),
        ("L" | "l", "?") => Ok(Day::LastDate),
        (date, "?") => match last_of(date)? {
            Some(day) => Ok(day),
            None => Ok(Day::Dates(DATES.mask(date)?)),
        },
        ("?", "L" | "l") => Ok(Day::Weekdays(1 << 6)),
        ("?", weekday) => {
            if let Some(day) = last_of(weekday)? {
                return Ok(day);
            }
            if let Some((day, nth)) = weekday.split_once('#') {
                let (day, nth) = (WEEKDAY.value(day)? - 1, number(nth)?);
                return if (1..=5).contains(&nth) {
                    Ok(Day::Nth(day, nth))
                } else {
                    Err(RuleError::Value)
                };
            }
            Ok(Day::Weekdays(WEEKDAY.mask(weekday)? >> 1))
        }
        _ => Err(RuleError::OneDayField),
    }
}

impl Rule {
    /// Strict: what is not written in the manual of AWS is refused, never guessed.
    pub fn parse(text: &str) -> Result<Self, RuleError> {
        if text.len() > MAX_LENGTH || !text.is_ascii() {
            return Err(RuleError::Form);
        }
        let inner = |name: &str| text.strip_prefix(name)?.strip_suffix(')');
        if let Some(rate) = inner("rate(") {
            return Self::rate(rate);
        }
        let fields: Vec<&str> = inner("cron(")
            .ok_or(RuleError::Form)?
            .split_ascii_whitespace()
            .collect();
        let [minutes, hours, date, month, weekday, year] = fields[..] else {
            return Err(RuleError::Form);
        };
        if minutes != "0" || year != "*" {
            return Err(RuleError::FixedFields);
        }
        let hours = match HOURS.steps(hours)? {
            Some((_, step)) if step < SHORTEST_HOURS => return Err(RuleError::TooOften),
            Some(_) => HOURS.mask(hours)?,
            None => 1 << HOURS.value(hours)?,
        };
        // A step that does not end at midnight brings two starts close together there.
        if smallest_gap(hours) < SHORTEST_HOURS {
            return Err(RuleError::TooOften);
        }
        let (day, months) = (day(date, weekday)?, MONTH.mask(month)?);
        // A fifth one in February comes every 28 years.
        if matches!(day, Day::Nth(_, 5)) && months == 1 << 2 {
            return Err(RuleError::Never);
        }
        let rule = Self(When::Cron { hours, months, day });
        rule.next_start(0, 0).ok_or(RuleError::Never)?;
        Ok(rule)
    }

    fn rate(text: &str) -> Result<Self, RuleError> {
        let (value, unit) = text.split_once(' ').ok_or(RuleError::Form)?;
        let value = number(value)?;
        let hours = match unit {
            "hour" | "hours" => value,
            "day" | "days" => value * 24,
            _ => return Err(RuleError::Form),
        };
        if hours < SHORTEST_HOURS {
            return Err(RuleError::TooOften);
        }
        if hours > LONGEST_DAYS * 24 {
            return Err(RuleError::TooSeldom);
        }
        Ok(Self(if unit.starts_with("hour") {
            When::Hours(value)
        } else {
            When::Days(value)
        }))
    }

    /// The longest window in hours, so that it ends before the next one and, for a schedule in days, at midnight.
    pub fn longest_window(&self) -> u8 {
        let hours = match &self.0 {
            When::Hours(n) => *n,
            When::Days(_) => 24,
            When::Cron { hours, .. } => {
                // With one hour a day: the rest of that day.
                match (hours.count_ones(), i64::from(hours.trailing_zeros())) {
                    (1, only) => 24 - only,
                    _ => smallest_gap(*hours),
                }
            }
        };
        u8::try_from(hours.clamp(1, 24)).unwrap_or(1)
    }

    /// Without a given length: one hour for a schedule in hours, the rest of the day for one in days.
    pub fn usual_window(&self) -> u8 {
        match &self.0 {
            When::Hours(_) => 1,
            When::Cron { hours, .. } if hours.count_ones() > 1 => 1,
            _ => self.longest_window(),
        }
    }

    /// The length to use, or that it does not fit.
    pub fn window_hours(&self, asked: Option<u8>) -> Result<u8, RuleError> {
        match asked {
            None => Ok(self.usual_window()),
            Some(hours) if (1..=self.longest_window()).contains(&hours) => Ok(hours),
            Some(_) => Err(RuleError::Window),
        }
    }

    /// The window that is open at `now`, or else the next one. `last` is the last change, or the moment when the
    /// schedule was switched on: a window that began before it is done, and one that was missed does not come back.
    pub fn window(&self, last: TimeMs, now: TimeMs, hours: u8) -> Option<Window> {
        let length = i64::from(hours) * HOUR;
        let start = self.next_start(last, last.max(now.saturating_sub(length)))?;
        Some(Window {
            start,
            end: start.saturating_add(length),
        })
    }

    /// The next `count` starts, for a page.
    pub fn preview(&self, now: TimeMs, count: usize) -> Vec<TimeMs> {
        let mut after = now;
        let mut starts = Vec::new();
        while starts.len() < count {
            let Some(start) = self.next_start(now, after) else {
                break;
            };
            starts.push(start);
            after = start;
        }
        starts
    }

    /// Reads the expression and the length of its window together.
    pub fn with_window(schedule: &RotationSchedule) -> Result<(Self, u8), RuleError> {
        let rule = Self::parse(&schedule.expression)?;
        let hours = rule.window_hours(schedule.hours)?;
        Ok((rule, hours))
    }

    /// The distance of the next two starts in days, rounded up.
    pub fn days_between(&self, now: TimeMs) -> u16 {
        let [first, second] = self.preview(now, 2)[..] else {
            return 1;
        };
        let days = (second - first).saturating_add(24 * HOUR - 1) / (24 * HOUR);
        u16::try_from(days.clamp(1, LONGEST_DAYS)).unwrap_or(1)
    }

    /// The first start after `after`. A rate counts from `last`.
    fn next_start(&self, last: TimeMs, after: TimeMs) -> Option<TimeMs> {
        // Up to the year 9999: no sum below can leave the range.
        let sane = |t: TimeMs| t.clamp(0, 253_402_300_799_999);
        let (last, after) = (sane(last), sane(after));
        let every = |unit: i64, n: i64| {
            let (base, step) = (last.div_euclid(unit) * unit, n * unit);
            let passed = (after - base).div_euclid(step).max(0);
            Some(base + (passed + 1) * step)
        };
        match &self.0 {
            When::Hours(n) => every(HOUR, *n),
            When::Days(n) => every(DAY, *n),
            When::Cron { hours, months, day } => cron_after(*hours, *months, day, after),
        }
    }
}

fn cron_after(hours: u32, months: u32, day: &Day, after: TimeMs) -> Option<TimeMs> {
    let (mut year, mut month, mut first) = civil(after.div_euclid(DAY));
    for _ in 0..=MONTHS {
        if has(months, month) {
            let begin = days_before(year, month);
            let length = month_length(year, month);
            for date in first..=length {
                let days = begin + date - 1;
                // 1 January 1970 was a Thursday.
                if !fits(day, date, length, (days + 4).rem_euclid(7)) {
                    continue;
                }
                let start = (0..24)
                    .filter(|h| has(hours, *h))
                    .map(|h| days * DAY + h * HOUR)
                    .find(|t| *t > after);
                if start.is_some() {
                    return start;
                }
            }
        }
        first = 1;
        (year, month) = if month == 12 {
            (year + 1, 1)
        } else {
            (year, month + 1)
        };
    }
    None
}

fn fits(day: &Day, date: i64, length: i64, weekday: i64) -> bool {
    match day {
        Day::Dates(dates) => has(*dates, date),
        Day::LastDate => date == length,
        Day::Weekdays(days) => has(*days, weekday),
        Day::Nth(wanted, nth) => weekday == *wanted && (date - 1) / 7 + 1 == *nth,
        Day::LastOf(wanted) => weekday == *wanted && date + 7 > length,
    }
}

fn leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn month_length(year: i64, month: i64) -> i64 {
    match month {
        2 if leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1 January 1970 to the first of this month.
fn days_before(year: i64, month: i64) -> i64 {
    let past = year - 1;
    let years = past * 365 + past / 4 - past / 100 + past / 400 - 719_162;
    years + (1..month).map(|m| month_length(year, m)).sum::<i64>()
}

/// Year, month and day of month of a day since 1970.
fn civil(days: i64) -> (i64, i64, i64) {
    let mut year = 1970 + days / 366;
    while days_before(year + 1, 1) <= days {
        year += 1;
    }
    let mut month = 1;
    while month < 12 && days_before(year, month + 1) <= days {
        month += 1;
    }
    (year, month, days - days_before(year, month) + 1)
}

#[cfg(test)]
#[allow(clippy::panic)]
#[path = "expression_tests.rs"]
mod tests;
