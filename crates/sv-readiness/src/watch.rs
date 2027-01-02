//! Background: when to test again, what changed, and when to raise an alert.
use crate::Key;
use crate::facts::{Check, Source, State};
use crate::results::CheckResult;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use sv_types::TimeMs;

const MINUTE: i64 = 60_000;

/// Next run. `random` spreads the runs of several vaults and targets.
pub fn next_due(check: Check, last: TimeMs, random: u32) -> TimeMs {
    use crate::facts::Area;
    let (every, spread) = match check.area() {
        // A person's test, counted for a day: the stored proof is read again often.
        Area::Microsoft if check == Check::MsTestSignIn => (15 * MINUTE, 5 * MINUTE),
        Area::Certificate | Area::Microsoft | Area::Machine | Area::Backup => {
            (24 * 60 * MINUTE, 60 * MINUTE)
        }
        _ => (15 * MINUTE, 5 * MINUTE),
    };
    last.saturating_add(every)
        .saturating_add(i64::from(random) % spread)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    Lost,
    WellAgain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub kind: AlertKind,
    pub check: Check,
    pub target: Option<String>,
    pub at: TimeMs,
    pub meaning: Key,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Point {
    failures: u8,
    told: bool,
}

/// Remembers what was told. Store it, so that a restart does not tell it again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertBook {
    points: BTreeMap<String, Point>,
}

fn point(r: &CheckResult) -> String {
    format!("{} {}", r.check.id(), r.target.as_deref().unwrap_or("-"))
}

impl AlertBook {
    /// Give the results of one run of the background. The second failure in a row raises an alert,
    /// the first good result after an alert ends it. "Not tested" changes nothing. What browsers
    /// report never raises an alert.
    pub fn record(&mut self, run: &[CheckResult]) -> Vec<Alert> {
        let mut out = Vec::new();
        let mut done = BTreeSet::new();
        for r in run {
            let Some(at) = r.at else { continue };
            let key = point(r);
            if r.from == Some(Source::Browser) || !done.insert(key.clone()) {
                continue;
            }
            let alert = |kind| Alert {
                kind,
                check: r.check,
                target: r.target.clone(),
                at,
                meaning: r.meaning.clone(),
            };
            match r.state {
                State::Failed => {
                    let p = self.points.entry(key).or_default();
                    p.failures = p.failures.saturating_add(1);
                    if p.failures >= 2 && !p.told {
                        p.told = true;
                        out.push(alert(AlertKind::Lost));
                    }
                }
                State::Ok | State::Warning => {
                    if self.points.remove(&key).is_some_and(|p| p.told) {
                        out.push(alert(AlertKind::WellAgain));
                    }
                }
                State::NotNeeded => {
                    self.points.remove(&key);
                }
                State::NotTested => {}
            }
        }
        out
    }

    /// Forgets targets that are no longer configured.
    pub fn keep(&mut self, configured: impl Fn(Check, Option<&str>) -> bool) {
        self.points.retain(|key, _| {
            let (id, target) = key.split_once(' ').unwrap_or((key, "-"));
            let check = Check::ALL.iter().find(|c| c.id() == id);
            check.is_some_and(|c| configured(*c, Some(target).filter(|t| *t != "-")))
        });
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub check: Check,
    pub from: Option<Source>,
    pub target: Option<String>,
    /// None: this point was not there.
    pub before: Option<State>,
    pub now: Option<State>,
}

/// What changed since the last time.
pub fn changes(before: &[CheckResult], now: &[CheckResult]) -> Vec<Change> {
    type Name<'a> = (
        Check,
        Option<Source>,
        &'a Option<String>,
        &'a Option<String>,
    );
    fn name(r: &CheckResult) -> Name<'_> {
        (r.check, r.from, &r.target, &r.reporter)
    }
    let mut points: BTreeMap<Name<'_>, (Option<State>, Option<State>)> = BTreeMap::new();
    // A row that was never tested stands for "no point".
    for r in before.iter().filter(|r| r.at.is_some()) {
        points.entry(name(r)).or_default().0 = Some(r.state);
    }
    for r in now.iter().filter(|r| r.at.is_some()) {
        points.entry(name(r)).or_default().1 = Some(r.state);
    }
    points
        .into_iter()
        .filter(|(_, (a, b))| a != b)
        .map(|((check, from, target, _), (before, now))| Change {
            check,
            from,
            target: target.clone(),
            before,
            now,
        })
        .collect()
}
