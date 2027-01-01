use super::*;

fn at(year: i64, month: i64, date: i64, hour: i64) -> TimeMs {
    (days_before(year, month) + date - 1) * DAY + hour * HOUR
}

fn shown(t: TimeMs) -> String {
    let (y, m, d) = civil(t.div_euclid(DAY));
    format!("{y}-{m:02}-{d:02}T{:02}", t.rem_euclid(DAY) / HOUR)
}

fn rule(text: &str) -> Rule {
    Rule::parse(text).unwrap_or_else(|e| panic!("{text}: {e:?}"))
}

/// The next four starts after Friday, 1 January 2027, 05:30.
fn next(text: &str) -> String {
    let now = at(2027, 1, 1, 5) + HOUR / 2;
    let starts = rule(text).preview(now, 4);
    starts.into_iter().map(shown).collect::<Vec<_>>().join(" ")
}

#[test]
fn the_calendar_is_right() {
    for (days, date) in [
        (0, (1970, 1, 1)),
        (59, (1970, 3, 1)),
        (11_016, (2000, 2, 29)),
        (20_819, (2027, 1, 1)),
        (47_540, (2100, 2, 28)),
        (47_541, (2100, 3, 1)),
    ] {
        assert_eq!(civil(days), date);
        assert_eq!(days_before(date.0, date.1) + date.2 - 1, days);
    }
    for days in 0..60_000 {
        let (y, m, d) = civil(days);
        assert!((1..=month_length(y, m)).contains(&d));
        assert_eq!(days_before(y, m) + d - 1, days);
    }
}

/// Every example of the manual of AWS.
#[test]
fn the_examples_of_aws() {
    for (text, starts) in [
        (
            "cron(0 /8 * * ? *)",
            "2027-01-01T08 2027-01-01T16 2027-01-02T00 2027-01-02T08",
        ),
        (
            "cron(0 8/8 * * ? *)",
            "2027-01-01T08 2027-01-01T16 2027-01-02T08 2027-01-02T16",
        ),
        (
            "cron(0 2/10 * * ? *)",
            "2027-01-01T12 2027-01-01T22 2027-01-02T02 2027-01-02T12",
        ),
        (
            "cron(0 4/12 * * ? *)",
            "2027-01-01T16 2027-01-02T04 2027-01-02T16 2027-01-03T04",
        ),
        (
            "cron(0 10 * * ? *)",
            "2027-01-01T10 2027-01-02T10 2027-01-03T10 2027-01-04T10",
        ),
        (
            "cron(0 18 ? * SAT *)",
            "2027-01-02T18 2027-01-09T18 2027-01-16T18 2027-01-23T18",
        ),
        (
            "cron(0 8 1 * ? *)",
            "2027-01-01T08 2027-02-01T08 2027-03-01T08 2027-04-01T08",
        ),
        (
            "cron(0 1 ? 1/3 SUN#1 *)",
            "2027-01-03T01 2027-04-04T01 2027-07-04T01 2027-10-03T01",
        ),
        (
            "cron(0 17 L * ? *)",
            "2027-01-31T17 2027-02-28T17 2027-03-31T17 2027-04-30T17",
        ),
        (
            "cron(0 8 ? * MON-FRI *)",
            "2027-01-01T08 2027-01-04T08 2027-01-05T08 2027-01-06T08",
        ),
        (
            "cron(0 16 1,15 * ? *)",
            "2027-01-01T16 2027-01-15T16 2027-02-01T16 2027-02-15T16",
        ),
        (
            "cron(0 0 ? * SUN#1 *)",
            "2027-01-03T00 2027-02-07T00 2027-03-07T00 2027-04-04T00",
        ),
        (
            "cron(0 0 ? 1/11 2#1 *)",
            "2027-01-04T00 2027-12-06T00 2028-01-03T00 2028-12-04T00",
        ),
        (
            "rate(4 hours)",
            "2027-01-01T09 2027-01-01T13 2027-01-01T17 2027-01-01T21",
        ),
        (
            "rate(1 day)",
            "2027-01-02T00 2027-01-03T00 2027-01-04T00 2027-01-05T00",
        ),
        (
            "rate(10 days)",
            "2027-01-11T00 2027-01-21T00 2027-01-31T00 2027-02-10T00",
        ),
    ] {
        assert_eq!(next(text), starts, "{text}");
    }
}

#[test]
fn ends_of_months_leap_years_and_last_days() {
    for (text, starts) in [
        (
            "cron(0 0 31 * ? *)",
            "2027-01-31T00 2027-03-31T00 2027-05-31T00 2027-07-31T00",
        ),
        (
            "cron(0 0 29 2 ? *)",
            "2028-02-29T00 2032-02-29T00 2036-02-29T00 2040-02-29T00",
        ),
        (
            "cron(0 0 L 2 ? *)",
            "2027-02-28T00 2028-02-29T00 2029-02-28T00 2030-02-28T00",
        ),
        (
            "cron(0 3 ? * SUNL *)",
            "2027-01-31T03 2027-02-28T03 2027-03-28T03 2027-04-25T03",
        ),
        (
            "cron(0 3 SUNL * ? *)",
            "2027-01-31T03 2027-02-28T03 2027-03-28T03 2027-04-25T03",
        ),
        (
            "cron(0 3 ? * L *)",
            "2027-01-02T03 2027-01-09T03 2027-01-16T03 2027-01-23T03",
        ),
        (
            "cron(0 3 ? * 1/2 *)",
            "2027-01-02T03 2027-01-03T03 2027-01-05T03 2027-01-07T03",
        ),
        (
            "cron(0 3 1/15 jan,Dec ? *)",
            "2027-01-16T03 2027-01-31T03 2027-12-01T03 2027-12-16T03",
        ),
        (
            "cron(0 3 ? * fri#5 *)",
            "2027-01-29T03 2027-04-30T03 2027-07-30T03 2027-10-29T03",
        ),
    ] {
        assert_eq!(next(text), starts, "{text}");
    }
    // No 29 February in 2100.
    let starts = rule("cron(0 0 29 2 ? *)").preview(at(2096, 3, 1, 0), 1);
    assert_eq!(shown(starts[0]), "2104-02-29T00");
}

#[test]
fn attack_what_the_manual_does_not_name_is_refused() {
    use RuleError::*;
    for (text, why) in [
        ("", Form),
        ("rate(10)", Form),
        ("rate(10 weeks)", Form),
        ("rate(10  days)", Form),
        (" rate(10 days)", Form),
        ("Rate(10 days)", Form),
        ("rate(+10 days)", Value),
        ("rate(-1 days)", Value),
        ("rate(99999999999999999999 days)", Value),
        ("rate(0 days)", TooOften),
        ("rate(3 hours)", TooOften),
        ("rate(1000 days)", TooSeldom),
        ("rate(24000 hours)", TooSeldom),
        ("cron(0 8 1 * ?)", Form),
        ("cron(0 8 1 * ? * *)", Form),
        ("cron(5 8 1 * ? *)", FixedFields),
        ("cron(0 8 1 * ? 2027)", FixedFields),
        ("cron(0 8 1 * 1 *)", OneDayField),
        ("cron(0 8 ? * ? *)", OneDayField),
        ("cron(0 8 * * * *)", OneDayField),
        ("cron(0 24 1 * ? *)", Value),
        ("cron(0 * 1 * ? *)", Value),
        ("cron(0 1,5 1 * ? *)", Value),
        ("cron(0 0/3 1 * ? *)", TooOften),
        ("cron(0 0/23 * * ? *)", TooOften),
        ("cron(0 0/7 * * ? *)", TooOften),
        ("cron(0 0/0 1 * ? *)", Value),
        ("cron(0 0 0 * ? *)", Value),
        ("cron(0 0 32 * ? *)", Value),
        ("cron(0 0 5-3 * ? *)", Value),
        ("cron(0 0 1W * ? *)", Value),
        ("cron(0 0 1,,2 * ? *)", Value),
        ("cron(0 0 ? 13 1 *)", Value),
        ("cron(0 0 ? * 0 *)", Value),
        ("cron(0 0 ? * 8 *)", Value),
        ("cron(0 0 ? * SUN#6 *)", Value),
        ("cron(0 0 ? * SUN#0 *)", Value),
        ("cron(0 0 ? * SUNDAY *)", Value),
        ("cron(0 0 31 2 ? *)", Never),
        ("cron(0 0 31 4,6,9,11 ? *)", Never),
        ("cron(0 0 ? 2 SUN#5 *)", Never),
        ("cron(0 0 \u{ff11} * ? *)", Form),
    ] {
        assert_eq!(Rule::parse(text), Err(why), "{text}");
        assert!(!why.text().is_empty());
    }
    let long = format!("cron(0 0 {}1 * ? *)", "1,".repeat(5_000));
    assert_eq!(Rule::parse(&long), Err(Form));
}

#[test]
fn windows_end_before_the_next_one() {
    for (text, usual, longest) in [
        ("rate(4 hours)", 1, 4),
        ("rate(48 hours)", 1, 24),
        ("rate(10 days)", 24, 24),
        ("cron(0 10 * * ? *)", 14, 14),
        ("cron(0 /8 * * ? *)", 1, 8),
        ("cron(0 2/10 * * ? *)", 1, 4),
        ("cron(0 23 1 * ? *)", 1, 1),
    ] {
        let rule = rule(text);
        assert_eq!(rule.window_hours(None), Ok(usual), "{text}");
        assert_eq!(rule.window_hours(Some(longest)), Ok(longest), "{text}");
        assert_eq!(rule.window_hours(Some(longest + 1)), Err(RuleError::Window));
        assert_eq!(rule.window_hours(Some(0)), Err(RuleError::Window));
    }
}

/// Each window is used once; one that was missed while the machine was off does not come back.
#[test]
fn one_change_in_each_window() {
    for (text, hours) in [
        ("rate(4 hours)", 2),
        ("rate(1 day)", 24),
        ("cron(0 /8 * * ? *)", 3),
        ("cron(0 22 ? * MON-FRI *)", 2),
        ("cron(0 0 L * ? *)", 24),
    ] {
        let rule = rule(text);
        let begin = at(2027, 1, 1, 5) + 17 * 60_000;
        let (mut last, mut runs) = (begin, Vec::new());
        for quarter in 0..(60 * 24 * 4) {
            let now = begin + quarter * 15 * 60_000;
            // Off for two days.
            if (at(2027, 1, 20, 0)..at(2027, 1, 22, 3)).contains(&now) {
                continue;
            }
            let Some(w) = rule.window(last, now, hours) else {
                panic!("{text} has no next window")
            };
            assert!(w.end > now && w.start > last, "{text}");
            if w.start <= now {
                last = now;
                runs.push(w.start);
            }
        }
        let mut single = runs.clone();
        single.dedup();
        assert_eq!(single, runs, "{text}");
        assert!(runs.len() > 1, "{text}");
    }
}

#[test]
fn a_clock_that_is_wrong_breaks_nothing() {
    for text in ["rate(999 days)", "cron(0 0 29 2 ? *)", "rate(4 hours)"] {
        for t in [i64::MIN, -1, 0, i64::MAX] {
            for now in [i64::MIN, 0, i64::MAX] {
                let _ = rule(text).window(t, now, 1);
                let _ = rule(text).preview(now, 3);
            }
        }
    }
}
