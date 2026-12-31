//! Deletion with a recovery window, and the rules of rotation.
use super::model::{self, find, input, seconds};
use super::ops::{Changed, OnlyId};
use super::{AwsFail, Call, Done, ok};
use crate::services::link;
use crate::state::App;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use sv_core::{AuditEvent, AwsRotation};
use sv_types::{Capability, Outcome, SecretMeta};

const DAY_MS: i64 = 86_400_000;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Delete {
    secret_id: String,
    recovery_window_in_days: Option<i64>,
    force_delete_without_recovery: Option<bool>,
}

pub fn delete(app: &Arc<App>, call: &Call) -> Done {
    let i: Delete = input(call)?;
    let force = i.force_delete_without_recovery == Some(true);
    if force && i.recovery_window_in_days.is_some() {
        return Err(AwsFail::parameter(
            "Give RecoveryWindowInDays or ForceDeleteWithoutRecovery, not both.",
        ));
    }
    let days = u32::try_from(i.recovery_window_in_days.unwrap_or(30))
        .ok()
        .filter(|d| (7..=30).contains(d))
        .ok_or(AwsFail::parameter("RecoveryWindowInDays must be 7 to 30."))?;
    let s = find(app, call, &i.secret_id)?.meta;
    if force && !app.config.aws_force_delete {
        let event = AuditEvent::new("secret.force_delete", Outcome::Denied)
            .target(&s.id, Some(&s.name))
            .detail("why", "switched_off");
        app.refused(&call.ctx, event);
        return Err(AwsFail::request(
            "Deleting without a recovery window is switched off on this server.",
        ));
    }
    let (s, gone_at) = match force {
        true => (app.vault.force_delete(&call.ctx, &s.id)?.meta, app.now()),
        false => {
            let s = app.vault.delete_secret_within(&call.ctx, &s.id, days)?.meta;
            let at = s.deleted_at.unwrap_or_else(|| app.now());
            (s, at + i64::from(days) * DAY_MS)
        }
    };
    link::deleted(app, &s.id);
    let mut out = Changed::new(call, &s);
    out.deletion_date = Some(seconds(gone_at));
    ok(&out)
}

pub fn restore(app: &Arc<App>, call: &Call) -> Done {
    let i: OnlyId = input(call)?;
    let old = find(app, call, &i.secret_id)?.meta;
    if old.deleted_at.is_some() && old.allowed.contains(&Capability::Manage) {
        link::coming_back(app, &old.id)?;
    }
    let s = app.vault.restore_secret(&call.ctx, &old.id)?.meta;
    ok(&Changed::new(call, &s))
}

/// RotationRulesType.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct Rules {
    #[serde(skip_serializing_if = "Option::is_none")]
    automatically_after_days: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    schedule_expression: Option<String>,
}
impl From<AwsRotation> for Rules {
    fn from(r: AwsRotation) -> Self {
        Self {
            automatically_after_days: r.automatically_after_days,
            duration: r.duration,
            schedule_expression: r.schedule_expression,
        }
    }
}
impl Rules {
    fn checked(self) -> Result<AwsRotation, AwsFail> {
        let wrong = |why| Err(AwsFail::parameter(why));
        let days = self.automatically_after_days;
        if days.is_some() && self.schedule_expression.is_some() {
            return wrong("Give AutomaticallyAfterDays or ScheduleExpression, not both.");
        }
        if days.is_some_and(|d| !(1..=1000).contains(&d)) {
            return wrong("AutomaticallyAfterDays must be 1 to 1000.");
        }
        let hours = |d: &String| {
            d.len() <= 3
                && d.strip_suffix('h')
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        };
        if self.duration.as_ref().is_some_and(|d| !hours(d)) {
            return wrong("Duration is a number of hours, for example 3h.");
        }
        if self
            .schedule_expression
            .as_ref()
            .is_some_and(|s| !schedule(s))
        {
            return wrong("ScheduleExpression is not a rate() or cron() that AWS accepts.");
        }
        Ok(AwsRotation {
            automatically_after_days: days,
            duration: self.duration,
            schedule_expression: self.schedule_expression,
        })
    }
}

/// `rate(N hours|days)` or `cron(0 hours day-of-month month day-of-week *)`, at most every four hours.
fn schedule(text: &str) -> bool {
    let inside = |head: &str| text.strip_prefix(head)?.strip_suffix(')');
    if text.len() > 256 {
        return false;
    }
    if let Some(rate) = inside("rate(") {
        let Some((n, unit)) = rate.split_once(' ') else {
            return false;
        };
        let n = n.parse::<u32>().unwrap_or(0);
        return match unit {
            "hour" | "hours" => (4..=24_000).contains(&n),
            "day" | "days" => (1..=1000).contains(&n),
            _ => false,
        };
    }
    let Some(cron) = inside("cron(") else {
        return false;
    };
    let plain = |f: &str| {
        !f.is_empty()
            && f.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b",-*/?#".contains(&b))
    };
    match cron.split(' ').collect::<Vec<_>>()[..] {
        [minutes, hours, day, month, weekday, year] => {
            minutes == "0"
                && year == "*"
                && [hours, day, month, weekday].into_iter().all(plain)
                && (day == "?") != (weekday == "?")
        }
        _ => false,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Rotate {
    secret_id: String,
    /// The rotation has its own number here.
    client_request_token: Option<String>,
    rotate_immediately: Option<bool>,
    rotation_rules: Option<Rules>,
}

fn need_rotate(app: &App, call: &Call, s: &SecretMeta) -> Result<(), AwsFail> {
    if s.allowed.contains(&Capability::Rotate) {
        return Ok(());
    }
    let event = AuditEvent::new("rotation.request", Outcome::Denied)
        .target(&s.id, Some(&s.name))
        .detail("why", "no_capability");
    app.refused(&call.ctx, event);
    Err(AwsFail::new("AccessDeniedException", "Not allowed."))
}

/// Keeps the rules and starts the rotation that people have set up. How a password is changed is not set here, so
/// RotationEnabled says only what people have set up.
pub fn rotate(app: &Arc<App>, call: &Call) -> Done {
    let i: Rotate = input(call)?;
    model::version_id(i.client_request_token.as_deref())?;
    let rules = i.rotation_rules.map(Rules::checked).transpose()?;
    let now = i.rotate_immediately != Some(false);
    let s = find(app, call, &i.secret_id)?.meta;
    need_rotate(app, call, &s)?;
    // Nothing is stored when the start that was asked for cannot happen.
    let start = app
        .hooks
        .rotate
        .as_ref()
        .filter(|_| s.rotation.is_some() && s.deleted_at.is_none());
    let start = match now {
        true => Some(start.ok_or(AwsFail::request("No rotation is set up for this secret."))?),
        false => None,
    };
    if rules.is_some() {
        app.vault.set_aws_rotation(&call.ctx, &s.id, rules)?;
    }
    if let Some(start) = start {
        let event = AuditEvent::new("rotation.request", Outcome::Success);
        app.vault
            .record(&call.ctx, event.target(&s.id, Some(&s.name)))?;
        start(app, &call.ctx, &s.id)?;
    }
    ok(&Changed::new(call, &s))
}

/// Forgets the rules. A rotation that people have set up is switched off where it was set up: saying here that it
/// is off would not be true.
pub fn cancel(app: &Arc<App>, call: &Call) -> Done {
    let i: OnlyId = input(call)?;
    let s = find(app, call, &i.secret_id)?.meta;
    need_rotate(app, call, &s)?;
    if s.rotation.is_some() {
        return Err(AwsFail::request(
            "The rotation of this secret is set up in the vault: switch it off there.",
        ));
    }
    app.vault.set_aws_rotation(&call.ctx, &s.id, None)?;
    let all = app.vault.versions(&call.ctx, &s.id)?;
    let pending = all
        .iter()
        .find(|v| v.stages.iter().any(|x| x == "AWSPENDING"));
    let mut out = Changed::new(call, &s);
    out.version_id = pending.map(|v| v.token.as_str());
    ok(&out)
}
