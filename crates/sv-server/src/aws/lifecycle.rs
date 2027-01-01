//! Deletion with a recovery window, and the rules of rotation.
use super::model::{self, find, input, seconds};
use super::ops::{Changed, OnlyId};
use super::{AwsFail, Call, Done, ok};
use crate::services::link;
use crate::state::App;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use sv_core::{AuditEvent, AwsRotation};
use sv_types::expression::Rule;
use sv_types::{Capability, Outcome, RotationConfig, RotationRules, RotationSchedule, SecretMeta};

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
impl From<RotationRules> for Rules {
    fn from(r: RotationRules) -> Self {
        Self {
            automatically_after_days: r.days.map(u32::from),
            duration: r.hours.map(|h| format!("{h}h")),
            schedule_expression: r.expression,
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
        let hours = match &self.duration {
            Some(d) => Some(hours(d).ok_or(AwsFail::parameter(
                "Duration is a number of hours from 1h to 24h, for example 3h.",
            ))?),
            None => None,
        };
        if let Some(expression) = self.schedule_expression.clone() {
            Rule::with_window(&RotationSchedule { expression, hours })
                .map_err(|e| AwsFail::parameter(e.text()))?;
        }
        Ok(AwsRotation {
            automatically_after_days: days,
            duration: self.duration,
            schedule_expression: self.schedule_expression,
        })
    }
}

/// "3h". The same as AWS: 1 to 24 hours.
fn hours(text: &str) -> Option<u8> {
    let digits = text
        .strip_suffix('h')
        .filter(|n| (1..=2).contains(&n.len()))?;
    let plain = digits.bytes().all(|b| b.is_ascii_digit());
    let n = digits.parse().ok().filter(|_| plain)?;
    (1..=24).contains(&n).then_some(n)
}

/// The settings of people with the rules of the client in them: who signs in and how long the password is stays.
fn with(mut config: RotationConfig, rules: Option<AwsRotation>) -> RotationConfig {
    config.paused = false;
    let Some(rules) = rules else {
        return config;
    };
    let hours = rules.duration.as_deref().and_then(hours);
    if let Some(expression) = rules.schedule_expression {
        config.schedule = Some(RotationSchedule { expression, hours });
    } else if let Some(days) = rules.automatically_after_days {
        config.schedule = None;
        config.interval_days = u16::try_from(days).unwrap_or(u16::MAX);
        config.window = hours.map(|h| (0, h));
    } else if let Some(hours) = hours {
        match &mut config.schedule {
            Some(s) => s.hours = Some(hours),
            None => config.window = Some((config.window.map_or(0, |w| w.0), hours)),
        }
    }
    config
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

/// Sets when a rotation that people have set up runs, switches it on again after CancelRotateSecret, and starts it.
/// How a password is changed is not set here: without that the rules are only kept, and RotationEnabled is false.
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
    let set = link::of(app, &s.id)?.and_then(|(l, _)| l.config);
    match set.filter(|_| s.rotation.is_some()) {
        Some(config) if rules.is_some() || config.paused => {
            link::switch_on(app, &call.ctx, &s, with(config, rules))?;
        }
        None if rules.is_some() => {
            app.vault.set_aws_rotation(&call.ctx, &s.id, rules)?;
        }
        _ => {}
    }
    if let Some(start) = start {
        // It records who asked.
        start(app, &call.ctx, &s.id)?;
    }
    ok(&Changed::new(call, &s))
}

/// Switches the changes by the timer off. What people have set up stays, and RotateSecret switches it on again.
/// Without such a set-up it forgets the rules.
pub fn cancel(app: &Arc<App>, call: &Call) -> Done {
    let i: OnlyId = input(call)?;
    let s = find(app, call, &i.secret_id)?.meta;
    need_rotate(app, call, &s)?;
    if s.rotation.is_none() {
        app.vault.set_aws_rotation(&call.ctx, &s.id, None)?;
    } else if !link::pause(app, &call.ctx, &s)? {
        return Err(AwsFail::request(
            "The rotation of this secret is set up in the vault: switch it off there.",
        ));
    }
    let all = app.vault.versions(&call.ctx, &s.id)?;
    let pending = all
        .iter()
        .find(|v| v.stages.iter().any(|x| x == "AWSPENDING"));
    let mut out = Changed::new(call, &s);
    out.version_id = pending.map(|v| v.token.as_str());
    ok(&out)
}
