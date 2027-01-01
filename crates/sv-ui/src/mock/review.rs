//! The review of the access rights of the made-up vault.
use super::answer::{MISSING, Out, body, ok};
use super::data::Store;
use crate::api::Verb::{self, Get, Post};
use sv_types::*;

const DAY: i64 = 86_400_000;

impl Store {
    pub fn review_routes(&mut self, verb: Verb, parts: &[&str], json: &str, now: i64) -> Out {
        if verb != Get {
            self.stepped_up(now)?;
        }
        let me = self.me.as_ref().map(|m| m.display.clone());
        match (verb, parts) {
            (Get, []) => {
                let items = self.reviews.iter().rev().map(row).collect();
                let settings = ReviewSettings {
                    every_days: self.review_days,
                };
                let last = self.reviews.iter().filter_map(|r| r.finished_at).max();
                let next = last.unwrap_or(now) + i64::from(self.review_days) * DAY;
                ok(&Reviews {
                    settings,
                    next_due: (self.review_days > 0).then_some(next),
                    items,
                })
            }
            (Post, []) => {
                let r: ReviewStart = body(json)?;
                if self.reviews.iter().any(|r| r.finished_at.is_none()) {
                    return Err((409, "conflict"));
                }
                let line = |g: &Grant| ReviewLine {
                    grant: g.clone(),
                    last_used: matches!(g.subject_kind, SubjectKind::User | SubjectKind::Machine)
                        .then_some(now - 3 * DAY),
                    answer: None,
                    decided_by: None,
                    decided_at: None,
                    note: None,
                    own: false,
                    gone: false,
                };
                let new = Review {
                    id: (self.reviews.len() + 1).to_string(),
                    title: r.title,
                    started_at: now,
                    started_by: me.unwrap_or_default(),
                    due_at: now + i64::from(r.days) * DAY,
                    finished_at: None,
                    finished_by: None,
                    lines: self.grants.iter().map(line).collect(),
                };
                self.reviews.push(new.clone());
                ok(&new)
            }
            (_, [id, rest @ ..]) => {
                let r = self.reviews.iter_mut().find(|r| r.id == *id);
                let r = r.ok_or(MISSING)?;
                match (verb, rest) {
                    (Get, []) => {}
                    (Get, ["file"]) => return Ok("\"subject\"\r\n".into()),
                    (Post, ["decide"]) => {
                        let d: ReviewDecision = body(json)?;
                        let l = r.lines.iter_mut().find(|l| l.grant.id == d.grant.id);
                        let l = l.ok_or(MISSING)?;
                        if d.answer == ReviewAnswer::Remove {
                            self.grants.retain(|g| g.id != d.grant.id);
                        }
                        (l.answer, l.note) = (Some(d.answer), d.note);
                        (l.decided_by, l.decided_at) = (me, Some(now));
                    }
                    (Post, ["finish"]) => (r.finished_at, r.finished_by) = (Some(now), me),
                    _ => return Err(MISSING),
                }
                ok(&*r)
            }
            _ => Err(MISSING),
        }
    }
}

fn row(r: &Review) -> ReviewRow {
    let count = |f: fn(&ReviewLine) -> bool| {
        u32::try_from(r.lines.iter().filter(|l| f(l)).count()).unwrap_or_default()
    };
    ReviewRow {
        id: r.id.clone(),
        title: r.title.clone(),
        started_at: r.started_at,
        due_at: r.due_at,
        finished_at: r.finished_at,
        finished_by: r.finished_by.clone(),
        lines: count(|_| true),
        open: count(|l| l.answer.is_none() && !l.gone),
        removed: count(|l| l.answer == Some(ReviewAnswer::Remove)),
    }
}
