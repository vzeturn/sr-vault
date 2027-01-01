//! A person starts a run again that stands still. The engine stops for good at its limit of refused sign-ins; the
//! person says that the servers are right again, and that costs tries, as a check of a typed password does.
use super::accounts::RunRow;
use super::check::{give_back, take, tried_key};
use super::{ServiceRow, link, link::Link, refuse, work};
use crate::error::Fail;
use crate::state::App;
use sv_core::Context;
use sv_rotate::driver::DenyList;
use sv_rotate::service as real;
use sv_types::*;

/// Reasons that time does not end: somebody has to repair something first.
const FOR_A_PERSON: [&str; 6] = [
    "sign_in_limit",
    "password_rejected",
    "account_blocked",
    "no_working_password",
    "rotation_account_refused",
    "rotation_account_stopped",
];

/// Why the last run stands still and waits for a person.
pub fn waiting(run: &RunRow) -> Option<&str> {
    let why = run.record.last_error.as_deref()?;
    FOR_A_PERSON.contains(&why).then_some(why)
}

/// One account whose count of refused sign-ins starts again.
struct Paid {
    account: String,
    /// The entries of the person, for so many sign-ins.
    key: String,
    tries: u32,
}
pub struct Again {
    person: Id,
    at: TimeMs,
    paid: Vec<Paid>,
    /// An administrator wants a new password although the servers refuse the stored one.
    pub repair: bool,
}

impl Again {
    /// None: the last run was good or nothing is in its way, so it is a run like every other. The caller holds
    /// the secret. Too many tries of this person or for an account: refused, and nothing has changed.
    pub fn new(
        app: &App,
        ctx: &Context,
        secret: &str,
        (link, row): (&Link, &ServiceRow),
        repair: bool,
    ) -> Result<Option<Self>, Fail> {
        if link::run_of(app, secret)?.record.last_error.is_none() {
            return match repair {
                true => Err(refuse(
                    "nothing_to_repair",
                    "The last rotation of this secret did not fail.",
                )),
                false => Ok(None),
            };
        }
        let stored = app.services.store.load_secret(secret);
        let stored = stored.map_err(|_| Fail::internal())?;
        let target = work::target(app, row, &link.options())?;
        let kept = stored
            .pending
            .iter()
            .chain(stored.retained.iter().map(|r| &r.fields));
        // As many values as the run may try.
        let values = if kept.clone().next().is_some() { 2 } else { 1 };
        let mut accounts = Vec::new();
        for fields in stored.current.iter().chain(kept) {
            for name in ["username", "alternate_username"] {
                accounts.extend(fields.get(name).map(|v| (v.expose().to_owned(), values)));
            }
        }
        accounts.extend(target.admin.iter().map(|a| (a.username.clone(), 1)));
        accounts.retain(|a| !a.0.is_empty());
        accounts.sort_by_key(|a| (DenyList::fold(&a.0), std::cmp::Reverse(a.1)));
        accounts.dedup_by_key(|a| DenyList::fold(&a.0));

        let mut again = Self {
            person: ctx.actor.id.clone(),
            at: app.now(),
            paid: Vec::new(),
            repair,
        };
        for (account, tries) in accounts {
            if unaccepted(app, &target, &account)? == 0 {
                continue;
            }
            let key = tried_key(row, &account);
            // Counted before the sign-in, as in the check: a stop in between does not give more tries.
            if let Err(f) = take(app, &key, again.at, &again.person, tries) {
                again.undo(app);
                return Err(f);
            }
            again.paid.push(Paid {
                account,
                key,
                tries,
            });
        }
        Ok((repair || !again.paid.is_empty()).then_some(again))
    }

    /// Nothing was started.
    pub fn undo(&self, app: &App) {
        for p in &self.paid {
            self.leave(app, p, 0);
        }
    }

    /// The engine may sign in again.
    pub async fn clear(&self, app: &App, target: &real::Service) -> Result<(), String> {
        for p in &self.paid {
            for t in &target.instances {
                let engine = &app.services.engine;
                let done = engine.clear_sign_ins(target.driver.as_ref(), t, &p.account);
                done.await.map_err(|_| "store".to_owned())?;
            }
        }
        Ok(())
    }

    /// After the run the person has used as many tries as were not accepted. Not known: all stay used.
    pub fn settle(&self, app: &App, target: &real::Service) {
        for p in &self.paid {
            if let Ok(n) = unaccepted(app, target, &p.account) {
                self.leave(app, p, n);
            }
        }
    }

    fn leave(&self, app: &App, p: &Paid, used: u32) {
        if let Err(f) = give_back(app, &p.key, self.at, &self.person, (p.tries, used)) {
            tracing::error!(code = f.code, "tries were not given back");
        }
    }
}

/// The most sign-ins at one server that were not accepted.
fn unaccepted(app: &App, target: &real::Service, account: &str) -> Result<u32, Fail> {
    let mut most = 0;
    for t in &target.instances {
        let key = target.driver.account_key(t, account);
        let all = app.services.store.sign_ins_now(&key);
        most = most.max(all.map_err(|_| Fail::internal())?.unaccepted());
    }
    Ok(most)
}
