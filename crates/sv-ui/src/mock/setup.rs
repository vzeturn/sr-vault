//! "Setting up first, then strict" (ADR 0006) as the mock plays it.

use sv_types::admin::{
    SetupClockRequest, SetupCodeRequest, SetupOwnerRequest, SetupProgress, SetupStep,
};

use super::answer::{NONE, Out, body, ok};
use super::data::Store;
use crate::api::Verb;

const STEPS: [SetupStep; 4] = [
    SetupStep::Shares,
    SetupStep::SecondFactor,
    SetupStep::Reopened,
    SetupStep::SignedInAgain,
];

#[derive(Default)]
pub struct Setup {
    /// `Status::setup_open`.
    pub open: bool,
    /// The steps the mock has seen. `Shares` follows from the typed back shares.
    done: Vec<SetupStep>,
    /// The server may neither restart the machine nor set its clock.
    by_hand: bool,
    /// How far the clock of the server is off.
    pub skew: i64,
}

/// The mock takes any code of the right length. One that starts with "0000" is the wrong one.
fn check(code: &str) -> Result<(), (u16, &'static str)> {
    if code.trim().len() < 8 || code.starts_with("0000") {
        return Err((403, "bad_setup_code"));
    }
    Ok(())
}

/// The scenes in which nobody is signed in yet.
pub fn signed_out(scene: &str) -> bool {
    matches!(
        scene,
        "setup"
            | "sealed"
            | "restoringnew"
            | "signin"
            | "auto"
            | "onlysso"
            | "autosaml"
            | "onlyprovider"
            | "mslink"
            | "mskey"
            | "onlylocal"
            | "lateclock"
            | "finishout"
    )
}

impl Store {
    /// The state a scene starts in.
    pub fn setup_scene(&mut self) {
        use SetupStep::{Reopened, SecondFactor, SignedInAgain};
        let scene = self.scene.clone();
        if scene == "confirm" && self.issue(5, 3).is_ok() {
            self.second.blocked = true;
            // The shares are not confirmed yet, so the setup is still open.
            self.second.setup.open = true;
        }
        if scene == "lateclock" {
            self.second.setup.skew = 5 * 60_000;
        }
        let (done, signed_in): (&[SetupStep], bool) = match scene.as_str() {
            "setup" | "restoringnew" | "factor" | "clock" => (&[], false),
            "restart" | "slowrestart" | "reopen" | "byhand" => (&[SecondFactor], false),
            "again" => (&[SecondFactor, Reopened], false),
            "finish" => (&[SecondFactor, Reopened, SignedInAgain], true),
            // The same after the browser was closed.
            "finishout" => (&[SecondFactor, Reopened, SignedInAgain], false),
            _ => return,
        };
        let setup = &mut self.second.setup;
        setup.open = true;
        setup.done = done.to_vec();
        setup.by_hand = scene == "byhand";
        setup.skew = if scene == "clock" { 5 * 60_000 } else { 0 };
        self.sealed |= scene == "reopen";
        if !signed_in {
            self.me = None;
        }
    }

    fn progress(&self) -> SetupProgress {
        let setup = &self.second.setup;
        let done: Vec<SetupStep> = STEPS
            .into_iter()
            .filter(|s| match s {
                SetupStep::Shares => self.initialised && !self.second.blocked,
                s => setup.done.contains(s),
            })
            .filter(|_| setup.open)
            .collect();
        SetupProgress {
            open: setup.open,
            next: STEPS.into_iter().find(|s| setup.open && !done.contains(s)),
            done,
            can_restart: setup.open && !setup.by_hand,
            can_set_clock: setup.open && !setup.by_hand,
        }
    }

    /// Is the owner still without a second factor?
    pub fn setup_without_factor(&self) -> bool {
        self.second.setup.open && !self.second.setup.done.contains(&SetupStep::SecondFactor)
    }

    fn setup_step(&mut self, step: SetupStep) {
        if self.second.setup.open && !self.second.setup.done.contains(&step) {
            self.second.setup.done.push(step);
        }
    }

    /// The owner signed in with a second factor.
    pub fn setup_signed_in(&mut self) {
        if self.second.setup.done.contains(&SetupStep::Reopened) {
            self.setup_step(SetupStep::SignedInAgain);
        } else {
            self.setup_step(SetupStep::SecondFactor);
        }
    }

    /// The last share opened the vault.
    pub fn setup_opened(&mut self) {
        if self.second.setup.done.contains(&SetupStep::SecondFactor) {
            self.setup_step(SetupStep::Reopened);
        }
    }

    pub fn setup_routes(&mut self, verb: Verb, rest: &[&str], json: &str, now: i64) -> Out {
        if verb == Verb::Get && rest == ["progress"] {
            return ok(&self.progress());
        }
        if verb != Verb::Post {
            return Err((404, "not_found"));
        }
        if !self.second.setup.open {
            return Err((409, "conflict"));
        }
        match rest {
            ["owner"] => {
                check(&body::<SetupOwnerRequest>(json)?.setup_code)?;
                self.me = None;
                let done = &mut self.second.setup.done;
                done.retain(|s| *s == SetupStep::Reopened);
            }
            ["clock"] => {
                let r: SetupClockRequest = body(json)?;
                check(&r.setup_code)?;
                if self.second.setup.by_hand {
                    return Err((409, "conflict"));
                }
                self.second.setup.skew = r.time.saturating_sub(now);
            }
            ["again"] => {
                check(&body::<SetupCodeRequest>(json)?.setup_code)?;
                (self.initialised, self.sealed, self.shares_given) = (false, true, 0);
                (self.me, self.second.blocked) = (None, false);
                self.second.setup.done.clear();
                self.second.away = super::second::AWAY;
            }
            ["restart"] => {
                check(&body::<SetupCodeRequest>(json)?.setup_code)?;
                if self.second.setup.by_hand {
                    return Err((409, "conflict"));
                }
                (self.me, self.sealed, self.shares_given) = (None, true, 0);
                if self.scene == "slowrestart" {
                    self.scene = "offline".to_owned();
                }
            }
            ["finish"] => {
                if self.me.is_none() {
                    return Err((401, "unauthenticated"));
                }
                if self.progress().next.is_some() {
                    return Err((409, "setup_not_finished"));
                }
                self.second.setup.open = false;
            }
            _ => return Err((404, "not_found")),
        }
        NONE
    }
}
