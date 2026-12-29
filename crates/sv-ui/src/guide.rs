//! The guide "Setting up" (docs/adr/0006): which step it is at, what the page holds for it, and the clock.
use std::cell::RefCell;
use sv_types::Status;
use sv_types::admin::{SetupProgress, SetupStep};
use zeroize::Zeroizing;

/// The step on the screen.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum At {
    /// The server has not said yet. Never a reason to show the open vault.
    Wait,
    Keys,
    Shares,
    Factor,
    Restart,
    SignIn,
    Finish,
}

pub const STEPS: u8 = 6;

impl At {
    /// Counted from 1. None: not known yet.
    pub fn number(self) -> Option<u8> {
        match self {
            At::Wait => None,
            At::Keys => Some(1),
            At::Shares => Some(2),
            At::Factor => Some(3),
            At::Restart => Some(4),
            At::SignIn => Some(5),
            At::Finish => Some(6),
        }
    }
}

/// `typing_back`: the page knows that the shares were not typed back.
pub fn at(initialised: bool, typing_back: bool, progress: Option<&SetupProgress>) -> At {
    if !initialised {
        return At::Keys;
    }
    if typing_back {
        return At::Shares;
    }
    match progress {
        Some(p) if p.open => match p.next {
            Some(SetupStep::Shares) => At::Shares,
            Some(SetupStep::SecondFactor) => At::Factor,
            Some(SetupStep::Reopened) => At::Restart,
            Some(SetupStep::SignedInAgain) => At::SignIn,
            None => At::Finish,
        },
        _ => At::Wait,
    }
}

/// Looks at the server, three seconds apart, before the page stops counting on it coming back by itself.
pub const SLOW_AFTER_LOOKS: u32 = 20;

pub fn waited_long(looks: u32) -> bool {
    looks >= SLOW_AFTER_LOOKS
}

/// Six digit codes stop fitting around this difference.
pub const CLOCK_SLACK_MS: i64 = 30_000;

/// Server time minus browser time, when it is more than the slack. A server without a time says nothing.
pub fn clock_off(server: i64, here: i64) -> Option<i64> {
    if server <= 0 || here <= 0 {
        return None;
    }
    let diff = server.saturating_sub(here);
    (diff.unsigned_abs() > CLOCK_SLACK_MS.unsigned_abs()).then_some(diff)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unit {
    Seconds,
    Minutes,
    Hours,
    Days,
}

/// A difference of time in the largest unit that still says something.
pub fn span(ms: i64) -> (u64, Unit) {
    let s = (ms.unsigned_abs() + 500) / 1000;
    let nearest = |unit: u64| (s + unit / 2) / unit;
    match s {
        0..=119 => (s, Unit::Seconds),
        120..=7_199 => (nearest(60), Unit::Minutes),
        7_200..=172_799 => (nearest(3600), Unit::Hours),
        _ => (nearest(86_400), Unit::Days),
    }
}

/// What the person typed and the later steps need again. In memory only: a reload forgets it.
#[derive(Default)]
struct Held {
    code: Zeroizing<String>,
    owner: Option<(Zeroizing<String>, Zeroizing<String>)>,
}

thread_local! {
    static HELD: RefCell<Held> = RefCell::default();
}

pub fn hold_code(code: &str) {
    HELD.with_borrow_mut(|h| h.code = Zeroizing::new(code.trim().to_owned()));
}

pub fn hold_owner(name: &str, password: &str) {
    HELD.with_borrow_mut(|h| {
        h.owner = Some((
            Zeroizing::new(name.trim().to_owned()),
            Zeroizing::new(password.to_owned()),
        ));
    });
}

/// Empty when it is not held.
pub fn held_code() -> Zeroizing<String> {
    HELD.with_borrow(|h| h.code.clone())
}

pub fn held_owner() -> Option<(Zeroizing<String>, Zeroizing<String>)> {
    HELD.with_borrow(|h| h.owner.clone())
}

/// A password that the server refused is not tried again.
pub fn forget_owner() {
    HELD.with_borrow_mut(|h| h.owner = None);
}

/// Whether the first steps are over, or another vault took the place of this one: `before` is what the page knew.
/// The restart in the middle of the steps is neither: the vault is sealed then, and its setup is still open.
pub fn over(before: Option<&Status>, now: &Status) -> bool {
    match now.initialised {
        true => !now.setup_open || now.recovery.is_some(),
        false => before.is_some_and(|b| b.initialised),
    }
}

/// After the finish, after starting again and after a restore, in this page or in another one: everything is wiped.
pub fn forget() {
    HELD.with_borrow_mut(|h| *h = Held::default());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn progress(open: bool, next: Option<SetupStep>) -> SetupProgress {
        SetupProgress {
            open,
            done: vec![],
            next,
            can_restart: true,
            can_set_clock: true,
        }
    }

    #[test]
    fn each_answer_of_the_server_has_its_step() {
        use SetupStep::*;
        assert_eq!(at(false, false, None), At::Keys);
        assert_eq!(at(true, true, None), At::Shares);
        for (next, want) in [
            (Some(Shares), At::Shares),
            (Some(SecondFactor), At::Factor),
            (Some(Reopened), At::Restart),
            (Some(SignedInAgain), At::SignIn),
            (None, At::Finish),
        ] {
            assert_eq!(at(true, false, Some(&progress(true, next))), want);
        }
        // Not read yet, or closed: never a step, never the finish.
        assert_eq!(at(true, false, None), At::Wait);
        assert_eq!(at(true, false, Some(&progress(false, None))), At::Wait);
    }

    #[test]
    fn a_wait_is_long_after_a_minute() {
        assert!(!waited_long(0));
        assert!(!waited_long(SLOW_AFTER_LOOKS - 1));
        assert!(waited_long(SLOW_AFTER_LOOKS));
        assert!(waited_long(u32::MAX));
    }

    #[test]
    fn clock_is_named_only_beyond_thirty_seconds() {
        let now = 1_800_000_000_000;
        assert_eq!(clock_off(now + 30_000, now), None);
        assert_eq!(clock_off(now - 30_000, now), None);
        assert_eq!(clock_off(now + 30_001, now), Some(30_001));
        assert_eq!(clock_off(now - 3_600_000, now), Some(-3_600_000));
        assert_eq!(clock_off(0, now), None);
        assert_eq!(span(-45_000), (45, Unit::Seconds));
        assert_eq!(span(29_000), (29, Unit::Seconds));
        assert_eq!(span(-31_000), (31, Unit::Seconds));
        assert_eq!(span(90_000), (90, Unit::Seconds));
        // Five minutes apart, seen a moment short of it, is still five.
        for ms in [299_000, 299_600, 300_000, 301_000] {
            assert_eq!(span(ms), (5, Unit::Minutes), "{ms}");
            assert_eq!(span(-ms), (5, Unit::Minutes), "-{ms}");
        }
        assert_eq!(span(3 * 3_600_000 - 1_000), (3, Unit::Hours));
        assert_eq!(span(600_000), (10, Unit::Minutes));
        assert_eq!(span(3 * 3_600_000), (3, Unit::Hours));
        assert_eq!(span(400 * 86_400_000), (400, Unit::Days));
    }

    #[test]
    fn what_is_held_is_gone_after_forget() {
        hold_code(" 1111-2222 ");
        hold_owner(" owner ", "made-up password 1");
        assert_eq!(held_code().as_str(), "1111-2222");
        assert_eq!(held_owner().map(|o| o.0.to_string()), Some("owner".into()));
        forget_owner();
        assert!(held_owner().is_none());
        assert_eq!(held_code().as_str(), "1111-2222");
        forget();
        assert!(held_code().is_empty());
    }
}
