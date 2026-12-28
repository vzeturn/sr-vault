//! Sets the clock while the vault is set up. A clock that is hours wrong gives no six digits that fit, and before the first
//! sign-in nobody can enter a time server.
use super::core::{Answer, Core, done, error};
use super::note;
use crate::cmd::Runner;
use crate::proto::{CLOCK_FROM_MS, CLOCK_UNTIL_MS, ErrorCode};
use nix::sys::time::TimeSpec;
use nix::time::ClockId;
use std::io::ErrorKind;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SYNC: &str = "systemd-timesyncd.service";
/// The start of the service and a slow machine; less than what the six digits forgive.
const MAY_BE_OFF: Duration = Duration::from_secs(10);

/// Whether the clock, `passed` after it was set to `wanted`, is still where it belongs. Both in milliseconds since 1970.
fn stayed(wanted: i64, passed: Duration, now: i64) -> bool {
    let passed = i64::try_from(passed.as_millis()).unwrap_or(i64::MAX);
    u128::from(now.abs_diff(wanted.saturating_add(passed))) <= MAY_BE_OFF.as_millis()
}

impl<R: Runner> Core<R> {
    /// Only while the setup is open: afterwards the time is a matter of the time servers in the settings.
    pub(super) fn set_clock(&mut self, by: &str, time: i64) -> Answer {
        if self.setup_code().is_none() {
            return Err(error(ErrorCode::Denied, "the setup is finished"));
        }
        if !(CLOCK_FROM_MS..CLOCK_UNTIL_MS).contains(&time) {
            self.event("system.clock", by, false, "not a possible time".into());
            return Err(error(ErrorCode::Invalid, "this is not a possible time"));
        }
        // The service of the time servers keeps the last time it saw and moves the clock there at its next start: it
        // would undo a step back. With time servers in the settings it goes on to correct the clock afterwards.
        self.systemctl(&["stop", SYNC]);
        let since = Instant::now();
        let set = self.step(time);
        self.forget_kept_time();
        self.systemctl(&["start", SYNC]);
        // Never "done" for a clock that something has moved back: the person would look for the fault in the phone.
        let refused = match set {
            Err(_) => Some("the system refused it"),
            Ok(()) if self.live && !stayed(time, since.elapsed(), now()) => {
                Some("something moved the clock back")
            }
            Ok(()) => None,
        };
        if let Some(why) = refused {
            self.event("system.clock", by, false, why.into());
            return Err(error(ErrorCode::Failed, "the clock was not set"));
        }
        // Without it the clock is wrong again after the restart that the setup asks for. /etc cannot be written, so hwclock
        // must not keep its notes there.
        let args = ["--systohc", "--utc", "--noadjfile"];
        let kept = self
            .runner
            .run("hwclock", &args, None)
            .inspect_err(|e| note(&format!("the hardware clock was not set: {e}")))
            .is_ok();
        let detail = if kept {
            ""
        } else {
            "the hardware clock was not set"
        };
        self.event("system.clock", by, true, detail.into());
        done()
    }

    fn step(&self, time: i64) -> nix::Result<()> {
        if !self.live {
            return Ok(());
        }
        let (seconds, rest) = (time.div_euclid(1000), time.rem_euclid(1000));
        ClockId::CLOCK_REALTIME.set_time(TimeSpec::new(seconds, rest * 1_000_000))
    }

    /// "systemctl clean" does not work for this service on the machine, so the file goes by itself.
    fn forget_kept_time(&self) {
        match std::fs::remove_file(&self.paths.kept_time) {
            Err(e) if e.kind() != ErrorKind::NotFound => {
                note(&format!("the time that was kept is still there: {e}"));
            }
            _ => {}
        }
    }

    fn systemctl(&self, args: &[&str]) {
        if let Err(e) = self.runner.run("systemctl", args, None) {
            note(&format!(
                "the service of the time servers did not follow the clock: {e}"
            ));
        }
    }
}

fn now() -> i64 {
    // A clock before 1970 is never where it belongs.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

#[test]
fn a_clock_that_was_moved_back_is_not_taken_for_set() {
    const AT: i64 = 1_800_000_000_000;
    let second = Duration::from_secs(1);
    for (now, right) in [
        (AT + 1000, true),
        (AT + 9000, true),
        (AT - 8000, true),
        // Seven hours ahead again, as the time service left it.
        (AT + 7 * 3_600_000, false),
        (AT - 7 * 3_600_000, false),
        (AT + 12_000, false),
        (0, false),
        (i64::MIN, false),
        (i64::MAX, false),
    ] {
        assert_eq!(stayed(AT, second, now), right, "{now}");
    }
    assert!(!stayed(i64::MAX, Duration::MAX, 0));
}
