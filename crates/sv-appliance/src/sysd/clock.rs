//! Sets the clock while the vault is set up. A clock that is hours wrong gives no six digits that fit, and before the first
//! sign-in nobody can enter a time server.
use super::core::{Answer, Core, done, error};
use super::note;
use crate::cmd::Runner;
use crate::proto::{CLOCK_FROM_MS, CLOCK_UNTIL_MS, ErrorCode};
use nix::sys::time::TimeSpec;
use nix::time::ClockId;

const SYNC: &str = "systemd-timesyncd.service";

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
        let set = self.step(time);
        self.systemctl(&["clean", "--what=state", SYNC]);
        self.systemctl(&["start", SYNC]);
        if set.is_err() {
            self.event("system.clock", by, false, "the system refused it".into());
            return Err(error(ErrorCode::Failed, "the clock was not set"));
        }
        // Without it the clock is wrong again after the restart that the setup asks for.
        let kept = self
            .runner
            .run("hwclock", &["--systohc", "--utc"], None)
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

    fn systemctl(&self, args: &[&str]) {
        if self.runner.run("systemctl", args, None).is_err() {
            note("the service of the time servers did not follow the clock");
        }
    }
}
