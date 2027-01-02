//! The checks that touch the machine and the network (feature `checks`).
//!
//! 1. [`Checker::plan`] looks the names up and says which addresses it would contact. Show them.
//! 2. After the click, [`Checker::start`] runs the plan. It contacts only the shown addresses, opens the
//!    outbound rule for each one through [`Outbound`] and closes it again, whatever happens.
//!
//! The server keeps the [`Plan`] itself; it cannot be read from JSON, so nobody can change it.
mod capped;
pub mod certificate;
mod directory;
mod ldap;
pub mod machine;
mod microsoft;
mod network;
mod ntp;
pub mod outbound;
pub mod plan;
pub mod run;
pub mod sftp;
mod syslog;
pub mod target;
mod tls;
pub mod wire;

pub use microsoft::Cloud;
pub use outbound::{Outbound, OutboundError, OutboundRule, Protocol};
pub use plan::{Caller, Plan, PlannedTarget, Request};
pub use run::{Checker, CheckerConfig, Refused, Run, RunReport};
pub use sftp::SftpLogin;
pub use wire::{ServiceHost, SystemWire, Wire};

use crate::facts::{Check, Fact, Fault, Observation, Seen, Source, Why};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use sv_types::TimeMs;

pub(crate) fn now_ms() -> TimeMs {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    TimeMs::try_from(d.as_millis()).unwrap_or(TimeMs::MAX)
}

/// Waits for one step, at most as long as this.
pub(crate) const STEP: Duration = Duration::from_secs(5);

pub(crate) async fn within<T>(
    limit: Duration,
    work: impl Future<Output = Result<T, Fault>>,
) -> Result<T, Fault> {
    tokio::time::timeout(limit, work)
        .await
        .unwrap_or(Err(Fault::TimedOut))
}

/// What a check needs to work and to write down what it saw.
#[derive(Clone)]
pub(crate) struct Bench {
    pub wire: Arc<dyn Wire>,
    pub from: Source,
    pub target: Option<String>,
    started: std::time::Instant,
}

impl Bench {
    pub fn new(wire: Arc<dyn Wire>, from: Source, target: Option<String>) -> Self {
        Self {
            wire,
            from,
            target,
            started: std::time::Instant::now(),
        }
    }
    pub fn saw(&self, check: Check, seen: Seen) -> Observation {
        let mut o = Observation::new(check, self.from, now_ms(), seen);
        o.target.clone_from(&self.target);
        o.took_ms = u32::try_from(self.started.elapsed().as_millis()).unwrap_or(u32::MAX);
        o
    }
    pub fn fact(&self, fact: Fact) -> Observation {
        self.saw(fact.check(), Seen::Fact(fact))
    }
    pub fn fault(&self, check: Check, fault: Fault) -> Observation {
        self.saw(check, Seen::Fault(fault))
    }
    pub fn not_tested(&self, check: Check, why: Why) -> Observation {
        self.saw(check, Seen::NotTested(why))
    }
}
