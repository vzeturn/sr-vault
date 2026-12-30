//! Wrong sign-ins of machines slow their address down. The secret of a machine is random and long, so nobody guesses it:
//! this keeps the work and the refusals small. A role never waits because of what somebody else sends in its name, and
//! an address from which somebody signed in not long ago does not wait at all, so a stranger behind the same address
//! translation cannot keep a known application out. The rate of sign-ins holds for it as for the others.
use crate::limits::Known;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;
use sv_auth::throttle::{Throttle, ThrottleConfig};
use sv_auth::{AuthError, Clock};

const CONFIG: ThrottleConfig = ThrottleConfig {
    account_free: u32::MAX,
    ip_free: 20,
    base_ms: 1_000,
    account_max_ms: 0,
    ip_max_ms: 60_000,
    forget_ms: 10 * 60_000,
    known_ms: 0,
    capacity: 50_000,
};

pub struct MachineTries(Throttle);

impl MachineTries {
    pub fn new(clock: Arc<dyn Clock>) -> Result<Self, AuthError> {
        Throttle::new(CONFIG, clock).map(Self)
    }

    /// Runs one check of credentials, or refuses without it.
    pub fn run<T>(
        &self,
        known: &Known,
        ip: IpAddr,
        check: impl FnOnce() -> Result<T, AuthError>,
    ) -> Result<T, AuthError> {
        if known.holds(ip, Instant::now()) {
            return check();
        }
        let attempt = self.0.begin("machine", ip)?;
        let found = check();
        // A storage that fails is not the fault of the caller.
        if !matches!(found, Err(AuthError::Refused(_))) {
            self.0.succeeded(attempt);
        }
        found
    }
}
