//! Wrong sign-ins of machines slow their address down. The secret of a machine is random and long, so nobody guesses it:
//! this keeps the work and the refusals small. A role never waits because of what somebody else sends in its name, and
//! an address from which somebody signed in not long ago does not wait at all, so a stranger behind the same address
//! translation cannot keep a known application out. The rate of sign-ins holds for it as for the others.
use crate::limits::{Known, counted};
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
        if known.holds(counted(ip), Instant::now()) {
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use sv_auth::clock::ManualClock;
    use sv_auth::error::Refusal;

    fn wrong() -> Result<(), AuthError> {
        Err(Refusal::BadCredentials.into())
    }

    #[test]
    fn wrong_tries_make_only_their_address_wait() {
        let clock = Arc::new(ManualClock::new(1_800_000_000_000));
        let t = MachineTries::new(clock.clone()).unwrap();
        let known = Known::default();
        let (a, b): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let waits = |r| matches!(r, Err(AuthError::Throttled { .. }));
        let mut looked_at = 0;
        for _ in 0..4000 {
            let r = t.run(&known, a, || {
                looked_at += 1;
                wrong()
            });
            assert!(r.is_err());
        }
        assert_eq!(looked_at, 21);
        assert!(waits(t.run(&known, a, || Ok(()))));
        assert!(t.run(&known, b, || Ok(())).is_ok());
        // Good sign-ins and failures of the storage never count.
        for _ in 0..100 {
            t.run(&known, b, || Ok(())).unwrap();
            let r = t.run(&known, b, || Err::<(), _>(AuthError::Internal("test")));
            assert!(matches!(r, Err(AuthError::Internal(_))));
        }
        // At most a minute, however long somebody goes on.
        for _ in 0..100 {
            clock.advance(60_000);
            let _ = t.run(&known, a, wrong);
        }
        clock.advance(60_000);
        assert!(t.run(&known, a, || Ok(())).is_ok());
        known.add(a, Instant::now());
        for _ in 0..100 {
            assert!(!waits(t.run(&known, a, wrong)));
        }
        assert!(t.run(&known, a, || Ok(())).is_ok());
    }
}
