//! What the rules look at: the valid facts, combined over several servers and several browsers.
use crate::Values;
use crate::facts::{Check, Fact, Fault, Hypervisor, Observation, Seen, Source, Why};
use crate::results::{Limits, newest, seconds, valid_now};
use sv_types::TimeMs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Yes,
    No,
    /// Some say yes, others no.
    Mixed,
    /// Nobody could say. Never the same as yes.
    Unknown,
    NotNeeded,
}
use Verdict::{Mixed, No, NotNeeded, Unknown, Yes};

pub struct View<'a> {
    seen: Vec<&'a Observation>,
    pub limits: &'a Limits,
}

impl<'a> View<'a> {
    pub fn new(all: &'a [Observation], now: TimeMs, limits: &'a Limits) -> Self {
        let mut seen = newest(all);
        seen.retain(|o| valid_now(o, now).is_ok());
        Self { seen, limits }
    }

    pub fn of(&self, check: Check) -> impl Iterator<Item = &'a Observation> + '_ {
        self.seen.iter().copied().filter(move |o| o.check == check)
    }

    /// A fault counts as no, "not tested" does not count.
    fn count(&self, check: Check, good: impl Fn(&Fact) -> bool) -> (usize, usize, bool) {
        let (mut yes, mut no, mut not_needed) = (0, 0, false);
        for o in self.of(check) {
            match &o.seen {
                Seen::Fact(f) if good(f) => yes += 1,
                Seen::Fact(_) | Seen::Fault(_) => no += 1,
                Seen::NotTested(_) => {}
                Seen::NotNeeded => not_needed = true,
            }
        }
        (yes, no, not_needed)
    }

    /// Do all agree?
    pub fn all(&self, check: Check, good: impl Fn(&Fact) -> bool) -> Verdict {
        match self.count(check, good) {
            (0, 0, true) => NotNeeded,
            (0, 0, false) => Unknown,
            (_, 0, _) => Yes,
            (0, _, _) => No,
            _ => Mixed,
        }
    }

    /// Is one enough?
    pub fn any(&self, check: Check) -> Verdict {
        match self.count(check, |_| true) {
            (0, 0, true) => NotNeeded,
            (0, 0, false) => Unknown,
            (0, _, _) => No,
            _ => Yes,
        }
    }

    pub fn has_fault(&self, check: Check, faults: &[Fault]) -> bool {
        self.of(check)
            .any(|o| matches!(o.seen, Seen::Fault(f) if faults.contains(&f)))
    }

    /// Browsers never decide this one.
    pub fn no_time_source(&self) -> bool {
        let none = Seen::NotTested(Why::NoTimeSource);
        self.of(Check::TimeServer)
            .any(|o| o.from != Source::Browser && o.seen == none)
    }

    pub fn time(&self) -> Verdict {
        let from_vault = |check| {
            self.of(check)
                .filter(|o| o.from != Source::Browser)
                .filter_map(|o| match o.seen {
                    Seen::Fact(
                        Fact::TimeServer { offset_ms, .. }
                        | Fact::DirectoryClock { offset_ms }
                        | Fact::MsClock { offset_ms },
                    ) => Some(offset_ms.saturating_abs() <= self.limits.max_offset_ms),
                    _ => None,
                })
                .collect::<Vec<bool>>()
        };
        // Time servers first; without an answer of theirs, the clocks of other servers.
        let mut clocks = from_vault(Check::TimeServer);
        if clocks.is_empty() {
            clocks = from_vault(Check::DirectoryClock);
            clocks.extend(from_vault(Check::MsClock));
        }
        let good = clocks.iter().filter(|g| **g).count();
        let bad = clocks.len() - good;
        match (good, bad) {
            (0, 0) => Unknown,
            // One wrong server out of three or more does not decide.
            (g, b) if g > b => Yes,
            (g, b) if b > g => No,
            _ => Mixed,
        }
    }

    pub fn directory_clock(&self) -> Verdict {
        let limit = self.limits.max_offset_ms;
        self.all(Check::DirectoryClock, |f| {
            matches!(f, Fact::DirectoryClock { offset_ms } if offset_ms.saturating_abs() <= limit)
        })
    }

    pub fn machine(&self) -> Verdict {
        let l = self.limits;
        let parts = [
            self.all(Check::Processor, |f| {
                matches!(f, Fact::Processor { aes: true, .. })
            }),
            self.all(
                Check::Cores,
                |f| matches!(f, Fact::Cores { count } if *count >= l.min_cores),
            ),
            self.all(
                Check::Memory,
                |f| matches!(f, Fact::Memory { mib } if *mib >= l.min_memory_mib),
            ),
            self.all(
                Check::DiskSize,
                |f| matches!(f, Fact::DiskSize { gib } if *gib >= l.min_disk_gib),
            ),
        ];
        if parts.iter().any(|p| matches!(p, No | Mixed)) {
            No
        } else if parts.iter().all(|p| *p == Yes) {
            Yes
        } else {
            Unknown
        }
    }

    pub fn microsoft_page(&self) -> Verdict {
        let page = self.all(Check::MsSignInPage, |f| {
            matches!(f, Fact::MsSignInPage { reachable: true })
        });
        // One browser says it is blocked, but a sign-in passed: it depends on the network.
        if page == No && self.microsoft_test() == Yes {
            Mixed
        } else {
            page
        }
    }
    pub fn microsoft_keys(&self) -> Verdict {
        self.all(
            Check::MsKeys,
            |f| matches!(f, Fact::MsKeys { count } if *count > 0),
        )
    }
    pub fn microsoft_tenant(&self) -> Verdict {
        self.all(Check::MsTenant, |f| {
            matches!(f, Fact::MsTenant { found: true })
        })
    }
    /// Yes only from the vault, which checked the token. Newer than any failure in a browser.
    pub fn microsoft_test(&self) -> Verdict {
        let passed = self
            .of(Check::MsTestSignIn)
            .filter(|o| matches!(o.seen, Seen::Fact(_)))
            .map(|o| o.at)
            .max();
        let failed = self
            .of(Check::MsTestSignIn)
            .filter(|o| matches!(o.seen, Seen::Fault(_)))
            .map(|o| (o.at, o.from))
            .max();
        match (passed, failed) {
            (None, None) => Unknown,
            (Some(_), None) => Yes,
            // A browser cannot take back what the vault has proved.
            (Some(p), Some((f, from))) if p >= f || from == Source::Browser => Yes,
            _ => No,
        }
    }
    pub fn vault_direct(&self) -> bool {
        self.of(Check::MsVaultDirect)
            .any(|o| matches!(o.seen, Seen::Fact(Fact::MsVaultDirect { keys }) if keys > 0))
    }
    pub fn vault_proxy(&self) -> bool {
        self.of(Check::MsVaultProxy)
            .any(|o| matches!(o.seen, Seen::Fact(Fact::MsVaultProxy { keys }) if keys > 0))
    }

    /// Encrypted at all: LDAPS or StartTLS on one server.
    pub fn directory(&self) -> Verdict {
        match (self.any(Check::Ldaps), self.any(Check::StartTls)) {
            (Yes, _) | (_, Yes) => Yes,
            (NotNeeded, _) => NotNeeded,
            (No, _) => No,
            _ => Unknown,
        }
    }
    /// Servers that answer with encryption and a certificate that is trusted.
    pub fn directory_servers(&self) -> usize {
        let mut hosts: Vec<&str> = [Check::Ldaps, Check::StartTls]
            .into_iter()
            .flat_map(|c| self.of(c))
            .filter(|o| matches!(o.seen, Seen::Fact(_)))
            .filter_map(|o| o.target.as_deref())
            .map(|t| t.rsplit_once(':').map_or(t, |(h, _)| h))
            .collect();
        hosts.sort_unstable();
        hosts.dedup();
        hosts.len()
    }
    pub fn controllers(&self) -> Option<u32> {
        self.of(Check::Controllers)
            .filter_map(|o| match o.seen {
                Seen::Fact(Fact::Controllers { count }) => Some(count),
                _ => None,
            })
            .max()
    }

    /// A person besides the break-glass account can get in, and the vault has seen it work.
    pub fn way_in(&self) -> Verdict {
        let directory = match (self.directory(), self.any(Check::ServiceAccount)) {
            (Yes, Yes) => Yes,
            (No | NotNeeded, _) | (_, No) => No,
            _ => Unknown,
        };
        match (self.microsoft_test(), directory) {
            (Yes, _) | (_, Yes) => Yes,
            (Unknown, _) | (_, Unknown) => Unknown,
            _ => No,
        }
    }

    pub fn number(&self, check: Check) -> Option<u32> {
        self.of(check).find_map(|o| match o.seen {
            Seen::Fact(
                Fact::Administrators { count }
                | Fact::Approvers { count }
                | Fact::BreakGlass { enrolled: count },
            ) => Some(count),
            _ => None,
        })
    }

    pub fn hypervisor(&self) -> Option<Hypervisor> {
        self.of(Check::Hypervisor).find_map(|o| match o.seen {
            Seen::Fact(Fact::Hypervisor { found }) => Some(found),
            _ => None,
        })
    }

    /// Values for the texts of the rules.
    pub fn values(&self) -> Values {
        let mut v = Values::new();
        let mut put = |k: &str, val: String| {
            v.insert(k.into(), val);
        };
        let offsets = [Check::TimeServer, Check::DirectoryClock, Check::MsClock]
            .into_iter()
            .find_map(|c| {
                self.of(c)
                    .filter(|o| o.from != Source::Browser)
                    .filter_map(|o| match o.seen {
                        Seen::Fact(
                            Fact::TimeServer { offset_ms, .. }
                            | Fact::DirectoryClock { offset_ms }
                            | Fact::MsClock { offset_ms },
                        ) => Some(offset_ms),
                        _ => None,
                    })
                    .max_by_key(|o| o.saturating_abs())
            });
        if let Some(o) = offsets {
            put("seconds", seconds(o));
        }
        put("limit", seconds(self.limits.max_offset_ms));
        put("cores", self.limits.min_cores.to_string());
        put(
            "memory",
            self.limits.min_memory_mib.div_ceil(1024).to_string(),
        );
        put("disk", self.limits.min_disk_gib.to_string());
        for (name, check) in [
            ("administrators", Check::Administrators),
            ("approvers", Check::Approvers),
        ] {
            if let Some(n) = self.number(check) {
                put(name, n.to_string());
            }
        }
        for o in self.of(Check::KeyShares) {
            if let Seen::Fact(Fact::KeyShares { confirmed, total }) = o.seen {
                put("confirmed", confirmed.to_string());
                put("shares", total.to_string());
            }
        }
        for o in self.of(Check::CertExpiry) {
            if let Seen::Fact(Fact::CertExpiry { days }) = o.seen {
                put("days", days.max(0).to_string());
            }
        }
        for o in self.of(Check::Services) {
            if let Seen::Fact(Fact::Services { needs_check, .. }) = o.seen {
                put("waiting", needs_check.to_string());
            }
        }
        v
    }
}
