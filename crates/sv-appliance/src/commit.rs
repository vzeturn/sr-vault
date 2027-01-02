//! Commit-confirm: a change holds only when somebody confirms it, otherwise the old settings return.
//!
//! Files in the state directory: `config.json` (confirmed), `config.prev.json` (the one before), `pending.json` (waiting).
//! At a start the confirmed file is used, so a power cut in the window needs no action to return.
use crate::config::SystemConfig;
use crate::store;
use crate::values::Invalid;
use serde::{Deserialize, Serialize};
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;

pub const WINDOW_MS: u64 = 120_000;

pub trait Host {
    fn apply(&mut self, c: &SystemConfig) -> Result<(), String>;
    /// Time since the machine started, counts through sleep, does not follow changes of the clock.
    fn boot_ms(&self) -> u64;
    fn boot_id(&self) -> String;
    fn wall_ms(&self) -> i64;
    fn new_id(&self) -> Result<String, String>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub change_id: String,
    pub config: SystemConfig,
    pub confirm_before: i64,
    boot_id: String,
    deadline_ms: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum CommitError {
    #[error("{0}")]
    Invalid(#[from] Invalid),
    #[error("another change is waiting for its confirmation")]
    Busy,
    #[error("there is no such change waiting; the time may be over")]
    NoSuchChange,
    #[error("the confirmation did not come over the new address")]
    WrongAddress,
    #[error("the settings could not be applied, the old ones are back: {0}")]
    Apply(String),
    #[error("the settings could not be saved: {0}")]
    Store(#[from] io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Time over, helper restarted too late, or a new start of the machine.
    Returned { change_id: String },
    /// A confirmed change whose last step was cut off by a crash.
    Finished { change_id: String },
    /// The settings file was damaged and the copy before it is in use.
    Recovered,
}

#[derive(Debug)]
pub struct Commit {
    dir: PathBuf,
    committed: SystemConfig,
    pending: Option<Pending>,
    /// The old settings must be applied (again).
    returning: bool,
}

impl Commit {
    /// Reads the files and applies the right settings.
    pub fn load<H: Host>(dir: PathBuf, host: &mut H) -> io::Result<(Self, Vec<Outcome>)> {
        let mut events = Vec::new();
        let read = |name: &str| {
            store::read_json::<SystemConfig>(&dir.join(name)).and_then(|c| match c {
                Some(c) => c.check().map(|()| Some(c)).map_err(io::Error::other),
                None => Ok(None),
            })
        };
        let committed = match read("config.json") {
            Ok(Some(c)) => c,
            _ => {
                let c = read("config.prev.json")?
                    .ok_or_else(|| io::Error::other("no usable settings file"))?;
                events.push(Outcome::Recovered);
                c
            }
        };
        // A damaged pending file means only that nothing was confirmed.
        let pending = store::read_json::<Pending>(&dir.join("pending.json")).unwrap_or(None);
        let mut s = Self {
            dir,
            committed,
            pending: None,
            returning: false,
        };
        match pending {
            Some(p) if p.config == s.committed => {
                store::remove(&s.pending_path())?;
                events.push(Outcome::Finished {
                    change_id: p.change_id,
                });
                s.returning = true;
            }
            Some(p)
                if p.boot_id == host.boot_id()
                    && host.boot_ms() < p.deadline_ms
                    && p.config.check().is_ok() =>
            {
                let done = host.apply(&p.config);
                s.pending = Some(p);
                if done.is_err() {
                    events.extend(s.give_back(host));
                }
                return Ok((s, events));
            }
            other => {
                s.returning = true;
                store::remove(&s.pending_path())?;
                if let Some(p) = other {
                    events.push(Outcome::Returned {
                        change_id: p.change_id,
                    });
                }
            }
        }
        s.retry(host);
        Ok((s, events))
    }

    fn pending_path(&self) -> PathBuf {
        self.dir.join("pending.json")
    }
    pub fn committed(&self) -> &SystemConfig {
        &self.committed
    }
    pub fn pending(&self) -> Option<&Pending> {
        self.pending.as_ref()
    }
    /// The settings in use now.
    pub fn active(&self) -> &SystemConfig {
        self.pending.as_ref().map_or(&self.committed, |p| &p.config)
    }
    /// False while the last attempt to apply the settings failed.
    pub fn applied(&self) -> bool {
        !self.returning
    }

    pub fn begin<H: Host>(
        &mut self,
        host: &mut H,
        config: SystemConfig,
    ) -> Result<Pending, CommitError> {
        config.check()?;
        if self.pending.is_some() {
            return Err(CommitError::Busy);
        }
        let p = Pending {
            change_id: host.new_id().map_err(CommitError::Apply)?,
            config,
            confirm_before: host.wall_ms() + WINDOW_MS as i64,
            boot_id: host.boot_id(),
            deadline_ms: host.boot_ms() + WINDOW_MS,
        };
        // On disk first: when the helper dies while it applies, the next start knows what to undo.
        store::write_json(&self.pending_path(), &p)?;
        self.pending = Some(p.clone());
        if let Err(e) = host.apply(&p.config) {
            self.give_back(host);
            return Err(CommitError::Apply(e));
        }
        Ok(p)
    }

    /// For somebody at the console: holds at once.
    pub fn set_now<H: Host>(
        &mut self,
        host: &mut H,
        config: SystemConfig,
    ) -> Result<(), CommitError> {
        config.check()?;
        if self.pending.is_some() {
            return Err(CommitError::Busy);
        }
        if let Err(e) = host.apply(&config) {
            self.returning = true;
            self.retry(host);
            return Err(CommitError::Apply(e));
        }
        self.save(config)
    }

    /// `local_ip` is the address on which the confirming connection arrived; None from the console.
    pub fn confirm<H: Host>(
        &mut self,
        host: &mut H,
        change_id: &str,
        local_ip: Option<IpAddr>,
    ) -> Result<(), CommitError> {
        let Some(p) = self.pending.as_ref().filter(|p| p.change_id == change_id) else {
            return Err(CommitError::NoSuchChange);
        };
        if host.boot_ms() >= p.deadline_ms {
            self.give_back(host);
            return Err(CommitError::NoSuchChange);
        }
        if let (Some(ip), Some(new)) = (local_ip, p.config.network.static_ip()) {
            let v6 = p
                .config
                .network
                .ipv6
                .as_ref()
                .map(|v| IpAddr::V6(v.address.addr()));
            // The IPv6 address of before says nothing about a new IPv4 address.
            let old = &self.committed.network;
            let old_v6 = old.ipv6.as_ref().map(|v| IpAddr::V6(v.address.addr()));
            let proves = v6 != old_v6 || old.static_ip() == Some(new);
            if ip.to_canonical() != IpAddr::V4(new) && !(proves && Some(ip) == v6) {
                return Err(CommitError::WrongAddress);
            }
        }
        if local_ip.is_some_and(|ip| ip.to_canonical().is_loopback()) {
            return Err(CommitError::WrongAddress);
        }
        let config = p.config.clone();
        self.save(config)?;
        self.pending = None;
        store::remove(&self.pending_path())?;
        Ok(())
    }

    pub fn cancel<H: Host>(&mut self, host: &mut H, change_id: &str) -> Result<(), CommitError> {
        if self
            .pending
            .as_ref()
            .is_none_or(|p| p.change_id != change_id)
        {
            return Err(CommitError::NoSuchChange);
        }
        self.give_back(host);
        Ok(())
    }

    /// Call at least once a second.
    pub fn tick<H: Host>(&mut self, host: &mut H) -> Option<Outcome> {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| host.boot_ms() >= p.deadline_ms)
        {
            return self.give_back(host);
        }
        self.retry(host);
        None
    }

    fn save(&mut self, config: SystemConfig) -> Result<(), CommitError> {
        store::write_json(&self.dir.join("config.prev.json"), &self.committed)?;
        store::write_json(&self.dir.join("config.json"), &config)?;
        self.committed = config;
        self.returning = false;
        Ok(())
    }

    fn give_back<H: Host>(&mut self, host: &mut H) -> Option<Outcome> {
        let p = self.pending.take()?;
        self.returning = true;
        self.retry(host);
        // A pending file that stays behind is harmless: its time is over at the next start too.
        let _ = store::remove(&self.pending_path());
        Some(Outcome::Returned {
            change_id: p.change_id,
        })
    }

    fn retry<H: Host>(&mut self, host: &mut H) {
        if self.returning && self.pending.is_none() && host.apply(&self.committed).is_ok() {
            self.returning = false;
        }
    }
}

#[cfg(test)]
#[path = "commit_tests.rs"]
mod tests;
