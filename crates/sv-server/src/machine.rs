//! What the server may ask of the machine it runs on. The rules of the setup know only this, not how a machine does it: on
//! the appliance a helper with the rights of root carries it out, elsewhere there may be none.
use crate::error::Fail;
use std::net::{IpAddr, SocketAddr};
use sv_types::{NetworkSettings, TimeMs};

/// Why the machine did not do it. The log has more, the caller needs no more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineError {
    /// The machine refuses this value.
    Refused,
    /// The machine cannot be asked, or could not do it.
    Failed,
    /// Another change waits for its confirmation.
    Waits,
    /// The change does not wait any more.
    Over,
    /// Another machine has the address.
    Taken,
}

/// The network settings in use.
pub struct Network {
    pub settings: NetworkSettings,
    /// They are new and return to the old ones at this time.
    pub waits_until: Option<TimeMs>,
}

pub trait Machine: Send + Sync {
    /// Asks for a restart. The answer comes before the machine goes down.
    fn restart(&self) -> Result<(), MachineError>;
    /// Sets the clock of the system and the one that goes on while the machine is off.
    fn set_clock(&self, time: TimeMs) -> Result<(), MachineError>;
    /// The servers that the vault may contact, over TCP. The list takes the place of the one before. A machine without a
    /// firewall of its own has nothing to do.
    fn let_out(&self, servers: &[SocketAddr]) -> Result<(), MachineError> {
        let _ = servers;
        Ok(())
    }
    fn network(&self) -> Result<Network, MachineError> {
        Err(MachineError::Failed)
    }
    /// Whether the machine would take these settings. Changes nothing.
    fn try_network(&self, new: &NetworkSettings) -> Result<(), MachineError> {
        let _ = new;
        Err(MachineError::Failed)
    }
    /// Uses the settings until they are confirmed or the time is over. Returns the id of the change.
    fn change_network(&self, new: &NetworkSettings) -> Result<String, MachineError> {
        let _ = new;
        Err(MachineError::Failed)
    }
    /// `local`: the address of this machine on which the confirmation arrived.
    fn confirm_network(&self, change: &str, local: IpAddr) -> Result<(), MachineError> {
        let _ = (change, local);
        Err(MachineError::Failed)
    }
}

impl From<MachineError> for Fail {
    fn from(e: MachineError) -> Self {
        match e {
            MachineError::Refused => Self::invalid_because("The machine does not accept this."),
            MachineError::Failed => {
                Self::conflict_because("The machine did not do it. Use the console of the machine.")
            }
            MachineError::Waits => {
                Self::conflict_because("Another change of the network waits for its confirmation.")
            }
            MachineError::Over => Self::conflict_because(
                "This change of the network does not wait any more. The old settings are back, or it is already confirmed.",
            ),
            MachineError::Taken => {
                Self::conflict_because("Another machine already uses this address.")
            }
        }
    }
}

/// Before this program was made it was no other time than now, and a certificate or a session that lives for more than
/// twenty years from then is a mistake. The machine keeps the same limits for itself.
#[must_use]
pub fn possible(time: TimeMs) -> bool {
    (sv_appliance::proto::CLOCK_FROM_MS..sv_appliance::proto::CLOCK_UNTIL_MS).contains(&time)
}
