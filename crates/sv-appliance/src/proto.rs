//! Messages on /run/sv/sysd.sock: one JSON object per line, one answer per request, at most 64 KiB.
use crate::config::{Outbound, SystemConfig};
use crate::secret::SecretText;
use crate::slots::Slot;
use crate::values::IfName;
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub const MAX_LINE: u64 = 64 * 1024;

/// The clock is never set to a time before this program was made, nor to one of more than twenty years later.
pub const CLOCK_FROM_MS: i64 = build_date_ms();
pub const CLOCK_UNTIL_MS: i64 = CLOCK_FROM_MS + 20 * 366 * 86_400_000;

/// The date that the build of the image gives to every file. Without one it is the date of the first image.
const fn build_date_ms() -> i64 {
    const FIRST: i64 = 1_798_070_400;
    let Some(text) = option_env!("SOURCE_DATE_EPOCH") else {
        return FIRST * 1000;
    };
    let digits = text.as_bytes();
    let (mut seconds, mut i) = (0_i64, 0);
    while i < digits.len() {
        // Eleven digits are the year 5138. A longer number or another sign is a mistake of the build.
        if i > 10 || !digits[i].is_ascii_digit() {
            return FIRST * 1000;
        }
        seconds = seconds * 10 + (digits[i] - b'0') as i64;
        i += 1;
    }
    if seconds < FIRST {
        FIRST * 1000
    } else {
        seconds * 1000
    }
}

/// Who is on the other side, from SO_PEERCRED.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Vault,
    Console,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Status,
    GetConfig,
    Interfaces,
    /// Holds only after `Confirm` within 120 s. Used for network, firewall and time zone.
    SetConfig {
        config: Box<SystemConfig>,
    },
    /// Holds at once. Console only.
    SetConfigNow {
        config: Box<SystemConfig>,
    },
    /// `local_ip`: the address on which the browser reached the server. The server must send it; the console sends None.
    Confirm {
        change_id: String,
        local_ip: Option<IpAddr>,
    },
    CancelChange {
        change_id: String,
    },
    /// Asks the network whether somebody already uses the address.
    Probe {
        interface: IfName,
        address: Ipv4Net,
    },
    Ban {
        ip: IpAddr,
        seconds: u32,
    },
    Unban {
        ip: IpAddr,
    },
    Bans,
    /// The servers that the vault may contact beside name and time servers. Vault only. The list takes the place of the one
    /// before.
    Outbound {
        list: Vec<Outbound>,
    },
    ApplyUpdate {
        source: UpdateSource,
        allow_downgrade: bool,
    },
    PreviousSlot,
    Restart,
    /// Milliseconds since 1970. Only while the setup of the vault is open.
    SetClock {
        time: i64,
    },
    PowerOff,
    /// Somebody pressed a key at the console. Keeps an open login open, and never opens one.
    Present,
    /// Opens the rights of the console on this connection, until 5 minutes after the last thing a person did.
    Login {
        password: SecretText,
    },
    SetConsolePassword {
        new: SecretText,
    },
    /// Opens the data partition when the TPM or the key file does not.
    UnlockData {
        recovery_key: SecretText,
    },
    /// The code for the first setup. sr-vaultd makes it and deletes it when the vault is set up.
    SetupCode,
    /// Events for the audit chain with a number above `after`.
    Events {
        after: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum UpdateSource {
    /// File name in /data/updates, letters, digits, dot, hyphen and underscore.
    Uploaded(String),
    /// Medium with the label SVUPDATE and the file update.svu.
    Medium,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    Done,
    Status(Box<Status>),
    Config(Box<SystemConfig>),
    Interfaces(Vec<Interface>),
    Pending(Change),
    /// Answer to `Probe`.
    Free(bool),
    Bans(Vec<(IpAddr, u32)>),
    SetupCode(Option<SecretText>),
    Events(Vec<Event>),
    Error {
        code: ErrorCode,
        message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    Denied,
    LoginNeeded,
    WrongPassword,
    Locked,
    Busy,
    Invalid,
    NotFound,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub change_id: String,
    pub confirm_before: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    pub mac: String,
    pub up: bool,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataState {
    Open,
    /// Neither TPM nor key file opened the data partition: the recovery key is needed.
    Locked,
    /// Open, but the settings cannot be read. The network stays closed.
    Damaged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateState {
    None,
    Writing {
        version: String,
    },
    Failed {
        message: String,
    },
    /// Written; starts at the next restart.
    Ready {
        version: String,
    },
    /// This start is the trial. sr-vaultd must not change the format of its data now.
    Trial {
        version: String,
    },
    Active {
        version: String,
    },
    /// The trial was not healthy and the old version came back.
    Returned {
        version: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    pub hostname: String,
    /// "vi" or "en".
    pub language: String,
    pub slot: Slot,
    pub other_slot_usable: bool,
    pub data: DataState,
    /// "tpm" or "key_file".
    pub data_key: String,
    pub interfaces: Vec<Interface>,
    pub pending: Option<Change>,
    /// False: the last try to apply the network settings failed; it is repeated.
    pub settings_applied: bool,
    pub update: UpdateState,
    pub vault_running: bool,
    /// Names of failed systemd units, at most 10.
    pub failed_units: Vec<String>,
    pub setup_open: bool,
}

/// Things that happened below the server. It copies them into the audit chain and remembers the last number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    pub time: i64,
    /// Same style as audit actions, for example "network.change".
    pub action: String,
    /// "vault", "console" or "system".
    pub by: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Yes,
    Login,
    No,
}

impl Request {
    /// Rights table. `login`: the console password was given on this connection.
    pub fn allowed(&self, role: Role, login: bool) -> Verdict {
        use Request as R;
        match (role, self) {
            (_, R::Status | R::Interfaces) => Verdict::Yes,
            // The code is shown to whoever sees the console; it works only until the first setup.
            (Role::Console, R::SetupCode | R::Login { .. } | R::UnlockData { .. }) => Verdict::Yes,
            (Role::Console, R::Ban { .. } | R::Outbound { .. } | R::Events { .. }) => Verdict::No,
            (Role::Console, _) if login => Verdict::Yes,
            (Role::Console, _) => Verdict::Login,
            (
                Role::Vault,
                R::ApplyUpdate {
                    source: UpdateSource::Uploaded(_),
                    allow_downgrade: false,
                },
            ) => Verdict::Yes,
            (
                Role::Vault,
                R::Confirm {
                    local_ip: Some(_), ..
                },
            ) => Verdict::Yes,
            (
                Role::Vault,
                R::GetConfig
                | R::SetConfig { .. }
                | R::CancelChange { .. }
                | R::Probe { .. }
                | R::Ban { .. }
                | R::Unban { .. }
                | R::Bans
                | R::Outbound { .. }
                | R::Restart
                | R::SetClock { .. }
                | R::PowerOff
                | R::Events { .. },
            ) => Verdict::Yes,
            (Role::Vault, _) => Verdict::No,
        }
    }

    /// Whether a person is behind it. The menu asks for the state every few seconds by itself, also when nobody is there,
    /// so only these keep the login of the console open. A new request keeps nothing open until it is named here.
    pub fn from_a_person(&self) -> bool {
        use Request as R;
        matches!(
            self,
            R::Present
                | R::GetConfig
                | R::SetConfig { .. }
                | R::SetConfigNow { .. }
                | R::Confirm { .. }
                | R::CancelChange { .. }
                | R::Probe { .. }
                | R::ApplyUpdate { .. }
                | R::PreviousSlot
                | R::Restart
                | R::PowerOff
                | R::SetConsolePassword { .. }
        )
    }

    /// Requests that make sense without the data partition.
    pub fn works_locked(&self) -> bool {
        matches!(
            self,
            Request::Status
                | Request::Interfaces
                | Request::UnlockData { .. }
                | Request::Restart
                | Request::PowerOff
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::sample;

    fn s(t: &str) -> SecretText {
        SecretText::new(t.into())
    }

    #[test]
    fn unknown_input_is_refused() {
        for bad in [
            "{\"run\":{\"line\":\"id\"}}",
            "\"shell\"",
            "{\"unban\":{\"ip\":\"10.0.0.1\",\"x\":1}}",
            "{\"unban\":{\"ip\":\"10.0.0.1;id\"}}",
            "{\"probe\":{\"interface\":\"eth0 -x\",\"address\":\"10.0.0.1/24\"}}",
            "[]",
            "",
        ] {
            assert!(serde_json::from_str::<Request>(bad).is_err(), "{bad}");
        }
        assert!(serde_json::from_str::<Request>("\"status\"").is_ok());
    }

    #[test]
    fn rights() {
        let cfg = Box::new(sample("10.0.0.20/24"));
        let up = |source, allow_downgrade| Request::ApplyUpdate {
            source,
            allow_downgrade,
        };
        let denied_for_vault = [
            Request::SetConfigNow {
                config: cfg.clone(),
            },
            up(UpdateSource::Uploaded("a".into()), true),
            up(UpdateSource::Medium, false),
            Request::PreviousSlot,
            Request::SetupCode,
            Request::Present,
            Request::Login { password: s("x") },
            Request::SetConsolePassword { new: s("x") },
            Request::UnlockData {
                recovery_key: s("x"),
            },
            Request::Confirm {
                change_id: "c".into(),
                local_ip: None,
            },
        ];
        for r in &denied_for_vault {
            assert_eq!(r.allowed(Role::Vault, true), Verdict::No, "{r:?}");
        }
        for r in [
            Request::SetConfig { config: cfg },
            Request::Restart,
            Request::SetClock { time: 1 },
            up(UpdateSource::Uploaded("a".into()), false),
        ] {
            assert_eq!(r.allowed(Role::Vault, false), Verdict::Yes);
            assert_eq!(r.allowed(Role::Console, false), Verdict::Login);
            assert_eq!(r.allowed(Role::Console, true), Verdict::Yes);
        }
        let list = Request::Outbound { list: vec![] };
        assert_eq!(list.allowed(Role::Vault, false), Verdict::Yes);
        for login in [false, true] {
            assert_eq!(list.allowed(Role::Console, login), Verdict::No);
        }
        assert_eq!(Request::Status.allowed(Role::Console, false), Verdict::Yes);
        // A key opens nothing by itself.
        assert_eq!(
            Request::Present.allowed(Role::Console, false),
            Verdict::Login
        );
        assert_eq!(Request::Present.allowed(Role::Console, true), Verdict::Yes);
        assert!(
            Request::Status.works_locked()
                && !Request::GetConfig.works_locked()
                && !Request::PreviousSlot.works_locked()
        );
    }

    #[test]
    fn debug_shows_no_secret() {
        let v = crate::secret::code(4).unwrap();
        for r in [
            Request::Login {
                password: v.clone(),
            },
            Request::SetConsolePassword { new: v.clone() },
            Request::UnlockData {
                recovery_key: v.clone(),
            },
        ] {
            assert!(!format!("{r:?}").contains(v.expose()));
        }
        assert!(!format!("{:?}", Response::SetupCode(Some(v.clone()))).contains(v.expose()));
    }
}
