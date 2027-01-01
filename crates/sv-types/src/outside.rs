//! Copies outside the machine, and the check of the groups in the directory. The types that take a
//! password have no `Debug`.
use serde::{Deserialize, Serialize};
use zeroize::Zeroize as _;

/// The SFTP server of the customer.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutsideSettings {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub user: String,
    /// Empty: where the account begins.
    pub directory: String,
    /// Sign-in with the key of the vault instead of a password.
    pub by_key: bool,
    /// `ssh-ed25519 SHA256:...`, confirmed by a person.
    pub host_key: String,
}

/// PUT /outside.
#[derive(Clone, Serialize, Deserialize)]
pub struct OutsidePut {
    /// Beside the password, not below it: the record of a change shows each field by itself.
    #[serde(flatten)]
    pub settings: OutsideSettings,
    /// None keeps the stored one, as long as host, port and user stay.
    #[serde(default)]
    pub password: Option<String>,
}

impl Drop for OutsidePut {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct OutsideCopy {
    pub id: String,
    pub at: i64,
    /// The content was read back and compared, not only the size.
    pub checked: bool,
}

/// GET /outside.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct OutsideView {
    pub settings: OutsideSettings,
    pub has_password: bool,
    /// The line for `authorized_keys` of the server.
    pub public_key: Option<String>,
    pub copies: Vec<OutsideCopy>,
    pub failures: u32,
    pub last_error: Option<String>,
    /// `YYYY-MM` of the newest month of audit records that is closed.
    pub archived: Option<String>,
}

/// POST /outside/host-key.
#[derive(Clone, Serialize, Deserialize)]
pub struct OutsideAddress {
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OutsideHostKey {
    pub host_key: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OutsidePublicKey {
    pub public_key: String,
}

/// POST /outside/test.
#[derive(Clone, Serialize, Deserialize)]
pub struct OutsideTest {
    pub ok: bool,
    /// False also when the server does not let the vault read the file back.
    pub checked: bool,
    /// What went wrong, in words for an administrator.
    pub message: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSettings {
    /// 1 to 24; 0 is off.
    pub hours: u8,
}

impl Default for GroupSettings {
    fn default() -> Self {
        Self { hours: 4 }
    }
}

/// GET /directory-check, and the answer of a check.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct GroupStatus {
    pub settings: GroupSettings,
    /// There is a directory to ask.
    pub available: bool,
    pub last_at: Option<i64>,
    pub asked: u32,
    pub gone: u32,
    pub changed: u32,
    /// The last check changed nothing, for this reason.
    pub blocked: Option<String>,
}
