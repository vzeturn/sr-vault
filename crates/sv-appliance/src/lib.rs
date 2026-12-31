//! SR Vault appliance: installer, console and the root helper sv-sysd.
//! sv-server uses only [`proto`] and [`client`] and takes the crate with `default-features = false`.
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod bundle;
pub mod client;
pub mod cmd;
pub mod commit;
pub mod config;
pub mod disks;
pub mod firewall;
pub mod measure;
pub mod proto;
pub mod render;
pub mod secret;
pub mod slots;
pub mod store;
pub mod values;

#[cfg(feature = "bins")]
pub mod bins;
#[cfg(feature = "bins")]
pub mod console;
#[cfg(feature = "bins")]
pub mod https;
#[cfg(feature = "bins")]
pub mod install;
#[cfg(feature = "bins")]
pub mod owner_reset;
#[cfg(feature = "bins")]
pub mod recover;
#[cfg(feature = "bins")]
pub mod refused;
#[cfg(feature = "bins")]
pub mod setup;
#[cfg(feature = "bins")]
pub mod share;
#[cfg(feature = "bins")]
pub mod sysd;
#[cfg(feature = "bins")]
pub mod ui;
#[cfg(feature = "bins")]
mod until;
#[cfg(feature = "bins")]
pub mod wizard;

/// User ids fixed in the image (see xtask), so that peer checks need no name lookup.
pub const UID_VAULT: u32 = 801;
pub const UID_CONSOLE: u32 = 802;
pub const SOCKET: &str = "/run/sv/sysd.sock";
pub const DATA: &str = "/data";
/// Settings of the helper on the encrypted partition.
pub const STATE_DIR: &str = "/data/sysd";
/// Data folder of sr-vaultd.
pub const VAULT_DIR: &str = "/data/vault";
/// Uploaded update bundles; sr-vaultd writes here, sv-sysd reads.
pub const STAGING_DIR: &str = "/data/updates";
pub const UPDATE_KEY: &str = "/usr/lib/sv/update.pub";
pub const VERSION_FILE: &str = "/usr/lib/sv/version";
