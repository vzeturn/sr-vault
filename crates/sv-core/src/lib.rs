//! Encrypted store, seal, policy engine and audit chain of SR Vault.
//!
//! One [`Vault`] owns the database file. All calls are synchronous; [`AsyncVault`] runs them on a
//! bounded blocking pool. Every change and every reveal goes through one writer that puts its audit
//! records in the same transaction and answers only after the disk has it (group commit): no audit
//! record, no answer. After a disk failure every call answers [`Error::Storage`] until reopened.
//!
//! What the server must do: build [`Actor`] only from a verified sign-in; use `Context::system`
//! only for its own work; check roles for its own settings with [`Vault::authorize`], because the
//! key-value collection has no policy of its own.
#![forbid(unsafe_code)]

pub mod crypto;
mod error;
mod model;
mod vault;

pub use crypto::SecretBytes;
pub use error::{Error, Result};
pub use model::*;
pub use vault::{AsyncVault, Vault, restore_backup, verify_archive};
