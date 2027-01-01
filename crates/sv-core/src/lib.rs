//! Encrypted store, seal, policy engine and audit chain of SR Vault.
//!
//! One [`Vault`] owns the database file. All calls are synchronous; [`AsyncVault`] runs them on a
//! bounded blocking pool. Every change and every reveal goes through one writer that puts its audit
//! records in the same transaction and answers only after the disk has it (group commit): no audit
//! record, no answer. After a disk failure every call answers [`Error::Storage`] until reopened
//! (the first one [`Error::DiskFull`] when the disk had no room).
//!
//! What the server must do: build [`Actor`] only from a verified sign-in; use `Context::system`
//! only for its own work; check roles for its own settings with [`Vault::authorize`], because the
//! key-value collection has no policy of its own.
#![forbid(unsafe_code)]

mod access;
mod archive;
mod audit;
mod audit_check;
mod audit_read;
mod aws_meta;
mod backup;
mod ceremony;
mod clock;
mod collection;
mod confirm;
mod contents;
pub mod crypto;
mod drill;
mod engine;
mod error;
mod gaps;
mod limits;
mod lost;
mod model;
pub mod policy;
mod protect;
mod recover;
mod rekey;
pub mod resource_policy;
mod reveal;
mod rotation;
mod seal;
mod secrets;
mod stage_edit;
mod state;
mod store;
mod unlock;
mod vault;
mod versions;
mod watch;
mod who;

pub use archive::verify_archive;
pub use aws_meta::{AwsMeta, AwsRotation};
pub use backup::restore_backup;
pub use contents::{Contents, RowName};
pub use crypto::SecretBytes;
pub use drill::Proven;
pub use error::{Error, Result};
pub use model::*;
pub use rotation::{RotationRead, RotationRow, RotationStep};
pub use vault::{AsyncVault, Vault};
pub use who::Candidate;
