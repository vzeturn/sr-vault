//! Password rotation for SR Vault: state machine, strategies, scheduler and drivers.
//! See docs/SPEC.md section 8, docs/rotation.md and docs/tests/rotation.md.
//!
//! The crate cannot do these for the server around it:
//! - Start a rotation only for a service whose checklist and trial passed for its present settings.
//!   `engine::Engine::run` takes every job it is given.
//! - Implement `store::RotationStore::sign_in` as one transaction, for all instances of the vault.
//!   It is what keeps accounts from being locked.
//! - Set `engine::Engine::remembers` to the longest reset time of a lockout policy at the targets,
//!   and `admin_version` in `engine::Job` and `service::Service` to the version of the secret of
//!   the rotation account.
//! - Offer `engine::Engine::clear_sign_ins` and `service::Service::allow_privileged` only to people
//!   who may take that risk, and write it to the audit.
//! - Make every sign-in through `engine::Engine`, `service` or `trial`; a call of a driver itself
//!   is not counted.
//! - Before a credential is saved, look if another secret holds the account
//!   (`driver::Driver::account_key`). The engine claims it only when a rotation starts.
//! - End the claim when rotation is switched off or the secret is deleted.
//! - Raise an alert for every `engine::RotateError::Failed`, also when `store_error` is set, and
//!   write the audit record: the crate has no access to the audit.
#![forbid(unsafe_code)]

pub mod connstr;
pub mod driver;
pub mod drivers;
pub mod engine;
pub mod password;
pub mod schedule;
pub mod scrub;
pub mod secret;
pub mod service;
pub mod sftp;
pub mod signin;
pub mod store;
pub mod tls;
pub mod trial;
