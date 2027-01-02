//! `sr-vaultd`: HTTPS server of SR Vault. See docs/SPEC.md sections 4, 5, 9, 11 and 13.
//!
//! How a request travels: [`server`] (connection limits, TLS, timeouts) -> [`dispatch::entry`] (request id, client
//! address, rate limit, headers) -> the route table in [`routes`] -> [`dispatch`] (seal, session, CSRF, role,
//! step-up, body limits, pool) -> one synchronous handler on a blocking thread -> `sv-core` policy and audit.
//!
//! To add a resource: a module under `routes/` with its own `ROUTES` table, one line in `routes::tables`, and one
//! sample call per route in `tests/it/samples.rs`. The tests walk through the whole table.
#![forbid(unsafe_code)]

pub mod acme;
pub mod activity;
pub mod address;
pub mod alarm;
pub mod appliance;
mod assets;
pub mod authstore;
pub mod aws;
pub mod back;
pub mod background;
pub mod backup;
pub mod brand;
pub mod certificate;
pub mod config;
pub mod config_changes;
pub mod console;
pub mod controls;
pub mod denials;
pub mod directory_check;
pub mod dispatch;
pub mod drill;
pub mod error;
pub mod evidence;
pub mod first_owner;
pub mod identity;
mod issuer_keys;
pub mod limits;
pub mod logging;
pub mod machine;
pub mod machine_tries;
pub mod metrics;
pub mod microsoft;
pub mod opened;
pub mod outbound;
pub mod outside;
pub mod people;
pub mod phase;
pub mod readiness;
pub mod recovery;
pub mod reset_owner;
pub mod restore;
pub mod retention;
pub mod routes;
pub mod schedule;
pub mod separation;
pub mod server;
pub mod services;
pub mod settings;
pub mod setup;
pub mod sign_in_rules;
pub mod space;
mod split;
pub mod state;
pub mod syslog;
pub mod temp;
pub mod tls;
mod way_in;
mod ways_back;
pub mod wipe;
mod withdrawals;

pub use config::Config;
pub use server::{Running, start};
pub use state::{App, Hooks};
