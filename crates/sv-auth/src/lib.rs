//! Sign-in for people and machines. See docs/SPEC.md sections 5, 6, 7 and 9.
//!
//! Nothing here opens a connection except [`ldap`]. State is kept through the [`store::Store`] trait;
//! records hold secrets, so the adapter must encrypt them (SPEC D4) and must not write keys in clear.
#![forbid(unsafe_code)]

pub mod alert;
pub mod cidr;
pub mod clock;
pub mod crypto;
pub mod error;
pub mod ldap;
pub mod local;
pub mod machine;
pub mod oidc;
pub mod person;
pub mod principal;
mod redirect;
pub mod saml;
pub mod session;
pub mod signin;
pub mod sigv4;
pub mod store;
pub mod throttle;
pub mod ticket;
pub mod totp;

pub use alert::{Alert, AlertSink};
pub use clock::{Clock, SystemClock};
pub use crypto::Secret;
pub use error::{AuthError, Refusal};
pub use person::{People, PersonMatch};
pub use principal::Principal;
pub use store::{MemoryStore, Store, StoreError, Table};
