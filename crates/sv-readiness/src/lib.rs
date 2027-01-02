//! Readiness (docs/readiness.md): what the vault finds out about its environment, the fixed rules that
//! turn these facts into recommendations, and the texts for people.
//!
//! Without features this crate has no I/O and builds for wasm32, so the browser and the installer show
//! the same rules and texts as the server. The feature `checks` (on by default) adds the checks that
//! touch the machine and the network.
//!
//! The way of the data: a check makes an [`Observation`], [`results`] gives each one a state, a meaning
//! and a repair, and [`recommend`] turns all of them into cards. Nothing here switches anything on.
#![forbid(unsafe_code)]

pub mod browser;
pub mod facts;
pub mod results;
pub mod rules;
pub mod texts;
pub mod view;
pub mod watch;

#[cfg(feature = "checks")]
pub mod checks;

/// The most directory servers the settings hold, and the most one run takes: one number for both.
pub const MAX_DIRECTORY_SERVERS: usize = 10;

pub use browser::BrowserReport;
pub use facts::{
    Arch, Area, CertSeen, Check, Fact, Fault, Hypervisor, Observation, Seen, Source, State, Why,
};
pub use results::{CheckResult, Limits, results};
pub use rules::{RULES, Recommendation, Setting, Way, can_go_live, recommend};
pub use texts::{Lang, render};
pub use watch::{Alert, AlertBook, Change, changes, next_due};

/// Values for the placeholders of a text.
pub type Values = std::collections::BTreeMap<String, String>;
/// Name of a text; see [`texts`].
pub type Key = std::borrow::Cow<'static, str>;
