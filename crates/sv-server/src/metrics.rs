//! Numbers for a monitoring system, in the text form of Prometheus (docs/tests/watch.md, ME). Off by default.
//! Never a name of a secret, folder, person or machine. The settings are a file of their own, because the numbers
//! are also asked while the vault is sealed; a file that cannot be read means off.
use crate::error::Fail;
use crate::state::App;
use crate::tls::write_private;
use aws_lc_rs::{constant_time, digest};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, PoisonError};
use sv_auth::cidr::Cidr;
use sv_types::watch::MetricsSettings;

const FILE: &str = "metrics.json";
pub const NETWORKS: usize = 8;
const TOKEN_BYTES: usize = 32;

const KINDS: [&str; 4] = ["api", "aws", "app", "web"];
const RESULTS: [&str; 4] = ["ok", "refused", "client_error", "server_error"];

/// The routes that sign somebody in. What else is refused under /auth/, like a page without a session, is no try
/// to sign in.
const SIGN_IN: [&str; 7] = [
    "/api/v1/auth/saml/acs",
    "/api/v1/auth/ldap",
    "/api/v1/auth/local",
    "/api/v1/auth/totp",
    "/api/v1/auth/totp/enrol",
    "/api/v1/auth/machine",
    "/api/v1/auth/machine/jwt",
];

/// What is counted in memory since the start.
#[derive(Default)]
pub struct Counters {
    requests: [[AtomicU64; 4]; 4],
    sign_ins_refused: AtomicU64,
    chain_good_at: AtomicI64,
    /// One change of the settings at a time.
    changing: Mutex<()>,
}

impl Counters {
    /// One answered request. `aws`: it was one of the AWS protocol.
    pub fn answered(&self, path: &str, aws: bool, status: u16) {
        let kind = match path {
            _ if aws => 1,
            p if p.starts_with("/api/v1/app/") => 2,
            p if p.starts_with("/api/") => 0,
            _ => 3,
        };
        let result = match status {
            401 | 403 | 429 => 1,
            400..=499 => 2,
            500..=599 => 3,
            _ => 0,
        };
        self.requests[kind][result].fetch_add(1, Relaxed);
        if result == 1 && SIGN_IN.contains(&path) {
            self.sign_ins_refused.fetch_add(1, Relaxed);
        }
    }

    /// The audit chain was compared and was right.
    pub fn chain_good(&self, now: i64) {
        self.chain_good_at.store(now, Relaxed);
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Stored {
    enabled: bool,
    networks: Vec<String>,
    /// SHA-256 of the token, in hex.
    token: Option<String>,
}

fn file(app: &App) -> PathBuf {
    app.config.data_dir.join(FILE)
}

fn stored(app: &App) -> Stored {
    let read = match std::fs::read(file(app)) {
        Ok(bytes) => serde_json::from_slice(&bytes).ok(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Stored::default(),
        Err(_) => None,
    };
    read.unwrap_or_else(|| {
        tracing::warn!("the settings of the metrics cannot be read; they are off");
        Stored::default()
    })
}

fn keep(app: &App, stored: &Stored) -> Result<(), Fail> {
    let bytes = serde_json::to_vec(stored).map_err(|_| Fail::internal())?;
    write_private(&file(app), &bytes).map_err(|_| Fail::internal())
}

fn shown(s: Stored) -> MetricsSettings {
    MetricsSettings {
        enabled: s.enabled,
        networks: s.networks,
        has_token: s.token.is_some(),
    }
}

pub fn settings(app: &App) -> MetricsSettings {
    shown(stored(app))
}

/// The networks as given, or a reason to refuse them.
fn checked(input: &MetricsSettings) -> Result<Vec<String>, Fail> {
    if input.networks.len() > NETWORKS {
        return Err(Fail::invalid_because("At most 8 addresses or networks."));
    }
    let networks: Vec<String> = input.networks.iter().map(|n| n.trim().to_owned()).collect();
    if networks.iter().any(|n| Cidr::parse(n).is_err()) {
        return Err(Fail::invalid_because(
            "This is not an address or a network.",
        ));
    }
    if input.enabled && networks.is_empty() {
        return Err(Fail::invalid_because(
            "Name the addresses that may read the numbers.",
        ));
    }
    Ok(networks)
}

/// What is kept of a change: whether there is a token is not changed here.
#[derive(Serialize)]
pub struct Set {
    enabled: bool,
    networks: Vec<String>,
}

/// `record` gets the settings before and after and writes the audit record; nothing changes when it cannot be written,
/// or when it has an answer of its own because the change waits for a second person.
pub fn change(
    app: &App,
    input: &MetricsSettings,
    record: impl FnOnce(&Set, &Set) -> Result<Option<Response>, Fail>,
) -> Result<Option<Response>, Fail> {
    let networks = checked(input)?;
    let _one = app
        .metrics
        .changing
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let mut now = stored(app);
    let old = Set {
        enabled: now.enabled,
        networks: now.networks,
    };
    let new = Set {
        enabled: input.enabled,
        networks,
    };
    if let Some(held) = record(&old, &new)? {
        return Ok(Some(held));
    }
    (now.enabled, now.networks) = (new.enabled, new.networks);
    keep(app, &now)?;
    Ok(None)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn hash(token: &str) -> String {
    hex(digest::digest(&digest::SHA256, token.as_bytes()).as_ref())
}

/// A new token in place of the old one. Only its hash is stored.
pub fn new_token(app: &App, record: impl FnOnce() -> Result<(), Fail>) -> Result<String, Fail> {
    let mut random = zeroize::Zeroizing::new([0u8; TOKEN_BYTES]);
    aws_lc_rs::rand::fill(random.as_mut()).map_err(|_| Fail::internal())?;
    let token = hex(random.as_ref());
    let _one = app
        .metrics
        .changing
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let mut now = stored(app);
    now.token = Some(hash(&token));
    record()?;
    keep(app, &now)?;
    Ok(token)
}

/// Why a request for the numbers gets none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Switched off, or the address may not: as if there were no such page.
    Nothing,
    Token,
}

/// `peer` is the address of the connection itself, never one that a header names. A query string is refused, so
/// that nobody gets used to putting the token into an address.
pub fn admit(
    app: &App,
    peer: IpAddr,
    has_query: bool,
    authorization: Option<&str>,
) -> Result<(), Refused> {
    let stored = stored(app);
    let peer = peer.to_canonical();
    let mut networks = stored.networks.iter().filter_map(|n| Cidr::parse(n).ok());
    if !stored.enabled || !networks.any(|n| n.contains(peer)) {
        return Err(Refused::Nothing);
    }
    let token = authorization.and_then(|h| h.strip_prefix("Bearer "));
    let (Some(token), Some(kept), false) = (token, &stored.token, has_query) else {
        return Err(Refused::Token);
    };
    constant_time::verify_slices_are_equal(hash(token).as_bytes(), kept.as_bytes())
        .map_err(|_| Refused::Token)
}

struct Text(String);

impl Text {
    fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}\n# TYPE {name} {kind}");
    }
    fn value(&mut self, name: &str, labels: &str, value: impl std::fmt::Display) {
        let _ = writeln!(self.0, "{name}{labels} {value}");
    }
    fn gauge(&mut self, name: &str, help: &str, value: impl std::fmt::Display) {
        self.family(name, "gauge", help);
        self.value(name, "", value);
    }
}

/// The whole page. While the vault is sealed only that and the version. A value that is not known is left out.
pub fn render(app: &App) -> String {
    let mut text = Text(String::new());
    let status = app.vault.status();
    let sealed = status.sealed || !status.initialised;
    text.gauge("sv_sealed", "1 while the vault is sealed", u8::from(sealed));
    text.family("sv_build_info", "gauge", "The version of the server");
    let version = format!("{{version=\"{}\"}}", env!("CARGO_PKG_VERSION"));
    text.value("sv_build_info", &version, 1);
    if !sealed {
        open(app, &mut text);
    }
    text.0
}

fn open(app: &App, text: &mut Text) {
    let counters = &app.metrics;
    text.family("sv_requests_total", "counter", "Requests since the start");
    for (kind, row) in KINDS.iter().zip(&counters.requests) {
        for (result, n) in RESULTS.iter().zip(row) {
            let labels = format!("{{kind=\"{kind}\",result=\"{result}\"}}");
            text.value("sv_requests_total", &labels, n.load(Relaxed));
        }
    }
    text.family(
        "sv_sign_ins_refused_total",
        "counter",
        "Sign-ins that were refused",
    );
    let refused = counters.sign_ins_refused.load(Relaxed);
    text.value("sv_sign_ins_refused_total", "", refused);
    text.family(
        "sv_reads_total",
        "counter",
        "Values given to people and machines",
    );
    text.value("sv_reads_total", "", app.vault.watch_reads());

    let now = app.now();
    if let Ok(stats) = app.vault.stats() {
        text.gauge("sv_secrets", "Secrets", stats.secrets);
        text.gauge(
            "sv_secret_versions",
            "Versions of all secrets",
            stats.versions,
        );
    }
    match crate::services::rotation_state::all_counts(app) {
        Ok(c) => {
            text.family(
                "sv_secrets_by_rotation",
                "gauge",
                "Secrets by how they are changed",
            );
            let by = [
                ("automatic", c.automatic),
                ("manual", c.manual),
                ("overdue", c.overdue),
                ("failed", c.failed),
            ];
            for (state, n) in by {
                let labels = format!("{{state=\"{state}\"}}");
                text.value("sv_secrets_by_rotation", &labels, n);
            }
            text.gauge(
                "sv_rotations_failed",
                "Secrets whose last change failed",
                c.failed,
            );
        }
        Err(_) => tracing::warn!("the rotation states cannot be counted"),
    }
    if let Ok(info) = app.tls.info() {
        let days = (info.not_after - now).div_euclid(86_400_000);
        text.gauge(
            "sv_certificate_days_left",
            "Days until the certificate ends",
            days,
        );
    }
    let good = counters.chain_good_at.load(Relaxed);
    if good > 0 && !app.chain_damaged.load(Relaxed) {
        text.gauge(
            "sv_audit_chain_checked_timestamp_seconds",
            "Last good check of the audit chain",
            good / 1000,
        );
    }
    if let Ok(Some(at)) = crate::backup::newest_scheduled(app, now) {
        text.gauge(
            "sv_backup_last_success_timestamp_seconds",
            "Last good backup of the timer",
            at / 1000,
        );
    }
    if let Ok(s) = rustix::fs::statvfs(&app.config.data_dir) {
        let free = s.f_bavail.saturating_mul(s.f_frsize);
        text.gauge("sv_disk_free_bytes", "Free space where the data is", free);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// docs/tests/watch.md, ME11.
    #[test]
    fn only_sign_in_routes_count_as_refused_sign_ins() {
        let counted = Counters::default();
        for path in ["me", "step-up", "logout", "methods", "saml/start"] {
            counted.answered(&format!("/api/v1/auth/{path}"), false, 401);
        }
        assert_eq!(counted.sign_ins_refused.load(Relaxed), 0);
        for path in SIGN_IN {
            counted.answered(path, false, 401);
            counted.answered(path, false, 204);
        }
        assert_eq!(counted.sign_ins_refused.load(Relaxed), 7);
    }
}
