//! Forwarding of the audit chain to a syslog server: RFC 5424 messages over TLS, framed as in RFC 5425.
//!
//! The chain itself is the queue: this part reads it from the last confirmed record on, on its own, and nothing waits
//! for it. Syslog has no answers, so a batch counts as forwarded only when the server closes the TLS connection after
//! we have closed our side, which RFC 5425 section 4.4 asks for: then it has read everything before. A connection that
//! breaks earlier sends its batch again; the number and the hash in each message show what came twice.
use crate::error::Fail;
use crate::settings;
use crate::state::App;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use sv_core::{AuditAnchor, AuditEvent, Context, KvOp, SecretBytes, Vault};
use sv_types::{AuditRecord, Outcome, Severity, SyslogSettings, Warning};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::{Notify, watch};
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;

const COLLECTION: &str = "forwarding";
const KEY: &str = "syslog";
/// One connection carries at most this many records.
const BATCH: usize = 500;
/// How often the chain is looked at. This costs no access to the disk while nothing is new.
const LOOK: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
/// A server that never confirms gets the same batch again and again, so not often.
const UNCONFIRMED_PAUSE: Duration = Duration::from_secs(600);
const STEP: Duration = Duration::from_secs(10);
/// Ten years. Every batch begins them again.
const MARK_MS: i64 = 10 * 365 * 86_400_000;

/// The last record that the server has confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Mark {
    seq: u64,
    hash: String,
}

#[derive(Default)]
struct State {
    /// Known after the first look since the unseal.
    mark: Option<Mark>,
    trouble: Option<Trouble>,
}

#[derive(Default)]
pub struct Forwarder {
    state: Mutex<State>,
    wake: Notify,
}
impl Forwarder {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// New settings: try at once.
    pub fn changed(&self) {
        self.state().trouble = None;
        self.wake.notify_one();
    }
    /// The vault was sealed or is another one now.
    pub fn forget(&self) {
        *self.state() = State::default();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Trouble {
    #[error("The settings are not usable: they need a host, a port and the CA of the server.")]
    Settings,
    #[error("The server cannot be reached.")]
    Unreachable,
    #[error("The certificate of the server is not from this CA or not for this name.")]
    Certificate,
    #[error("The connection broke while the records were sent.")]
    Broken,
    #[error(
        "The server took the data but did not close the connection as RFC 5425 (4.4) asks, so nobody knows whether it \
         has everything."
    )]
    Unconfirmed,
    #[error("The vault could not give or note the records.")]
    Vault,
    #[error("The settings are damaged. Save them again.")]
    Damaged,
}

impl From<sv_core::Error> for Trouble {
    fn from(_: sv_core::Error) -> Self {
        Self::Vault
    }
}

pub fn settings(app: &App) -> Result<SyslogSettings, Fail> {
    let found = settings::get(&app.vault, settings::SYSLOG)?;
    Ok(found.unwrap_or_else(empty))
}

/// For the page on which they are repaired: damaged ones are shown as empty. Never to decide whether records go out.
pub fn settings_shown(app: &App) -> Result<SyslogSettings, Fail> {
    let found = settings::readable(&app.vault, settings::SYSLOG)?;
    Ok(found.unwrap_or_else(empty))
}

fn empty() -> SyslogSettings {
    SyslogSettings {
        enabled: false,
        host: String::new(),
        port: 6514,
        ca_pem: String::new(),
    }
}

/// Says what is wrong.
pub fn check(s: &SyslogSettings) -> Result<(), &'static str> {
    if s.port == 0 || ServerName::try_from(s.host.trim().to_owned()).is_err() {
        return Err("The server needs a name or address and a port.");
    }
    if roots(&s.ca_pem).is_none() {
        return Err("The certificate of the CA of the log server is needed, as PEM.");
    }
    Ok(())
}

fn roots(pem: &str) -> Option<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        roots.add(c.ok()?).ok()?;
    }
    (!roots.is_empty()).then_some(roots)
}

fn tls(pem: &str) -> Option<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots(pem)?)
        .with_no_client_auth();
    Some(Arc::new(config))
}

/// Sends and waits until the server has confirmed.
async fn deliver(s: &SyslogSettings, data: &[u8]) -> Result<(), Trouble> {
    let host = s.host.trim();
    let name = ServerName::try_from(host.to_owned()).map_err(|_| Trouble::Settings)?;
    let config = tls(&s.ca_pem).ok_or(Trouble::Settings)?;
    let tcp = timeout(STEP, TcpStream::connect((host, s.port)))
        .await
        .map_err(|_| Trouble::Unreachable)?
        .map_err(|_| Trouble::Unreachable)?;
    let mut stream = timeout(STEP, TlsConnector::from(config).connect(name, tcp))
        .await
        .map_err(|_| Trouble::Unreachable)?
        .map_err(|e| {
            let tls = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>());
            match tls {
                Some(rustls::Error::InvalidCertificate(_)) => Trouble::Certificate,
                _ => Trouble::Unreachable,
            }
        })?;
    let send = async {
        stream.write_all(data).await?;
        stream.flush().await?;
        stream.shutdown().await
    };
    timeout(3 * STEP, send)
        .await
        .map_err(|_| Trouble::Broken)?
        .map_err(|_| Trouble::Broken)?;
    let closed = async {
        let mut buf = [0; 1024];
        // The end of the TLS connection, not only of the TCP one: that could come from somebody on the way.
        while stream.read(&mut buf).await? > 0 {}
        std::io::Result::Ok(())
    };
    match timeout(STEP, closed).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(Trouble::Unconfirmed),
    }
}

/// Printable ASCII without spaces, as the fields of the header must be.
fn field(text: &str, max: usize) -> String {
    let good = text
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '?' });
    let text: String = good.take(max).collect();
    if text.is_empty() { "-".into() } else { text }
}

/// Adds one message with its length in front. The content is JSON, where line ends and other control characters are
/// escaped, and the length says where it ends: no text of a person can begin a message of its own.
fn frame(
    out: &mut Vec<u8>,
    host: &str,
    time_ms: i64,
    severity: u8,
    id: &str,
    seq: u64,
    json: &str,
) {
    /// "Log audit" of RFC 5424, table 1.
    const FACILITY: u8 = 13;
    let time = OffsetDateTime::from_unix_timestamp_nanos(i128::from(time_ms) * 1_000_000)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_else(|| "-".into());
    let mut head = format!(
        "<{}>1 {time} {} sr-vault - {}",
        FACILITY * 8 + severity,
        field(host, 255),
        field(id, 32)
    );
    // RFC 5424, 7.3.1: 1 to 2147483647, then again from 1. The full number is in the content.
    if seq > 0 {
        let _ = write!(
            head,
            " [meta sequenceId=\"{}\"] ",
            (seq - 1) % 2_147_483_647 + 1
        );
    } else {
        head.push_str(" - ");
    }
    out.extend(format!("{} ", head.len() + json.len()).as_bytes());
    out.extend(head.as_bytes());
    out.extend(json.as_bytes());
}

fn host_name(app: &App) -> &str {
    app.config.tls_names.first().map_or("-", String::as_str)
}

fn frames(host: &str, records: &[AuditRecord]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for r in records {
        let severity = match r.outcome {
            Outcome::Success => 6,
            Outcome::Denied => 4,
            _ => 3,
        };
        let json = serde_json::to_string(r).ok()?;
        frame(&mut out, host, r.time, severity, &r.action, r.seq, &json);
    }
    Some(out)
}

pub async fn test(app: &App, s: &SyslogSettings) -> Result<(), String> {
    check(s)?;
    let mut data = Vec::new();
    let json = r#"{"test":"SR Vault asks whether this message arrives."}"#;
    frame(&mut data, host_name(app), app.now(), 6, "test", 0, json);
    deliver(s, &data).await.map_err(|t| match t {
        Trouble::Unreachable => format!(
            "{t} Check that the name {} is right, that the server listens for TLS on port {}, and that a firewall between \
             the vault and the server lets this TCP port through.",
            s.host.trim(),
            s.port
        ),
        t => t.to_string(),
    })
}

/// The same mark outside the database. Whoever puts an old copy of the database back does not change this file with it.
/// Against somebody who replaces both only the log server itself can tell.
fn beside(app: &App) -> PathBuf {
    app.config.data_dir.join(BESIDE)
}
pub const BESIDE: &str = "forwarded.json";
/// The mark that did not fit the chain. The forwarding goes on with the chain that is there and writes new marks, so
/// without this file the proof of an exchanged database would be gone after a minute. A restore over this machine
/// removes it, and otherwise only somebody at the console.
pub const DIFFERED: &str = "forwarded-differs.json";

fn read_mark(path: &std::path::Path) -> Option<Mark> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}
fn read_inside(vault: &Vault) -> Result<Option<Mark>, sv_core::Error> {
    let item = vault.kv_get(COLLECTION, KEY)?;
    Ok(item.and_then(|i| serde_json::from_slice(i.value.expose()).ok()))
}

/// The last record that the server has confirmed, for the check of the chain.
pub fn confirmed(app: &App) -> Option<AuditAnchor> {
    let differed = read_mark(&app.config.data_dir.join(DIFFERED));
    let newest = || {
        let inside = read_inside(&app.vault).ok().flatten();
        let both = [inside, read_mark(&beside(app))].into_iter().flatten();
        both.max_by_key(|m| m.seq)
    };
    differed.or_else(newest).map(|m| AuditAnchor {
        seq: m.seq,
        hash: m.hash,
    })
}

struct Batch {
    settings: SyslogSettings,
    data: Vec<u8>,
    last: Mark,
    full: bool,
}

/// What has to go out now. None: nothing, off, or sealed.
fn next(app: &App) -> Result<Option<Batch>, Trouble> {
    let vault = &app.vault;
    let head = match vault.audit_head() {
        Ok(h) => h,
        Err(_) => {
            app.forwarder.forget();
            return Ok(None);
        }
    };
    let known = app.forwarder.state().mark.clone();
    let mark = match known {
        Some(m) => m,
        None => {
            let inside = read_inside(vault)?;
            compare(app)?;
            let m = inside.unwrap_or(Mark {
                seq: 0,
                hash: String::new(),
            });
            app.forwarder.state().mark = Some(m.clone());
            m
        }
    };
    if head.seq <= mark.seq {
        return Ok(None);
    }
    let settings = settings(app).map_err(|f| {
        if f.damaged() {
            Trouble::Damaged
        } else {
            Trouble::Vault
        }
    })?;
    if !settings.enabled {
        return Ok(None);
    }
    let system = Context::system("forwarding");
    let records = vault.audit_since(&system, mark.seq + 1, BATCH)?;
    let (Some(first), Some(last)) = (records.first(), records.last()) else {
        return Ok(None);
    };
    if first.seq != mark.seq + 1 {
        tracing::warn!("audit records were removed before they were forwarded");
    }
    let last = Mark {
        seq: last.seq,
        hash: last.hash.clone(),
    };
    let data = frames(host_name(app), &records).ok_or(Trouble::Vault)?;
    Ok(Some(Batch {
        settings,
        data,
        last,
        full: records.len() == BATCH,
    }))
}

/// Is the record that the server has confirmed still in this chain? If not, somebody put an older copy back.
fn compare(app: &App) -> Result<(), sv_core::Error> {
    let Some(mark) = confirmed(app) else {
        return Ok(());
    };
    let system = Context::system("forwarding");
    let found = app.vault.audit_since(&system, mark.seq, 1)?;
    // Records that were exported and removed are before the first one.
    let same = match found.first() {
        Some(r) => r.seq > mark.seq || r.hash == mark.hash,
        None => false,
    };
    if same {
        return Ok(());
    }
    tracing::error!("the audit chain is not the one that was forwarded");
    app.chain_damaged.store(true, Relaxed);
    let kept = app.config.data_dir.join(DIFFERED);
    if !kept.exists() {
        let mark = Mark {
            seq: mark.seq,
            hash: mark.hash.clone(),
        };
        let text = serde_json::to_vec(&mark).map_err(|_| sv_core::Error::Integrity)?;
        // Without it nothing is forwarded, so the old mark stays where it is.
        crate::tls::write_private(&kept, &text)?;
    }
    let event = AuditEvent::new("audit.differs", Outcome::Failure).detail("forwarded", mark.seq);
    app.vault.record(&system, event).map(drop)
}

/// First the database, then the file: after a stop in between the batch is not sent again, and the file is only behind.
fn note(app: &App, mark: &Mark) -> Result<(), sv_core::Error> {
    let text = serde_json::to_vec(mark).map_err(|_| sv_core::Error::Integrity)?;
    app.forwarder.state().mark = Some(mark.clone());
    let op = KvOp::Put {
        collection: COLLECTION.into(),
        key: KEY.into(),
        value: SecretBytes::new(text.clone()),
        // With an end the core writes no audit record of its own for it. That would have to be forwarded, and so on for
        // ever.
        expires_at: Some(app.now() + MARK_MS),
        expected: None,
    };
    let system = Context::system("forwarding");
    app.vault.kv_write(&system, vec![op], Vec::new())?;
    if let Err(e) = crate::tls::write_private(&beside(app), &text) {
        tracing::warn!(kind = %e.kind(), "the mark of the forwarding cannot be written");
    }
    Ok(())
}

/// Ok(true): there may be more at once.
async fn step(app: &Arc<App>) -> Result<bool, Trouble> {
    let a = Arc::clone(app);
    let found = tokio::task::spawn_blocking(move || next(&a)).await;
    let Some(batch) = found.map_err(|_| Trouble::Vault)?? else {
        return Ok(false);
    };
    deliver(&batch.settings, &batch.data).await?;
    let a = Arc::clone(app);
    let done = tokio::task::spawn_blocking(move || note(&a, &batch.last).map(|()| batch.full));
    done.await
        .map_err(|_| Trouble::Vault)?
        .map_err(|_| Trouble::Vault)
}

pub async fn run(app: Arc<App>, mut stopped: watch::Receiver<bool>) {
    let mut pause = LOOK;
    loop {
        tokio::select! {
            _ = stopped.wait_for(|s| *s) => return,
            () = app.forwarder.wake.notified() => pause = LOOK,
            () = sleep(pause) => {}
        }
        let result = step(&app).await;
        let trouble = result.as_ref().err().copied();
        let before = std::mem::replace(&mut app.forwarder.state().trouble, trouble);
        pause = match result {
            Ok(true) => Duration::ZERO,
            Ok(false) => LOOK,
            Err(Trouble::Unconfirmed) => UNCONFIRMED_PAUSE,
            Err(_) => (pause.max(LOOK) * 2).min(LONGEST_PAUSE),
        };
        if let Some(t) = trouble
            && before != trouble
        {
            tracing::error!(reason = %t, "the audit is not forwarded");
        } else if before.is_some() && trouble.is_none() {
            tracing::info!("the audit is forwarded again");
        }
    }
}

pub fn warnings(app: &App, out: &mut Vec<Warning>) -> Result<(), Fail> {
    let mut add = |severity, code: &str, message: String| {
        out.push(Warning {
            severity,
            code: code.into(),
            message,
        });
    };
    let damaged = settings::is_damaged::<SyslogSettings>(&app.vault, settings::SYSLOG)?;
    if !damaged && !settings(app)?.enabled {
        add(
            Severity::Info,
            "syslog_off",
            "The audit is not forwarded to a log server, so an old copy of the whole vault cannot be noticed.".into(),
        );
        return Ok(());
    }
    let (trouble, mark) = {
        let s = app.forwarder.state();
        (s.trouble, s.mark.as_ref().map_or(0, |m| m.seq))
    };
    // Known at once, not only after the next try to send.
    if let Some(t) = damaged.then_some(Trouble::Damaged).or(trouble) {
        let waiting = app.vault.audit_head()?.seq.saturating_sub(mark);
        add(
            Severity::Warning,
            "syslog_down",
            format!("{waiting} audit records wait for the log server. {t}"),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Y1, Y7.
    #[test]
    fn a_message_has_the_form_of_the_standard() {
        let mut out = Vec::new();
        let evil = serde_json::to_string("x\n<14>1 - - - - - - forged \u{0}").unwrap();
        frame(
            &mut out,
            "vault host",
            1_766_000_000_123,
            4,
            "secret.reveal",
            7,
            &evil,
        );
        let text = String::from_utf8(out).unwrap();
        let (len, rest) = text.split_once(' ').unwrap();
        assert_eq!(len.parse::<usize>().unwrap(), rest.len());
        assert!(rest.starts_with(
            "<108>1 2025-12-17T19:33:20.123Z vault?host sr-vault - secret.reveal [meta sequenceId=\"7\"] \""
        ), "{rest}");
        assert!(!rest.chars().any(char::is_control));
    }

    #[test]
    fn fields_are_short_ascii() {
        assert_eq!(field("", 5), "-");
        assert_eq!(field("a b\u{e9}\n", 9), "a?b??");
        assert_eq!(field("abcdef", 3), "abc");
    }

    #[test]
    fn unusable_settings_are_said() {
        let s = |host: &str, port, ca: &str| SyslogSettings {
            enabled: true,
            host: host.into(),
            port,
            ca_pem: ca.into(),
        };
        let ca = rcgen::generate_simple_self_signed(vec!["x".into()])
            .unwrap()
            .cert
            .pem();
        check(&s("log.corp.example", 6514, &ca)).unwrap();
        check(&s("10.0.0.7", 6514, &ca)).unwrap();
        for bad in [
            s("", 6514, &ca),
            s("a b", 6514, &ca),
            s("x", 0, &ca),
            s("x", 1, ""),
            s("x", 1, "no"),
        ] {
            assert!(check(&bad).is_err());
        }
    }
}
