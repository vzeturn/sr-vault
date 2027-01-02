//! What happens at the console of the machine, taken over into the audit chain.
//!
//! The root helper keeps a list of numbered events. The server asks for them and writes each as an audit record. In
//! the same transaction it keeps the place of the last one, so an event is stored completely or not at all: a stop at
//! any point neither loses nor doubles one. While the vault is sealed the events wait in the helper.
//!
//! The place is the number, the time and the action of the last stored event. The server asks from one below and
//! expects to see that event first. When it is not there, the helper has another list (a new installation, a restored
//! backup, a lost end of the file). The server then reads the list from the start: no new event is held back by an old
//! number, and what the list still holds is stored once more at most.
use crate::machine::{Machine, MachineError, Network};
use crate::state::App;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use sv_appliance::client::{Client, ClientError};
use sv_appliance::config::{Ipv4, Outbound, SystemConfig, from_api, to_api};
use sv_appliance::proto::{ErrorCode, Event, Request, Response};
use sv_appliance::secret::SecretText;
use sv_core::{AuditEvent, AutoUnseal, AutoUnsealError, Context, KvOp, SecretBytes};
use sv_types::{NetworkSettings, Outcome, Severity, Warning};
use tokio::sync::watch;

const EVERY: Duration = Duration::from_secs(10);
/// The longest pause after failures.
const SLOW: Duration = Duration::from_secs(60);
const WARN_AFTER_MS: i64 = 5 * 60 * 1000;
pub(crate) const COLLECTION: &str = "appliance";
const KEY: &str = "appliance-events";
/// The most events that one answer may hold.
const PAGE: usize = 500;
/// Pages of one turn, so that a helper that never ends cannot keep the task busy.
const PAGES: usize = 40;
const NAME_CHARS: usize = 64;
const DETAIL_CHARS: usize = 256;
/// Questions at the start whether the machine has a TPM, one second apart.
const STATUS_TRIES: u32 = 10;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Place {
    seq: u64,
    time: i64,
    action: String,
}

impl Place {
    fn of(e: &Event) -> Self {
        Self {
            seq: e.seq,
            time: e.time,
            action: e.action.clone(),
        }
    }
}

/// The machine of the appliance: its root helper restarts it and sets its clock.
pub struct Helper {
    socket: PathBuf,
}

impl Helper {
    #[must_use]
    pub const fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    fn ask(&self, request: &Request) -> Result<(), MachineError> {
        self.call(request).map(|_| ())
    }

    fn call(&self, request: &Request) -> Result<Response, MachineError> {
        // A person waits for these, and the request of the browser ends after 30 seconds.
        let limit = match request {
            Request::Status | Request::GetConfig | Request::Confirm { .. } => 5,
            Request::Probe { .. } => 15,
            _ => 60,
        };
        let answer = Client::connect_within(&self.socket, Duration::from_secs(limit))
            .and_then(|mut c| c.call(request));
        answer.map_err(|e| {
            let code = match &e {
                ClientError::Refused { code, .. } => Some(*code),
                _ => None,
            };
            match code {
                Some(ErrorCode::Invalid) => MachineError::Refused,
                Some(ErrorCode::Busy) => MachineError::Waits,
                Some(ErrorCode::NotFound) => MachineError::Over,
                _ => {
                    tracing::error!(error = %e, "the helper of the machine did not do what was asked");
                    MachineError::Failed
                }
            }
        })
    }

    fn config(&self) -> Result<SystemConfig, MachineError> {
        match self.call(&Request::GetConfig)? {
            Response::Config(c) => Ok(*c),
            _ => Err(MachineError::Failed),
        }
    }

    /// The settings in use with another network. The rules for it are those of the console.
    fn with(&self, new: &NetworkSettings) -> Result<(SystemConfig, SystemConfig), MachineError> {
        let old = self.config()?;
        let mut config = old.clone();
        config.network = from_api(new, Some(&old.network)).map_err(|_| MachineError::Refused)?;
        config.check().map_err(|_| MachineError::Refused)?;
        Ok((old, config))
    }
}

impl Machine for Helper {
    fn restart(&self) -> Result<(), MachineError> {
        self.ask(&Request::Restart)
    }

    fn set_clock(&self, time: sv_types::TimeMs) -> Result<(), MachineError> {
        self.ask(&Request::SetClock { time })
    }

    fn let_out(&self, servers: &[SocketAddr]) -> Result<(), MachineError> {
        let one = |s: &SocketAddr| Outbound::server(s.ip(), s.port());
        let list: Option<Vec<Outbound>> = servers.iter().map(one).collect();
        let list = list.ok_or(MachineError::Refused)?;
        self.ask(&Request::Outbound { list })
    }

    fn network(&self) -> Result<Network, MachineError> {
        let Response::Status(status) = self.call(&Request::Status)? else {
            return Err(MachineError::Failed);
        };
        Ok(Network {
            settings: to_api(&self.config()?.network),
            waits_until: status.pending.map(|p| p.confirm_before),
        })
    }

    fn try_network(&self, new: &NetworkSettings) -> Result<(), MachineError> {
        let (old, new) = self.with(new)?;
        // The helper asks once more when it changes the settings, but then nobody hears the answer.
        let Ipv4::Static { address, .. } = new.network.ipv4 else {
            return Ok(());
        };
        if old.network.static_ip() == Some(address.addr()) || new.network.vlan.is_some() {
            return Ok(());
        }
        let interface = new.network.interface;
        match self.call(&Request::Probe { interface, address })? {
            Response::Free(true) => Ok(()),
            Response::Free(false) => Err(MachineError::Taken),
            _ => Err(MachineError::Failed),
        }
    }

    fn change_network(&self, new: &NetworkSettings) -> Result<String, MachineError> {
        let (_, config) = self.with(new)?;
        let config = Box::new(config);
        match self.call(&Request::SetConfig { config })? {
            Response::Pending(change) => Ok(change.change_id),
            _ => Err(MachineError::Failed),
        }
    }

    fn confirm_network(&self, change: &str, local: IpAddr) -> Result<(), MachineError> {
        self.ask(&Request::Confirm {
            change_id: change.to_owned(),
            local_ip: Some(local),
        })
    }
}

/// The root key of the vault, sealed by the TPM of the appliance (docs/adr/0009). The root helper does it: this process cannot use the TPM
/// under a policy, and a seal made here would hold no register.
pub struct TpmSeal {
    socket: PathBuf,
}

impl TpmSeal {
    /// None: the machine has no TPM, or its data partition opens with a key file.
    #[must_use]
    pub fn of(socket: PathBuf) -> Option<Self> {
        // The helper can be starting again at the same moment. Without an answer the vault stays closed until the shares come.
        for _ in 0..STATUS_TRIES {
            match Client::connect(&socket).and_then(|mut c| c.call(&Request::Status)) {
                Ok(Response::Status(s)) => return (s.data_key == "tpm").then_some(Self { socket }),
                Ok(_) | Err(ClientError::Refused { .. } | ClientError::Protocol) => break,
                Err(ClientError::Io(_)) => std::thread::sleep(Duration::from_secs(1)),
            }
        }
        tracing::error!("the helper of the machine did not say whether there is a TPM");
        None
    }

    fn ask(&self, request: &Request) -> Result<Response, AutoUnsealError> {
        Client::connect(&self.socket)
            .and_then(|mut c| c.call(request))
            .map_err(|e| {
                tracing::error!(error = %e, "the TPM did not seal or open the root key");
                AutoUnsealError
            })
    }
}

impl AutoUnseal for TpmSeal {
    fn seal(&self, root_key: &[u8]) -> Result<Vec<u8>, AutoUnsealError> {
        let key = SecretText::new(sv_appliance::secret::hex(root_key));
        match self.ask(&Request::SealRoot { key })? {
            Response::SealedRoot(s) => Ok(s.into_bytes()),
            _ => Err(AutoUnsealError),
        }
    }

    fn unseal(&self, blob: &[u8]) -> Result<SecretBytes, AutoUnsealError> {
        let sealed = String::from_utf8(blob.to_vec()).map_err(|_| AutoUnsealError)?;
        match self.ask(&Request::OpenRoot { sealed })? {
            Response::Root(key) => from_hex(key.expose()).ok_or(AutoUnsealError),
            _ => Err(AutoUnsealError),
        }
    }
}

fn from_hex(text: &str) -> Option<SecretBytes> {
    let digit = |b: &u8| {
        char::from(*b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks(2) {
        let [high, low] = pair else { return None };
        out.push((digit(high)? << 4) | digit(low)?);
    }
    Some(SecretBytes::new(out))
}

/// Why events were not taken over. It holds nothing of what the helper said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Nobody answers.
    Helper,
    /// The answer is damaged, too large or not in order.
    Answer,
    /// The vault did not take the records.
    Vault,
}

impl From<ClientError> for Fault {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::Io(_) => Self::Helper,
            ClientError::Refused { .. } | ClientError::Protocol => Self::Answer,
        }
    }
}

/// New events of one question and the place they were asked from.
pub struct Batch {
    events: Vec<Event>,
    /// The revision that the place must still have. None: its row is lost and is written anew.
    revision: Option<u64>,
}

/// Since when events cannot be taken over.
#[derive(Debug, Default)]
pub struct Watch {
    failing: Mutex<Option<i64>>,
}

impl Watch {
    fn since(&self) -> Option<i64> {
        *self.failing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// True when this is news: the first failure, or the end of the failures.
    fn set(&self, failed_at: Option<i64>) -> bool {
        let mut since = self.failing.lock().unwrap_or_else(PoisonError::into_inner);
        let news = since.is_some() != failed_at.is_some();
        *since = match failed_at {
            Some(now) => since.or(Some(now)),
            None => None,
        };
        news
    }
}

/// The socket of the root helper beside the server. Only an appliance has one.
#[must_use]
pub fn helper() -> Option<PathBuf> {
    let socket = std::env::var_os("SV_SYSD_SOCKET").filter(|s| !s.is_empty());
    socket.map(PathBuf::from)
}

fn clip(s: &str, max: usize) -> String {
    s.chars()
        .take(max)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// The action becomes part of the name of the audit record: only the plain letters of such a name.
fn name(action: &str) -> String {
    let n: String = action
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        .take(NAME_CHARS)
        .collect();
    if n.is_empty() { "unknown".into() } else { n }
}

/// One page above `after`, checked and cleaned.
fn ask(helper: &mut Client, after: u64) -> Result<Vec<Event>, Fault> {
    let Response::Events(mut events) = helper.call(&Request::Events { after })? else {
        return Err(Fault::Answer);
    };
    if events.len() > PAGE {
        return Err(Fault::Answer);
    }
    let mut last = after;
    for e in &mut events {
        if e.seq <= last {
            return Err(Fault::Answer);
        }
        last = e.seq;
        e.action = name(&e.action);
        e.by = clip(&e.by, NAME_CHARS);
        e.detail = clip(&e.detail, DETAIL_CHARS);
    }
    Ok(events)
}

/// Asks the helper for what is not in the audit chain yet. It changes nothing on this side.
pub fn fetch(app: &App, socket: &Path) -> Result<Batch, Fault> {
    let (place, revision) = match app.vault.kv_get(COLLECTION, KEY) {
        Ok(Some(item)) => (
            serde_json::from_slice::<Place>(item.value.expose()).ok(),
            Some(item.revision),
        ),
        Ok(None) => (None, Some(0)),
        Err(sv_core::Error::Integrity) => (None, None),
        Err(_) => return Err(Fault::Vault),
    };
    let mut helper = Client::connect(socket)?;
    if let Some(place) = place {
        let mut events = ask(&mut helper, place.seq.saturating_sub(1))?;
        if events.first().is_some_and(|e| Place::of(e) == place) {
            events.remove(0);
            return Ok(Batch { events, revision });
        }
    }
    let events = ask(&mut helper, 0)?;
    Ok(Batch { events, revision })
}

/// Writes the records and the new place in one transaction. The number of records.
pub fn store(app: &App, batch: Batch) -> Result<usize, Fault> {
    let Some(last) = batch.events.last() else {
        return Ok(0);
    };
    let place = serde_json::to_vec(&Place::of(last)).map_err(|_| Fault::Vault)?;
    let op = KvOp::Put {
        collection: COLLECTION.into(),
        key: KEY.into(),
        value: SecretBytes::new(place),
        expires_at: None,
        expected: batch.revision,
    };
    let records: Vec<_> = batch.events.iter().map(record).collect();
    let count = records.len();
    app.vault
        .kv_write(&Context::system("appliance"), vec![op], records)
        .map_err(|_| Fault::Vault)?;
    Ok(count)
}

fn record(e: &Event) -> AuditEvent {
    let outcome = if e.ok {
        Outcome::Success
    } else {
        Outcome::Failure
    };
    let why = (!e.ok && !e.detail.is_empty()).then_some(e.detail.as_str());
    AuditEvent::new(&format!("appliance.{}", e.action), outcome)
        .reason(why)
        .detail("by", &e.by)
        .detail("detail", &e.detail)
        .detail("at_ms", e.time)
        .detail("number", e.seq)
}

/// Takes over everything that waits, page by page.
pub fn take(app: &App, socket: &Path) -> Result<usize, Fault> {
    let mut count = 0;
    for _ in 0..PAGES {
        match store(app, fetch(app, socket)?)? {
            0 => break,
            n => count += n,
        }
    }
    Ok(count)
}

/// One turn of the task. True: nothing failed.
pub fn turn(app: &App, socket: &Path) -> bool {
    let status = app.vault.status();
    // Not the fault of the helper: the events wait there.
    if status.sealed || status.recovery.is_some() || status.failed {
        app.appliance.set(None);
        return true;
    }
    match take(app, socket) {
        Ok(_) => {
            if app.appliance.set(None) {
                tracing::info!("the events of the console are taken over again");
            }
            true
        }
        Err(fault) => {
            if app.appliance.set(Some(app.now())) {
                tracing::warn!(?fault, "the events of the console cannot be taken over");
            }
            false
        }
    }
}

pub fn warnings(app: &App, out: &mut Vec<Warning>) {
    let long = |since: i64| app.now().saturating_sub(since) >= WARN_AFTER_MS;
    if app.appliance.since().is_some_and(long) {
        out.push(Warning {
            severity: Severity::Warning,
            code: "appliance_events".into(),
            message: "What happens at the console of this machine has not reached the audit for some minutes. \
                      The events wait in the machine."
                .into(),
        });
    }
}

pub async fn run(app: Arc<App>, socket: PathBuf, mut stopped: watch::Receiver<bool>) {
    let mut pause = EVERY;
    loop {
        let (a, s) = (Arc::clone(&app), socket.clone());
        // A stop does not wait for a silent helper: what is not stored yet is asked again at the next start.
        let done = tokio::select! {
            _ = stopped.wait_for(|s| *s) => return,
            done = tokio::task::spawn_blocking(move || turn(&a, &s)) => done,
        };
        pause = match done {
            Ok(true) => EVERY,
            Ok(false) => (pause * 2).min(SLOW),
            Err(_) => {
                tracing::error!("the take-over of the console events stopped with a panic");
                SLOW
            }
        };
        tokio::select! {
            _ = stopped.wait_for(|s| *s) => return,
            () = tokio::time::sleep(pause) => {}
        }
    }
}
