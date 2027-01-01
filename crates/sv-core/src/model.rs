//! Types of the public API that are not shared with the browser.
use crate::crypto::SecretBytes;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use sv_types::*;
use zeroize::{Zeroize, Zeroizing};

pub const STAGE_CURRENT: &str = "AWSCURRENT";
pub const STAGE_PENDING: &str = "AWSPENDING";
pub const STAGE_PREVIOUS: &str = "AWSPREVIOUS";

/// Who acts. Built by the server after sign-in, never from fields of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    pub kind: ActorKind,
    /// Stable id, the same string that a `User` or `Machine` grant names.
    pub id: String,
    pub display: String,
    pub method: Option<AuthMethod>,
    pub saml_groups: Vec<String>,
    /// Distinguished names; compared without regard to ASCII case.
    pub ldap_groups: Vec<String>,
}

impl Actor {
    /// The server itself (scheduler, rotation, forwarder). May do everything except `reveal`.
    pub fn system(component: &str) -> Self {
        Self {
            kind: ActorKind::System,
            id: component.to_owned(),
            display: component.to_owned(),
            method: None,
            saml_groups: Vec::new(),
            ldap_groups: Vec::new(),
        }
    }
    pub fn user(id: &str, display: &str, method: AuthMethod) -> Self {
        Self {
            kind: ActorKind::User,
            id: id.to_owned(),
            display: display.to_owned(),
            method: Some(method),
            saml_groups: Vec::new(),
            ldap_groups: Vec::new(),
        }
    }
    pub fn machine(id: &str, display: &str, method: AuthMethod) -> Self {
        Self {
            kind: ActorKind::Machine,
            ..Self::user(id, display, method)
        }
    }
}

/// Who, from where, in which request. Goes into every audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    pub actor: Actor,
    pub source_ip: Option<String>,
    /// Not the session token: an id that is safe to store.
    pub session_id: Option<String>,
    pub request_id: String,
}

impl Context {
    pub fn system(component: &str) -> Self {
        Self {
            actor: Actor::system(component),
            source_ip: None,
            session_id: None,
            request_id: uuid::Uuid::new_v4().to_string(),
        }
    }
}

/// What happened, for `Vault::record` and for writes that carry their own audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// Dotted verb, for example "auth.ldap".
    pub action: String,
    pub target_id: Option<String>,
    pub target_name: Option<String>,
    pub outcome: Outcome,
    pub reason: Option<String>,
    /// Never values, passwords, codes, tokens or a failed user name (use `Vault::fingerprint`).
    pub details: BTreeMap<String, String>,
}

impl AuditEvent {
    pub fn new(action: &str, outcome: Outcome) -> Self {
        Self {
            action: action.to_owned(),
            target_id: None,
            target_name: None,
            outcome,
            reason: None,
            details: BTreeMap::new(),
        }
    }
    pub fn target(mut self, id: &str, name: Option<&str>) -> Self {
        self.target_id = Some(id.to_owned());
        self.target_name = name.map(str::to_owned);
        self
    }
    pub fn reason(mut self, reason: Option<&str>) -> Self {
        self.reason = reason.map(str::to_owned);
        self
    }
    pub fn detail(mut self, key: &str, value: impl ToString) -> Self {
        self.details.insert(key.to_owned(), value.to_string());
        self
    }
    /// A list with commas. A long one goes into several details ("fields", "fields.2", ...), because a
    /// text that is too long would be cut. An empty one is left out.
    pub(crate) fn list(mut self, key: &str, items: &[impl ToString]) -> Self {
        const PART: usize = 1000;
        let mut parts: Vec<String> = Vec::new();
        for item in items.iter().map(ToString::to_string) {
            match parts.last_mut() {
                Some(p) if p.chars().count() + item.chars().count() < PART => {
                    p.push(',');
                    p.push_str(&item);
                }
                _ => parts.push(item),
            }
        }
        for (i, part) in parts.into_iter().enumerate() {
            let key = match i {
                0 => key.to_owned(),
                _ => format!("{key}.{}", i + 1),
            };
            self.details.insert(key, part);
        }
        self
    }
}

/// Field values of one version. Wiped on drop, no Debug output of the content.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretValues {
    fields: BTreeMap<String, String>,
    /// The text that an application sent, when printing the fields would not give the same bytes.
    #[serde(skip)]
    original: Option<String>,
}

impl SecretValues {
    pub fn new(values: BTreeMap<String, String>) -> Self {
        Self {
            fields: values,
            original: None,
        }
    }
    /// Keeps the exact text that the fields were read from.
    pub fn with_original(mut self, text: String) -> Self {
        self.drop_original();
        self.original = Some(text);
        self
    }
    pub fn original(&self) -> Option<&str> {
        self.original.as_deref()
    }
    fn drop_original(&mut self) {
        self.original.take().iter_mut().for_each(Zeroize::zeroize);
    }
    pub fn get(&self, field: &str) -> Option<&str> {
        self.fields.get(field).map(String::as_str)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.fields.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
    pub fn fields(&self) -> Vec<String> {
        self.fields.keys().cloned().collect()
    }
    /// Hands the plain map over, for the answer to the caller. It is no longer wiped.
    pub fn into_plain(mut self) -> BTreeMap<String, String> {
        std::mem::take(&mut self.fields)
    }
    pub(crate) fn keep_only(&mut self, fields: &[String]) {
        // The exact text holds every field: it stays only when every field stays.
        if self.fields.keys().all(|k| fields.contains(k)) {
            return;
        }
        self.drop_original();
        for (k, v) in &mut self.fields {
            if !fields.contains(k) {
                v.zeroize();
            }
        }
        self.fields.retain(|k, _| fields.contains(k));
    }
}
impl Drop for SecretValues {
    fn drop(&mut self) {
        self.drop_original();
        self.fields.values_mut().for_each(Zeroize::zeroize);
    }
}
impl std::fmt::Debug for SecretValues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretValues({} fields)", self.fields.len())
    }
}

/// Metadata plus the revision for optimistic concurrency (use it as ETag).
#[derive(Debug, Clone, PartialEq)]
pub struct Secret {
    pub meta: SecretMeta,
    pub revision: u64,
}

/// A version without its values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionRecord {
    pub version: u32,
    pub created_at: TimeMs,
    pub created_by: String,
    pub stages: Vec<String>,
    pub fields: Vec<String>,
    /// Client request token (the AWS VersionId); a random UUID if the caller gave none.
    pub token: String,
    /// Only the actor who made a version may repeat its request.
    pub created_by_kind: ActorKind,
    /// Labels named in the request that made this version. `stages` are the labels it has now.
    pub asked_stages: Vec<String>,
}
impl VersionRecord {
    pub fn info(&self) -> VersionInfo {
        VersionInfo {
            version: self.version,
            created_at: self.created_at,
            created_by: self.created_by.clone(),
            stages: self.stages.clone(),
        }
    }
}

/// Opened values with their version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub secret_id: Id,
    pub name: String,
    pub version: VersionRecord,
    pub values: SecretValues,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretRef {
    Id(Id),
    Name(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum VersionSelector {
    #[default]
    Current,
    Stage(String),
    Number(u32),
    /// Client request token (AWS VersionId).
    Token(String),
}

/// A new version. Empty `stages` means AWSCURRENT.
#[derive(Debug, Default)]
pub struct NewVersion {
    pub values: SecretValues,
    pub stages: Vec<String>,
    /// The same actor with the same token, values and stages again: the stored version is returned and
    /// the repeat is recorded. Any other use of the token is one and the same conflict.
    pub token: Option<String>,
}

/// Puts a label on a version (`Some`) or takes it off (`None`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageChange {
    pub stage: String,
    pub to: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecretFilter {
    /// Text in name, description or tags, without regard to case.
    pub q: Option<String>,
    /// Whole path segments, as in grants.
    pub folder: Option<String>,
    pub kind: Option<SecretKind>,
    /// Only deleted secrets instead of only live ones.
    pub deleted: bool,
}

/// An approval request with the stable ids behind the display names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub id: Id,
    pub secret_id: Id,
    pub secret_name: String,
    pub requester_id: String,
    pub requester_kind: ActorKind,
    pub requester_display: String,
    pub reason: String,
    pub state: ApprovalState,
    pub created_at: TimeMs,
    pub release_until: Option<TimeMs>,
    pub decided_by_id: Option<String>,
    pub decided_by_display: Option<String>,
    /// Less protection instead of a value. Whoever decides must see it.
    pub change: Option<ProtectionChange>,
}

impl ApprovalRecord {
    /// For the API. `requester` and `decided_by` are display names.
    pub fn dto(&self) -> Approval {
        Approval {
            id: self.id.clone(),
            secret_id: self.secret_id.clone(),
            secret_name: self.secret_name.clone(),
            requester: self.requester_display.clone(),
            reason: self.reason.clone(),
            state: self.state,
            created_at: self.created_at,
            release_until: self.release_until,
            decided_by: self.decided_by_display.clone(),
            change: self.change.clone(),
        }
    }
}

/// One recovery share as printable text ("SRV1-..."). No Debug output, wiped on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct Share(pub(crate) Zeroizing<String>);
impl Share {
    /// The text to show once to its holder.
    pub fn expose(&self) -> &str {
        &self.0
    }
}
impl std::fmt::Debug for Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Share(..)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareOptions {
    pub threshold: u8,
    pub shares: u8,
}
impl Default for ShareOptions {
    fn default() -> Self {
        Self {
            threshold: 3,
            shares: 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealStatus {
    pub initialised: bool,
    pub sealed: bool,
    pub shares_needed: u8,
    pub shares_given: u8,
    pub auto_unseal: bool,
    /// A root key rotation was started and is not finished: call `root_rotation_step`.
    pub root_rotation: bool,
    /// The disk failed or damaged data stopped a request: keys are wiped, the process must be restarted.
    pub failed: bool,
    /// False after `init` until enough shares were given back with `confirm_share`.
    pub shares_confirmed: bool,
    /// `rekey_shares` made a new set that is not confirmed yet. The old set is still the valid one.
    pub new_shares_waiting: bool,
    /// Why the stored state cannot be proven. Only `accept_state` ends this. Automatic unseal is off then.
    pub recovery: Option<String>,
    pub space: Space,
    /// Result of the last `audit_verify` with a known record since the unseal.
    pub outside_copy: OutsideCopy,
    /// The clock is this much behind the newest time seen. Rights and end dates follow the newest time.
    pub clock_behind_ms: i64,
}

/// What the audit chain holds about a row that came through a recovery. It helps the owner to decide and proves
/// nothing: an old file has old records that fit it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainSays {
    /// Nothing against it: the last record fits, or there is none. That is no proof.
    Nothing,
    /// The last record of it tells something else: this is an older or foreign row.
    Changed,
    /// It was removed.
    Removed,
}
/// A grant or secret that came through a recovery. An owner looks at it and then calls
/// `confirm_unproven`, or removes it.
#[derive(Debug, Clone, PartialEq)]
pub struct Unproven {
    pub id: Id,
    pub chain: ChainSays,
    pub item: UnprovenItem,
}
#[derive(Debug, Clone, PartialEq)]
pub enum UnprovenItem {
    /// Gives nothing.
    Grant(Grant),
    /// Reason and approval are asked for and the sensitivity is the highest; programs get nothing. `stored` is
    /// what the row said. After `confirm_unproven` the protection stays until it is changed in the usual ways.
    Secret {
        name: String,
        stored: ProtectionChange,
    },
}
/// A row of the key-value collection that came through a recovery. `kv_get` does not know it
/// until `confirm_unproven`; `remove_unproven_row` refuses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnprovenRow {
    pub id: Id,
    pub chain: ChainSays,
    /// The row is damaged or gone in the file. There is no value to show and nothing to confirm. It can be
    /// written again without a condition, or removed. Empty names: nobody can say which row it was.
    pub lost: bool,
    pub collection: String,
    /// What the row said.
    pub item: KvItem,
}
/// Answer of `accept_state`. All of it is in the audit chain too.
#[derive(Debug, Clone, PartialEq)]
pub struct Accepted {
    pub status: SealStatus,
    /// Everything that waits for an owner now.
    pub unproven: Vec<Unproven>,
    /// Requests and releases are never taken over.
    pub approvals_removed: u64,
    /// Lasting rows of the key-value collection: all of them are switched off now. The list is
    /// `unproven_collection`. Rows with an end, such as sessions, are removed and not counted here.
    pub collection_unproven: u64,
    /// Grants, secrets and lasting rows of the collection that the vault or the chain knows and that are not in
    /// the file. What an earlier accept left as lost counts again.
    pub missing: u64,
    /// A lasting row of the collection is gone, or may be gone, and nobody can say which one: the records are not
    /// whole and the old proofs cannot be used. `unproven_collection` has an entry without a name for it. Until
    /// an owner has looked the settings through and removes it, what is not there is `Integrity`.
    pub lost_unnamed: bool,
    /// Rows that do not open. They are not used.
    pub unreadable: u64,
}

/// Room on the disk of the database file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Space {
    #[default]
    Enough,
    /// Changes are refused with `ReadOnly`; reveals and audit still work.
    Low,
    /// Only seal, unseal, export, prune and taking away grants and approvals work.
    Full,
}

/// An older copy of the whole file is consistent in itself. Only a record kept outside can show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutsideCopy {
    #[default]
    NotCompared,
    Matches,
    Differs,
}

/// Answer of `audit_counts`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuditCounts {
    pub counts: BTreeMap<(String, Outcome), u64>,
    /// False when there were more records than one call looks at.
    pub complete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationProgress {
    pub finished: bool,
    /// Rows changed to the new key in this call.
    pub changed: u64,
}

/// Binds the root key to this machine, for example with a TPM 2.0. Implemented outside this crate.
pub trait AutoUnseal: Send + Sync {
    /// Seals 32 bytes so that only this machine in a trusted state can open them.
    fn seal(&self, root_key: &[u8]) -> Result<Vec<u8>, AutoUnsealError>;
    fn unseal(&self, blob: &[u8]) -> Result<SecretBytes, AutoUnsealError>;
}
/// No detail on purpose: log it inside the implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("automatic unseal failed")]
pub struct AutoUnsealError;

/// One record of the encrypted key-value collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvItem {
    pub key: String,
    pub revision: u64,
    pub value: SecretBytes,
    pub expires_at: Option<TimeMs>,
}

/// `expected`: None = do not check, Some(0) = must not exist yet, Some(n) = must be revision n.
/// An expired record counts as absent.
#[derive(Debug)]
pub enum KvOp {
    Put {
        collection: String,
        key: String,
        value: SecretBytes,
        expires_at: Option<TimeMs>,
        expected: Option<u64>,
    },
    Delete {
        collection: String,
        key: String,
        expected: Option<u64>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditFilter {
    pub from: Option<TimeMs>,
    pub to: Option<TimeMs>,
    pub actor_id: Option<String>,
    /// Whole dotted parts: "secret" finds "secret.reveal", not "secrets.x".
    pub action: Option<String>,
    pub target_id: Option<String>,
    pub outcome: Option<Outcome>,
    /// Text in target name, actor display or reason, without regard to case.
    pub q: Option<String>,
}

/// A point of the chain known outside, for example the last record the syslog server holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditAnchor {
    pub seq: u64,
    pub hash: String,
}

/// A damaged part of the chain that somebody accepted with recovery shares (`Vault::audit_accept_damage`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditGap {
    pub first: u64,
    pub last: u64,
    /// The record that tells who accepted it and when.
    pub record: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveInfo {
    pub first_seq: u64,
    pub last_seq: u64,
    pub records: u64,
    pub sha256: String,
    /// Ed25519, hex. Compare it with `Vault::audit_public_key` kept elsewhere.
    pub public_key: String,
    /// Damaged parts inside these records. Not empty: records are missing here or cannot be read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<AuditGap>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupInfo {
    pub id: Id,
    pub created_at: TimeMs,
    pub rows: u64,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub secrets: u64,
    pub deleted: u64,
    /// Of the secrets that are not deleted.
    pub versions: u64,
    pub expiring_30d: u64,
    pub grants: u64,
    pub approvals_waiting: u64,
    pub audit_records: u64,
}

pub type Clock = Arc<dyn Fn() -> TimeMs + Send + Sync>;
/// Free bytes on the disk of the database file.
pub type FreeSpace = Arc<dyn Fn() -> u64 + Send + Sync>;

#[derive(Clone)]
pub struct Options {
    pub clock: Clock,
    /// Writes and reveals waiting for the disk; above it callers get `Busy`.
    pub queue: usize,
    /// Most operations that share one disk sync.
    pub max_batch: usize,
    pub checkpoint_records: u64,
    pub checkpoint_ms: i64,
    /// Events kept while sealed; above it only their number is kept.
    pub max_spool: u64,
    /// Values waiting for the disk, in bytes; above it callers get `Busy`.
    pub queue_bytes: usize,
    /// Size of the reserve file beside the database. It is given up when the disk is full and
    /// seal, unseal, export or prune must write. Below this much free space changes are refused.
    /// 0 switches the watch off.
    pub reserve_bytes: u64,
    /// Asked before every commit. None: the file system of the database file.
    pub free_space: Option<FreeSpace>,
    /// Longest run of a backup, export or verification.
    pub long_job_ms: u64,
    /// Collections in which the program keeps rows without an end. When a row is lost and nothing tells its
    /// name, "there is no such row" is not proven in them, also when no row and no record names them any more.
    pub lasting: Vec<String>,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            clock: Arc::new(system_time),
            queue: 1024,
            max_batch: 256,
            checkpoint_records: 1000,
            checkpoint_ms: 300_000,
            max_spool: 10_000,
            queue_bytes: 64 << 20,
            reserve_bytes: 64 << 20,
            free_space: None,
            long_job_ms: 3_600_000,
            lasting: Vec::new(),
        }
    }
}

fn system_time() -> TimeMs {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}
