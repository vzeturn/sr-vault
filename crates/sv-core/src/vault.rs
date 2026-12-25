//! API outline. The bodies follow in the next commits.
#![allow(unused_variables)]
use crate::*;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::Path,
    sync::Arc,
};
use sv_types::*;

pub struct Vault {}

impl Vault {
    /// Opens or creates the file (mode 0600). A second open of the same file fails.
    pub fn open(path: &Path, options: Options) -> Result<Self> {
        Err(Error::Sealed)
    }
    /// For special storage and for tests that inject disk failures.
    pub fn from_database(db: redb::Database, options: Options) -> Result<Self> {
        Err(Error::Sealed)
    }
    pub fn status(&self) -> SealStatus {
        SealStatus {
            initialised: false,
            sealed: true,
            shares_needed: 0,
            shares_given: 0,
            auto_unseal: false,
            root_rotation: false,
            failed: false,
        }
    }
    /// First setup, once. The vault is unsealed afterwards. The shares exist only in this answer.
    /// Next step of the server: `put_grant` for the first owner, with `Context::system`.
    pub fn init(&self, ctx: &Context, options: ShareOptions) -> Result<Vec<Share>> {
        Err(Error::Sealed)
    }
    /// Gives one share. Unseals when enough are given. After `WrongShares` all must be given again.
    /// Half given sets are forgotten after 15 minutes.
    pub fn unseal_share(&self, ctx: &Context, share: &str) -> Result<SealStatus> {
        Err(Error::Sealed)
    }
    /// Unseals with the machine bound key. On failure the shares still work.
    pub fn unseal_auto(&self, ctx: &Context, auto: &dyn AutoUnseal) -> Result<()> {
        Err(Error::Sealed)
    }
    /// Wipes the keys. They are wiped even when the audit record cannot be written (then an error is returned).
    /// Not checked against roles: use `authorize` first for people.
    pub fn seal(&self, ctx: &Context) -> Result<()> {
        Err(Error::Sealed)
    }
    /// Owner or system.
    pub fn enable_auto_unseal(&self, ctx: &Context, auto: &dyn AutoUnseal) -> Result<()> {
        Err(Error::Sealed)
    }
    /// Owner or system.
    pub fn disable_auto_unseal(&self, ctx: &Context) -> Result<()> {
        Err(Error::Sealed)
    }
    /// New shares; the old ones stop working. Needs enough old shares. Owner only.
    pub fn rekey_shares(
        &self,
        ctx: &Context,
        shares: &[&str],
        options: ShareOptions,
    ) -> Result<Vec<Share>> {
        Err(Error::Sealed)
    }
    /// Starts a new root key. Needs enough shares, Owner only. Then call `root_rotation_step` until
    /// `finished`; it may be stopped and resumed at any point, also after a restart. Give `auto` when
    /// automatic unseal is on, otherwise it is switched off.
    pub fn start_root_rotation(
        &self,
        ctx: &Context,
        shares: &[&str],
        auto: Option<&dyn AutoUnseal>,
    ) -> Result<()> {
        Err(Error::Sealed)
    }
    /// Moves up to `max_rows` rows to the new key in one transaction.
    pub fn root_rotation_step(&self, max_rows: usize) -> Result<RotationProgress> {
        Err(Error::Sealed)
    }
    /// Subkey `sv/v1/session` for the server (CSRF, tickets). Changes with the root key.
    pub fn session_key(&self) -> Result<SecretBytes> {
        Err(Error::Sealed)
    }

    /// Refuses changes other than audit (disk almost full). Reveals still work.
    pub fn set_read_only(&self, on: bool) {}
    pub fn stats(&self) -> Result<Stats> {
        Err(Error::Sealed)
    }

    /// Needs `write` on the name. `token` as in `NewVersion`.
    pub fn create_secret(
        &self,
        ctx: &Context,
        input: SecretInput,
        token: Option<String>,
    ) -> Result<Secret> {
        Err(Error::Sealed)
    }
    /// `NotFound` when the caller holds no capability on it.
    pub fn get_secret(&self, ctx: &Context, target: &SecretRef) -> Result<Secret> {
        Err(Error::Sealed)
    }
    /// Sorted by name; the cursor is opaque. Only secrets on which the caller has a capability.
    pub fn list_secrets(
        &self,
        ctx: &Context,
        filter: &SecretFilter,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<SecretMeta>> {
        Err(Error::Sealed)
    }
    /// `write` for description, tags, kind, end date and values; `manage` as well for name, sensitivity and
    /// the reason and approval switches. A move that gives the mover new rights is refused.
    pub fn update_secret(
        &self,
        ctx: &Context,
        id: &str,
        input: SecretInput,
        expected: Option<u64>,
    ) -> Result<Secret> {
        Err(Error::Sealed)
    }
    /// `write`, or `rotate` when the only stage is AWSPENDING.
    pub fn put_version(
        &self,
        ctx: &Context,
        id: &str,
        new: NewVersion,
        expected: Option<u64>,
    ) -> Result<VersionRecord> {
        Err(Error::Sealed)
    }
    /// Moves labels, all or nothing. Moving AWSCURRENT puts AWSPREVIOUS on the old one. `write` or `rotate`.
    pub fn change_stages(
        &self,
        ctx: &Context,
        id: &str,
        changes: &[StageChange],
        expected: Option<u64>,
    ) -> Result<Secret> {
        Err(Error::Sealed)
    }
    pub fn versions(&self, ctx: &Context, id: &str) -> Result<Vec<VersionRecord>> {
        Err(Error::Sealed)
    }
    /// Soft delete, `manage`. The name stays taken until the purge.
    pub fn delete_secret(&self, ctx: &Context, id: &str, expected: Option<u64>) -> Result<Secret> {
        Err(Error::Sealed)
    }
    pub fn restore_secret(&self, ctx: &Context, id: &str) -> Result<Secret> {
        Err(Error::Sealed)
    }
    /// Removes for good what was deleted more than `older_than_ms` ago (at least 7 days). Owner or system.
    pub fn purge_deleted(&self, ctx: &Context, older_than_ms: i64) -> Result<u64> {
        Err(Error::Sealed)
    }
    /// Summary shown in lists. `rotate`.
    pub fn set_rotation(
        &self,
        ctx: &Context,
        id: &str,
        rotation: Option<RotationSummary>,
    ) -> Result<Secret> {
        Err(Error::Sealed)
    }

    /// For people: checks `reveal`, reason and approval, writes the audit record durably, then returns the values.
    /// Empty `fields` means all.
    pub fn reveal(&self, ctx: &Context, id: &str, request: &RevealRequest) -> Result<Opened> {
        Err(Error::Sealed)
    }
    /// For machines (capability `use`) and the system. Refused for people. Reason and approval do not apply.
    pub fn read_for_app(
        &self,
        ctx: &Context,
        target: &SecretRef,
        version: &VersionSelector,
    ) -> Result<Opened> {
        Err(Error::Sealed)
    }

    /// Needs `reveal` on the secret and a reason. Waits at most 24 hours.
    pub fn request_approval(
        &self,
        ctx: &Context,
        secret_id: &str,
        reason: &str,
    ) -> Result<ApprovalRecord> {
        Err(Error::Sealed)
    }
    /// Another person with `manage` on the secret, or an Owner. Refusing an approved request takes it back.
    /// `release_minutes` 1 to 1440.
    pub fn decide_approval(
        &self,
        ctx: &Context,
        id: &str,
        approve: bool,
        release_minutes: u32,
    ) -> Result<ApprovalRecord> {
        Err(Error::Sealed)
    }
    /// The caller's own requests and those the caller may decide, newest first.
    pub fn list_approvals(&self, ctx: &Context) -> Result<Vec<ApprovalRecord>> {
        Err(Error::Sealed)
    }

    /// Active system roles of an actor, from grants.
    pub fn roles(&self, actor: &Actor) -> Result<Vec<SystemRole>> {
        Err(Error::Sealed)
    }
    /// Active capabilities of an actor on a name.
    pub fn capabilities(&self, actor: &Actor, name: &str) -> Result<Vec<Capability>> {
        Err(Error::Sealed)
    }
    /// Ok for the system and for holders of one of the roles; otherwise records the denial under `action`.
    pub fn authorize(&self, ctx: &Context, roles: &[SystemRole], action: &str) -> Result<()> {
        Err(Error::Sealed)
    }
    /// Owner, admin, auditor or system.
    pub fn list_grants(&self, ctx: &Context) -> Result<Vec<Grant>> {
        Err(Error::Sealed)
    }
    /// Empty id creates. The folder "/" means everything. Owner may give all; admin only capabilities on
    /// folders where the admin has `manage`, never to themself and never a system role.
    pub fn put_grant(&self, ctx: &Context, grant: Grant) -> Result<Grant> {
        Err(Error::Sealed)
    }
    /// Same rules as `put_grant`. The last owner grant without end date stays.
    pub fn delete_grant(&self, ctx: &Context, id: &str) -> Result<()> {
        Err(Error::Sealed)
    }

    pub fn kv_get(&self, collection: &str, key: &str) -> Result<Option<KvItem>> {
        Err(Error::Sealed)
    }
    /// Sorted by key, starting after `after`.
    pub fn kv_list(
        &self,
        collection: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<KvItem>> {
        Err(Error::Sealed)
    }
    /// All or nothing, with the audit records in the same transaction. Returns the new revisions (0 for a delete).
    pub fn kv_write(
        &self,
        ctx: &Context,
        ops: Vec<KvOp>,
        events: Vec<AuditEvent>,
    ) -> Result<Vec<u64>> {
        Err(Error::Sealed)
    }
    /// Removes expired records of every collection.
    pub fn kv_purge_expired(&self) -> Result<u64> {
        Err(Error::Sealed)
    }

    /// Returns when the record is durable, with its number. While sealed it goes to the spool (number 0).
    pub fn record(&self, ctx: &Context, event: AuditEvent) -> Result<u64> {
        Err(Error::Sealed)
    }
    /// Keyed hash of, for example, a failed user name, for `details`. Needs an unsealed vault.
    pub fn fingerprint(&self, text: &str) -> Result<String> {
        Err(Error::Sealed)
    }
    /// Newest first. Owner, auditor or system. A page may hold fewer items than `limit` and still have a cursor.
    pub fn audit_query(
        &self,
        ctx: &Context,
        filter: &AuditFilter,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<AuditRecord>> {
        Err(Error::Sealed)
    }
    /// Oldest first from `seq`, for the syslog forwarder. System only.
    pub fn audit_since(&self, ctx: &Context, seq: u64, limit: usize) -> Result<Vec<AuditRecord>> {
        Err(Error::Sealed)
    }
    /// Number of records per action and outcome since a time.
    pub fn audit_counts(
        &self,
        ctx: &Context,
        since: TimeMs,
    ) -> Result<BTreeMap<(String, Outcome), u64>> {
        Err(Error::Sealed)
    }
    /// Checks the whole chain; `known` is a record held outside (syslog).
    pub fn audit_verify(&self, ctx: &Context, known: Option<&AuditAnchor>) -> Result<ChainStatus> {
        Err(Error::Sealed)
    }
    pub fn audit_head(&self) -> Result<AuditAnchor> {
        Err(Error::Sealed)
    }
    /// Ed25519 key of the current checkpoints, hex.
    pub fn audit_public_key(&self) -> Result<String> {
        Err(Error::Sealed)
    }
    /// Signed JSON lines from the oldest record up to `through`. Owner, auditor or system.
    pub fn audit_export(
        &self,
        ctx: &Context,
        through: u64,
        out: &mut dyn Write,
    ) -> Result<ArchiveInfo> {
        Err(Error::Sealed)
    }
    /// Removes records up to `through`, only when an export covered them and they are older than `older_than_ms`.
    /// Owner or system.
    pub fn audit_prune(&self, ctx: &Context, through: u64, older_than_ms: i64) -> Result<u64> {
        Err(Error::Sealed)
    }

    /// Consistent encrypted copy. Restoring needs the recovery shares. Owner, admin, operator or system.
    pub fn backup(&self, ctx: &Context, out: &mut dyn Write) -> Result<BackupInfo> {
        Err(Error::Sealed)
    }
}

/// Restores a backup into an empty directory as `file`. Refused when `file` exists. Nothing is left on failure.
/// The vault is sealed afterwards; the shares of the backup open it.
pub fn restore_backup(input: &mut dyn Read, shares: &[&str], file: &Path) -> Result<BackupInfo> {
    Err(Error::Sealed)
}

/// Checks a file written by `audit_export` against a public key kept elsewhere.
pub fn verify_archive(input: &mut dyn Read, public_key: &str) -> Result<ArchiveInfo> {
    Err(Error::Sealed)
}

/// Runs vault calls on tokio's blocking pool, at most `parallel` at a time.
#[derive(Clone)]
pub struct AsyncVault {
    vault: Arc<Vault>,
    permits: Arc<tokio::sync::Semaphore>,
}
impl AsyncVault {
    pub fn new(vault: Arc<Vault>, parallel: usize) -> Self {
        Self {
            vault,
            permits: Arc::new(tokio::sync::Semaphore::new(parallel)),
        }
    }
    pub fn vault(&self) -> &Arc<Vault> {
        &self.vault
    }
    /// `Busy` when all places are taken for more than a second. A call that started runs to its end even
    /// when the caller goes away, so its audit record is never lost.
    pub async fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Vault) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let wait = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            self.permits.clone().acquire_owned(),
        );
        let permit = wait
            .await
            .map_err(|_| Error::Busy)?
            .map_err(|_| Error::Busy)?;
        let vault = self.vault.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f(&vault)
        })
        .await
        .map_err(|_| Error::Storage)?
    }
}
