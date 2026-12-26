//! A vault with a clock that tests move, and a disk that can fail or lose power.
use redb::{BackendError, Database, StorageBackend, TableDefinition};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, Ordering},
    },
};
use sv_core::*;
use sv_types::*;

pub const MINUTE: i64 = 60_000;
pub const HOUR: i64 = 60 * MINUTE;
pub const DAY: i64 = 24 * HOUR;
pub type Raw = TableDefinition<'static, &'static [u8], &'static [u8]>;

pub fn clock() -> (Clock, Arc<AtomicI64>) {
    let time = Arc::new(AtomicI64::new(1_800_000_000_000));
    let t = time.clone();
    (Arc::new(move || t.load(Ordering::SeqCst)), time)
}
/// Values are made at run time: nothing that looks like a password is in the files.
pub fn random() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}
pub fn one(field: &str, value: &str) -> SecretValues {
    SecretValues::new(BTreeMap::from([(field.to_owned(), value.to_owned())]))
}
pub fn input(name: &str, value: Option<&str>) -> SecretInput {
    SecretInput {
        name: name.into(),
        kind: SecretKind::Login,
        sensitivity: Sensitivity::Normal,
        description: String::new(),
        tags: BTreeMap::new(),
        expires_at: None,
        require_reason: false,
        require_approval: false,
        values: value.map(|v| BTreeMap::from([("password".to_owned(), v.to_owned())])),
    }
}
pub fn sys() -> Context {
    Context::system("test")
}
pub fn ctx(actor: Actor) -> Context {
    Context {
        actor,
        source_ip: Some("10.0.0.9".into()),
        session_id: Some("s-1".into()),
        request_id: random(),
    }
}
pub fn user(id: &str) -> Context {
    ctx(Actor::user(id, &format!("Display {id}"), AuthMethod::Saml))
}
pub fn machine(id: &str) -> Context {
    ctx(Actor::machine(id, id, AuthMethod::MachineSecret))
}
pub fn grant(kind: SubjectKind, subject: &str, folder: &str, caps: &[Capability]) -> Grant {
    Grant {
        id: String::new(),
        subject_kind: kind,
        subject: subject.into(),
        subject_display: subject.into(),
        folder: folder.into(),
        capabilities: caps.to_vec(),
        system_role: None,
        expires_at: None,
    }
}
pub fn role(subject: &str, role: SystemRole) -> Grant {
    Grant {
        system_role: Some(role),
        ..grant(SubjectKind::User, subject, "", &[])
    }
}
pub fn ask(reason: Option<&str>) -> RevealRequest {
    RevealRequest {
        fields: Vec::new(),
        reason: reason.map(str::to_owned),
        version: None,
    }
}
pub fn password(o: &Opened) -> &str {
    o.values.get("password").unwrap()
}

/// "owner" is Owner; "ann" may do everything with secrets.
pub fn first_grants(v: &Vault) {
    v.put_grant(&sys(), role("owner", SystemRole::Owner))
        .unwrap();
    let all = policy::ALL_CAPABILITIES;
    v.put_grant(&sys(), grant(SubjectKind::User, "ann", "/", &all))
        .unwrap();
}

/// First setup with confirmed shares and the first grants.
pub fn set_up(v: &Vault) -> Vec<Share> {
    let shares = v.init(&sys(), ShareOptions::default()).unwrap();
    confirm(v, &shares);
    first_grants(v);
    shares
}
/// Gives three shares back.
pub fn confirm(v: &Vault, shares: &[Share]) {
    for s in &shares[..3] {
        v.confirm_share(&sys(), s.expose(), None).unwrap();
    }
    assert!(v.status().shares_confirmed);
}

pub struct Rig {
    pub dir: tempfile::TempDir,
    pub time: Arc<AtomicI64>,
    pub options: Options,
    pub shares: Vec<Share>,
    vault: Option<Vault>,
}
impl Rig {
    pub fn empty(change: impl FnOnce(&mut Options)) -> Self {
        let (clock, time) = clock();
        let mut options = Options {
            clock,
            reserve_bytes: 0,
            ..Options::default()
        };
        change(&mut options);
        let dir = tempfile::tempdir().unwrap();
        let mut rig = Self {
            dir,
            time,
            options,
            shares: Vec::new(),
            vault: None,
        };
        rig.open();
        rig
    }
    pub fn with(change: impl FnOnce(&mut Options)) -> Self {
        let mut rig = Self::empty(change);
        rig.shares = set_up(rig.v());
        rig
    }
    pub fn new() -> Self {
        Self::with(|_| {})
    }
    pub fn v(&self) -> &Vault {
        self.vault.as_ref().unwrap()
    }
    pub fn path(&self) -> PathBuf {
        self.dir.path().join("vault.db")
    }
    pub fn close(&mut self) {
        self.vault = None;
    }
    pub fn open(&mut self) {
        self.close();
        self.vault = Some(Vault::open(&self.path(), self.options.clone()).unwrap());
    }
    pub fn reopen(&mut self) {
        self.open();
        unseal(self.v(), &self.shares);
    }
    pub fn pass(&self, ms: i64) {
        self.time.fetch_add(ms, Ordering::SeqCst);
    }
    /// Closes the vault, changes the raw file, opens and unseals again.
    pub fn attack(&mut self, change: impl FnOnce(&redb::WriteTransaction)) {
        self.close();
        let db = Database::open(self.path()).unwrap();
        let txn = db.begin_write().unwrap();
        change(&txn);
        txn.commit().unwrap();
        drop(db);
        self.reopen();
    }
    pub fn secret(&self, name: &str, value: &str) -> Secret {
        self.v()
            .create_secret(&user("ann"), input(name, Some(value)), None)
            .unwrap()
    }
    pub fn read(&self, id: &str) -> Result<String> {
        self.v()
            .reveal(&user("ann"), id, &ask(None))
            .map(|o| password(&o).to_owned())
    }
    pub fn check(&self) -> ChainStatus {
        self.v().audit_verify(&sys(), None).unwrap()
    }
    pub fn log(&self, action: &str) -> Vec<AuditRecord> {
        log_of(self.v(), action)
    }
}
pub fn log_of(v: &Vault, action: &str) -> Vec<AuditRecord> {
    let f = AuditFilter {
        action: Some(action.into()),
        ..AuditFilter::default()
    };
    v.audit_query(&sys(), &f, None, 1000).unwrap().items
}
pub fn texts(shares: &[Share]) -> Vec<&str> {
    shares.iter().map(Share::expose).collect()
}
pub fn unseal(v: &Vault, shares: &[Share]) {
    for s in &shares[..3] {
        v.unseal_share(&sys(), s.expose()).unwrap();
    }
    assert!(!v.status().sealed);
}

/// A share of the same set with a right checksum and a wrong value, as an attacker could print it.
pub fn forged(share: &Share) -> String {
    let mut spec = data_encoding::Specification::new();
    spec.symbols.push_str("0123456789ABCDEFGHJKMNPQRSTVWXYZ");
    let base32 = spec.encoding().unwrap();
    let letters = share.expose()[5..].replace('-', "");
    let mut raw = base32.decode(letters.as_bytes()).unwrap();
    raw.truncate(raw.len() - 4);
    raw[20] ^= 1;
    let all = [&b"sv/v1/share"[..], &raw].concat();
    let sum = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &all);
    raw.extend(&sum.as_ref()[..4]);
    format!("SRV1-{}", base32.encode(&raw))
}

pub fn rows(path: &Path, table: &'static str) -> Vec<(Vec<u8>, Vec<u8>)> {
    use redb::{ReadableDatabase, ReadableTable};
    let db = Database::open(path).unwrap();
    let txn = db.begin_read().unwrap();
    let t = txn.open_table(Raw::new(table)).unwrap();
    t.iter()
        .unwrap()
        .map(|r| {
            let (k, v) = r.unwrap();
            (k.value().to_vec(), v.value().to_vec())
        })
        .collect()
}
pub fn put_raw(
    txn: &redb::WriteTransaction,
    table: &'static str,
    key: &[u8],
    value: Option<&[u8]>,
) {
    let mut t = txn.open_table(Raw::new(table)).unwrap();
    match value {
        Some(v) => drop(t.insert(key, v).unwrap()),
        None => drop(t.remove(key).unwrap()),
    }
}

/// Holds what a real disk would hold after a power loss: only synced data, plus any part of the rest.
#[derive(Clone, Debug, Default)]
pub struct Disk(pub Arc<Mutex<DiskState>>);
#[derive(Default)]
pub struct DiskState {
    live: Vec<u8>,
    synced: Vec<u8>,
    waiting: Vec<Change>,
    pub fail: bool,
    /// Images of the disk around every sync, when wanted.
    pub images: Option<Vec<Vec<u8>>>,
}
impl std::fmt::Debug for DiskState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DiskState")
    }
}
#[derive(Clone)]
enum Change {
    Len(usize),
    Write(usize, Vec<u8>),
}
fn apply(image: &mut Vec<u8>, c: &Change) {
    match c {
        Change::Len(n) => image.resize(*n, 0),
        Change::Write(at, data) => {
            if image.len() < at + data.len() {
                image.resize(at + data.len(), 0);
            }
            image[*at..at + data.len()].copy_from_slice(data);
        }
    }
}
impl Disk {
    pub fn from_image(image: Vec<u8>) -> Self {
        let d = Self::default();
        d.0.lock().unwrap().live = image.clone();
        d.0.lock().unwrap().synced = image;
        d
    }
    pub fn synced(&self) -> Vec<u8> {
        self.0.lock().unwrap().synced.clone()
    }
    pub fn vault(&self, options: Options) -> Result<Vault> {
        let db = Database::builder().create_with_backend(self.clone());
        Vault::from_database(db.map_err(|_| Error::Storage)?, options)
    }
    /// Destroys the start of some pages, as a dying disk does.
    pub fn damage(&self, round: usize) {
        let mut s = self.0.lock().unwrap();
        let pages = s.live.len() / 4096;
        for k in 0..12 {
            let at = (1 + (round * 101 + k * 977) % (pages - 1)) * 4096;
            s.live[at..at + 32].fill(0xff);
        }
    }
    fn change(&self, c: Change) -> std::result::Result<(), BackendError> {
        let mut s = self.0.lock().unwrap();
        if s.fail {
            return Err(BackendError::Io(std::io::Error::other("disk failure")));
        }
        apply(&mut s.live, &c);
        s.waiting.push(c);
        Ok(())
    }
}
impl StorageBackend for Disk {
    fn len(&self) -> std::result::Result<u64, BackendError> {
        Ok(self.0.lock().unwrap().live.len() as u64)
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> std::result::Result<(), BackendError> {
        let s = self.0.lock().unwrap();
        let at = offset as usize;
        let from = s.live.get(at..at + out.len());
        out.copy_from_slice(from.ok_or(BackendError::Unsupported)?);
        Ok(())
    }
    fn set_len(&self, len: u64) -> std::result::Result<(), BackendError> {
        self.change(Change::Len(len as usize))
    }
    fn write(&self, offset: u64, data: &[u8]) -> std::result::Result<(), BackendError> {
        self.change(Change::Write(offset as usize, data.to_vec()))
    }
    fn sync_data(&self) -> std::result::Result<(), BackendError> {
        let mut s = self.0.lock().unwrap();
        if s.fail {
            return Err(BackendError::Io(std::io::Error::other("disk failure")));
        }
        let waiting = std::mem::take(&mut s.waiting);
        if s.images.is_some() {
            // Power lost during the sync: every second write arrived, the others did not.
            let mut torn = s.synced.clone();
            let arrived = |(i, c): &(usize, &Change)| matches!(c, Change::Len(_)) || i % 2 == 0;
            for (_, c) in waiting.iter().enumerate().filter(arrived) {
                apply(&mut torn, c);
            }
            s.images.as_mut().unwrap().push(torn);
        }
        for c in &waiting {
            apply(&mut s.synced, c);
        }
        let now = s.synced.clone();
        if let Some(images) = &mut s.images {
            images.push(now);
        }
        Ok(())
    }
}
