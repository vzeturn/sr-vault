//! A vault with a clock that tests move, and a disk that can fail or lose power.
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
};
use sv_core::*;
use sv_types::*;

pub fn clock() -> (Clock, Arc<AtomicI64>) {
    let time = Arc::new(AtomicI64::new(1_800_000_000_000));
    let t = time.clone();
    (Arc::new(move || t.load(Ordering::SeqCst)), time)
}
/// Values are made at run time: nothing that looks like a password is in the files.
pub fn random() -> String {
    uuid::Uuid::new_v4().simple().to_string()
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
    pub options: Options,
    pub shares: Vec<Share>,
    vault: Option<Vault>,
}
impl Rig {
    pub fn empty(change: impl FnOnce(&mut Options)) -> Self {
        let (clock, _) = clock();
        let mut options = Options {
            clock,
            reserve_bytes: 0,
            ..Options::default()
        };
        change(&mut options);
        let dir = tempfile::tempdir().unwrap();
        let mut rig = Self {
            dir,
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
    pub fn secret(&self, name: &str, value: &str) -> Secret {
        self.v()
            .create_secret(&user("ann"), input(name, Some(value)), None)
            .unwrap()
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
