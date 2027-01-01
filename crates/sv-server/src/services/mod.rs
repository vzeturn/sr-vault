//! Services: the systems whose passwords the vault may change. A service is ready only after a check and a real
//! trial, and only for the settings of that trial. See docs/services.md and docs/tests/rotation.md.
use crate::error::Fail;
use crate::state::App;
use aws_lc_rs::{digest, rand};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use sv_core::{Context, KvOp, SecretBytes};
use sv_rotate::driver::{Driver, Target};
use sv_rotate::drivers::{ad, linux, mssql, mysql, postgres};
use sv_rotate::tls::{OPT_CA, OPT_FINGERPRINT, leads_back};
use sv_types::*;

pub mod accounts;
pub mod again;
pub mod check;
pub mod deny;
pub mod link;
pub mod rotation_state;
pub mod work;

pub const SERVICE: &str = "service";
/// The names an administrator added to the deny list.
pub const DENY: &str = "rotation-deny";
pub const REPORT: &str = "service-report";
pub const LINK: &str = "rotation-link";
pub const RUN: &str = "rotation-run";
pub const CLAIM: &str = "rotation-claim";
pub const COUNT: &str = "rotation-count";
/// All that a restore must bring back.
pub const COLLECTIONS: [&str; 7] = [SERVICE, DENY, REPORT, LINK, RUN, CLAIM, COUNT];

/// What a caller may set. Everything else is refused, so nobody can slip in a setting of the connection.
const OPTIONS: [&str; 9] = [
    "platform",
    "topology",
    "domain",
    "accounts_ou",
    "base_dn",
    "privileged_accounts",
    "open_sessions",
    "account_host",
    "principal",
];
const MOST_INSTANCES: usize = 16;

pub fn refuse(code: &'static str, message: &'static str) -> Fail {
    Fail::new(StatusCode::CONFLICT, code, message)
}
pub fn not_ready() -> Fail {
    refuse(
        "service_not_ready",
        "The service is not ready: a check and a trial must pass first.",
    )
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Trusted {
    pub shown: ServiceTrust,
    pub ca_pem: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ServiceRow {
    pub id: Id,
    pub name: String,
    pub driver: RotationDriver,
    pub version: String,
    pub way: PasswordWay,
    pub admin_secret: Id,
    pub trial_secret: Id,
    pub instances: Vec<ServiceInstance>,
    pub options: BTreeMap<String, String>,
    pub state: ServiceState,
    pub state_since: TimeMs,
    pub state_reason: Option<String>,
    pub trust: Vec<Trusted>,
    /// The settings of the last check that passed, and those of the last trial that passed.
    pub checked_for: Option<String>,
    pub ready_for: Option<String>,
    /// Goes up when an administrator who is no owner changes where passwords are sent. A credential that was
    /// bound before is not rotated until somebody with rights on it checks it again.
    pub epoch: u32,
    pub last_check: Option<TimeMs>,
    pub last_trial: Option<TimeMs>,
    pub open_trial: Option<String>,
}

pub fn instance_name(i: &ServiceInstance) -> String {
    match (&i.named_instance, i.port) {
        (Some(n), _) if !n.is_empty() => format!("{}\\{n}", i.host),
        (_, Some(p)) => format!("{}:{p}", i.host),
        _ => i.host.clone(),
    }
}

pub fn hash(parts: &[&[u8]]) -> String {
    let mut all = digest::Context::new(&digest::SHA256);
    for p in parts {
        all.update(&(p.len() as u64).to_be_bytes());
        all.update(p);
    }
    let bytes = all.finish();
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}
pub fn random<const N: usize>() -> Result<[u8; N], Fail> {
    let mut out = [0u8; N];
    rand::fill(&mut out).map_err(|_| Fail::internal())?;
    Ok(out)
}

/// The rows of the vault as JSON. A row that cannot be read is damage and never "nothing there".
pub fn read<T: DeserializeOwned>(
    app: &App,
    collection: &str,
    key: &str,
) -> Result<Option<(T, u64)>, Fail> {
    let Some(item) = app.vault.kv_get(collection, key)? else {
        return Ok(None);
    };
    let value = serde_json::from_slice(item.value.expose()).map_err(|_| Fail::internal())?;
    Ok(Some((value, item.revision)))
}
pub fn all<T: DeserializeOwned>(
    app: &App,
    collection: &str,
) -> Result<Vec<(String, T, u64)>, Fail> {
    let (mut out, mut after) = (Vec::new(), None::<String>);
    loop {
        let page = app.vault.kv_list(collection, after.as_deref(), 500)?;
        let Some(last) = page.last() else {
            return Ok(out);
        };
        after = Some(last.key.clone());
        for item in page {
            let value =
                serde_json::from_slice(item.value.expose()).map_err(|_| Fail::internal())?;
            out.push((item.key, value, item.revision));
        }
    }
}
pub fn put<T: Serialize>(
    collection: &str,
    key: &str,
    value: &T,
    expected: Option<u64>,
) -> Result<KvOp, Fail> {
    Ok(KvOp::Put {
        collection: collection.into(),
        key: key.into(),
        value: SecretBytes::new(serde_json::to_vec(value).map_err(|_| Fail::internal())?),
        expires_at: None,
        expected,
    })
}
pub fn delete(collection: &str, key: &str) -> KvOp {
    KvOp::Delete {
        collection: collection.into(),
        key: key.into(),
        expected: None,
    }
}

pub fn service(app: &App, id: &str) -> Result<(ServiceRow, u64), Fail> {
    read(app, SERVICE, id)?.ok_or_else(Fail::not_found)
}
/// Changes a service in the state it has now. Another change in between: read again.
pub fn change<R>(
    app: &App,
    ctx: &Context,
    id: &str,
    event: Option<sv_core::AuditEvent>,
    f: impl Fn(&mut ServiceRow) -> Result<R, Fail>,
) -> Result<(ServiceRow, u64, R), Fail> {
    for _ in 0..5 {
        let (mut row, revision) = service(app, id)?;
        let out = f(&mut row)?;
        let op = put(SERVICE, id, &row, Some(revision))?;
        match app
            .vault
            .kv_write(ctx, vec![op], event.clone().into_iter().collect())
        {
            Ok(r) => return Ok((row, r.first().copied().unwrap_or(revision + 1), out)),
            Err(sv_core::Error::StaleRevision) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(refuse(
        "conflict",
        "Somebody else is changing this service.",
    ))
}

/// Addresses that lead back to the vault or to nobody.
fn bad_address(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let name = bare.trim_end_matches('.').to_ascii_lowercase();
    if name == "localhost" || name.ends_with(".localhost") {
        return true;
    }
    match bare.parse::<IpAddr>() {
        Ok(ip) => leads_back(ip),
        // 127.1 or 2130706433: some resolvers read these as addresses.
        Err(_) => bare.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
    }
}

fn clean(text: &str, most: usize) -> bool {
    !text.trim().is_empty() && text.len() <= most && !text.chars().any(char::is_control)
}

impl ServiceRow {
    pub fn new(id: Id, input: ServiceInput, now: TimeMs) -> Self {
        Self {
            id,
            name: input.name,
            driver: input.driver,
            version: input.version,
            way: input.way,
            admin_secret: input.admin_secret,
            trial_secret: input.trial_secret,
            instances: input.instances,
            options: input.options,
            state: ServiceState::Draft,
            state_since: now,
            state_reason: None,
            trust: Vec::new(),
            checked_for: None,
            ready_for: None,
            epoch: 1,
            last_check: None,
            last_trial: None,
            open_trial: None,
        }
    }

    /// The part of the settings that a check and a trial prove.
    pub fn settings(&self) -> String {
        let trust: Vec<_> = self
            .trust
            .iter()
            .map(|t| (&t.shown.instance, &t.shown.fingerprint, &t.ca_pem))
            .collect();
        let instances: Vec<_> = self
            .instances
            .iter()
            .map(|i| (&i.host, i.port, &i.named_instance))
            .collect();
        let major = self.version.split('.').next().unwrap_or_default();
        let way = matches!(self.way, PasswordWay::Own);
        let parts = (
            self.driver,
            major,
            way,
            instances,
            trust,
            &self.options,
            self.epoch,
            (&self.admin_secret, &self.trial_secret),
        );
        hash(&[&serde_json::to_vec(&parts).unwrap_or_default()])
    }
    pub fn trusted(&self) -> bool {
        self.instances
            .iter()
            .all(|i| self.trust_of(&instance_name(i)).is_some())
    }
    fn trust_of(&self, instance: &str) -> Option<&Trusted> {
        self.trust.iter().find(|t| t.shown.instance == instance)
    }
    /// The word "ready" alone is not enough: the settings must still be those of the trial.
    pub fn ready(&self) -> bool {
        self.state == ServiceState::Ready
            && self.trusted()
            && self.ready_for.as_deref() == Some(&self.settings())
    }
    pub fn checked(&self) -> bool {
        self.trusted() && self.checked_for.as_deref() == Some(&self.settings())
    }
    pub fn flag(&self, option: &str) -> bool {
        self.options.get(option).is_some_and(|v| v == "true")
    }
    pub fn to(&mut self, state: ServiceState, reason: Option<&str>, now: TimeMs) {
        if self.state != state {
            self.state_since = now;
        }
        self.state = state;
        self.state_reason = reason.map(Into::into);
    }

    pub fn driver(&self, app: &App) -> Result<Arc<dyn Driver>, Fail> {
        match self.driver {
            RotationDriver::Mssql => Ok(Arc::new(mssql::MssqlDriver::new(deny::list(app)?))),
            RotationDriver::Postgres => {
                Ok(Arc::new(postgres::PostgresDriver::new(deny::list(app)?)))
            }
            RotationDriver::Mysql => Ok(Arc::new(mysql::MysqlDriver::new(deny::list(app)?))),
            RotationDriver::ActiveDirectory => {
                Ok(Arc::new(ad::ActiveDirectoryDriver::new(deny::list(app)?)))
            }
            RotationDriver::Linux => Ok(Arc::new(linux::LinuxDriver::new(deny::list(app)?))),
            _ => Err(not_available()),
        }
    }

    /// Only the hosts that somebody registered, each with the certificate or key that somebody confirmed.
    /// With trusted false the target is good for nothing but a look at what the host presents.
    pub fn targets(
        &self,
        app: &App,
        trusted: bool,
        extra: &BTreeMap<String, String>,
    ) -> Result<Vec<Target>, Fail> {
        let mut out = Vec::new();
        for i in &self.instances {
            let instance = instance_name(i);
            let mut options = BTreeMap::new();
            for key in ["account_host", "principal", "domain", "base_dn"] {
                if let Some(v) = self.options.get(key).filter(|v| !v.is_empty()) {
                    options.insert(key.to_owned(), v.clone());
                }
            }
            if let Some(v) = extra.get("database").filter(|v| !v.is_empty()) {
                options.insert("database".to_owned(), v.clone());
            }
            if self.flag("privileged_accounts") && self.driver == RotationDriver::Mssql {
                options.insert("allow_sysadmin".to_owned(), "true".to_owned());
            }
            let kind = self.driver.trust_kind();
            match self.trust_of(&instance) {
                Some(Trusted {
                    ca_pem: Some(pem), ..
                }) if kind == TrustKind::Certificate => {
                    options.insert(OPT_CA.to_owned(), pem.clone());
                }
                Some(t) if t.shown.kind == kind => {
                    let print = t.shown.fingerprint.clone().ok_or_else(not_ready)?;
                    let option = match kind {
                        TrustKind::Certificate => OPT_FINGERPRINT,
                        TrustKind::HostKey => linux::OPT_HOST_KEY,
                    };
                    options.insert(option.to_owned(), print);
                }
                Some(_) => return Err(not_ready()),
                None if trusted => return Err(not_ready()),
                None => {}
            }
            out.push(Target {
                instance,
                host: i.host.clone(),
                port: i.port.ok_or_else(Fail::invalid)?,
                options,
                local: app.hooks.local_services,
            });
        }
        Ok(out)
    }

    pub fn shown(&self, revision: u64, credentials: u32, waiting: u32) -> Service {
        let ready = self.state != ServiceState::Ready || self.ready();
        Service {
            id: self.id.clone(),
            revision,
            name: self.name.clone(),
            driver: self.driver,
            version: self.version.clone(),
            way: self.way,
            instances: self.instances.clone(),
            options: self.options.clone(),
            state: if ready {
                self.state
            } else {
                ServiceState::NeedsCheck
            },
            state_since: self.state_since,
            state_reason: self.state_reason.clone(),
            trust: self.trust.iter().map(|t| t.shown.clone()).collect(),
            admin_secret: self.admin_secret.clone(),
            trial_secret: self.trial_secret.clone(),
            last_check: self.last_check,
            last_trial: self.last_trial,
            credentials,
            waiting,
        }
    }
}

/// Kinds and ways that never ran against a real server are refused.
pub fn not_available() -> Fail {
    Fail::new(
        StatusCode::BAD_REQUEST,
        "kind_not_available",
        "This kind of system is not available.",
    )
}

/// What a person typed about a service.
pub fn check_input(app: &App, input: &ServiceInput) -> Result<(), Fail> {
    if !input.driver.proven() || input.way != PasswordWay::RotationAccount {
        return Err(not_available());
    }
    let instance = |i: &ServiceInstance| {
        let host = i.host.len() <= 253
            && !i.host.is_empty()
            && i.host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b));
        let named = i
            .named_instance
            .as_ref()
            .is_none_or(|n| n.is_empty() || clean(n, 64));
        host && named
            && i.port.is_some_and(|p| p > 0)
            && (app.hooks.local_services || !bad_address(&i.host))
    };
    let mut names: Vec<String> = input
        .instances
        .iter()
        .map(|i| format!("{}:{:?}", i.host.to_ascii_lowercase(), i.port))
        .collect();
    names.sort();
    names.dedup();
    let good = clean(&input.name, 120)
        && clean(&input.admin_secret, 64)
        && clean(&input.trial_secret, 64)
        && input.admin_secret != input.trial_secret
        && clean(&input.version, 32)
        && (1..=MOST_INSTANCES).contains(&input.instances.len())
        && names.len() == input.instances.len()
        && input.instances.iter().all(instance)
        && input.options.iter().all(|(k, v)| {
            OPTIONS.contains(&k.as_str()) && v.len() <= 512 && !v.chars().any(char::is_control)
        });
    if !good {
        return Err(Fail::invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attack_addresses_of_the_vault_itself() {
        for bad in [
            "localhost",
            "LOCALHOST.",
            "a.localhost",
            "127.0.0.1",
            "127.1",
            "2130706433",
            "0.0.0.0",
            "169.254.169.254",
            "[::1]",
            "::",
            "::ffff:127.0.0.1",
            "fe80::1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(bad_address(bad), "{bad}");
        }
        for good in ["10.0.0.5", "db1", "db.example.test", "2001:db8::1", "1db"] {
            assert!(!bad_address(good), "{good}");
        }
    }
    #[test]
    fn ready_ends_with_every_setting_that_was_tried() {
        let input = ServiceInput {
            name: "a".into(),
            driver: RotationDriver::Mssql,
            version: "15.0".into(),
            way: PasswordWay::RotationAccount,
            instances: vec![ServiceInstance {
                host: "db1".into(),
                port: Some(1433),
                named_instance: None,
            }],
            options: BTreeMap::new(),
            admin_secret: "a".into(),
            trial_secret: "t".into(),
            revision: None,
        };
        let mut row = ServiceRow::new("x".into(), input, 1);
        row.trust.push(Trusted {
            shown: ServiceTrust {
                instance: "db1:1433".into(),
                kind: TrustKind::Certificate,
                fingerprint: Some("aa".into()),
                ca_subject: None,
                not_after: None,
                confirmed_by: "p".into(),
                confirmed_at: 1,
            },
            ca_pem: None,
        });
        row.state = ServiceState::Ready;
        assert!(!row.ready(), "the word alone");
        row.ready_for = Some(row.settings());
        assert!(row.ready());
        let changes: [fn(&mut ServiceRow); 7] = [
            |r| r.version = "16.0".into(),
            |r| r.way = PasswordWay::Own,
            |r| r.instances[0].host = "db2".into(),
            |r| r.trust[0].shown.fingerprint = Some("bb".into()),
            |r| r.trust[0].ca_pem = Some("pem".into()),
            |r| r.epoch += 1,
            |r| {
                r.options
                    .insert("privileged_accounts".into(), "true".into());
            },
        ];
        for (n, f) in changes.into_iter().enumerate() {
            let mut other = row.clone();
            f(&mut other);
            assert!(!other.ready(), "{n}");
        }
        row.version = "15.7".into();
        assert!(row.ready(), "a small update is the same system");
    }
}
