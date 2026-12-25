//! Signing keys of Microsoft. The server cannot fetch them, and whoever can add a key can sign in as
//! anybody, so a key counts only after administrators accepted it (ADR 0001).
use crate::clock::Clock;
use crate::crypto::sha256_hex;
use crate::error::{AuthError, Refusal};
use crate::store::{Store, Table, load, save_new, update};
use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

/// How long the report of an administrator counts. Their browsers report once a day.
pub const REPORT_TTL_MS: i64 = 7 * 24 * 60 * 60_000;
const MAX_LIST_BYTES: usize = 256 * 1024;
const MAX_KEYS: usize = 50;
/// 65537, the only exponent that Microsoft uses.
const EXPONENT: &str = "AQAB";
const CLOUD: &str = "microsoftonline.com";

/// RSA key with its name. The fingerprint covers all of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Key {
    pub kid: String,
    /// Modulus as base64url. There is one spelling only for each number.
    n: String,
}

impl Key {
    pub(super) fn fingerprint(&self) -> String {
        sha256_hex(format!("{}\n{}\n{EXPONENT}", self.kid, self.n).as_bytes())
    }

    /// RSASSA-PKCS1-v1_5 with SHA-256, by aws-lc-rs.
    pub(super) fn verifies(&self, message: &[u8], signature: &[u8]) -> bool {
        let (Ok(n), Ok(e)) = (
            URL_SAFE_NO_PAD.decode(&self.n),
            URL_SAFE_NO_PAD.decode(EXPONENT),
        ) else {
            return false;
        };
        RsaPublicKeyComponents { n: &n, e: &e }
            .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
            .is_ok()
    }
}

/// Letters, digits, "-" and "_", as Microsoft writes key ids. The id goes into alerts.
pub(super) fn is_key_id(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Deserialize)]
struct RawList {
    keys: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct RawKey {
    kty: String,
    #[serde(rename = "use")]
    usage: Option<String>,
    alg: Option<String>,
    kid: String,
    n: String,
    e: String,
    /// Microsoft writes for which tenants a key signs, "{tenantid}" standing for each of them.
    issuer: Option<String>,
    cloud_instance_name: Option<String>,
}

impl RawKey {
    fn usable(self, tenant: &Uuid) -> Option<Key> {
        let modulus = URL_SAFE_NO_PAD.decode(&self.n).ok()?;
        let good = self.kty == "RSA"
            && self.usage.is_none_or(|u| u == "sig")
            && self.alg.is_none_or(|a| a == "RS256")
            && self.e == EXPONENT
            && is_key_id(&self.kid)
            && (256..=1024).contains(&modulus.len())
            && modulus.first().is_some_and(|b| b & 0x80 != 0)
            && modulus.last().is_some_and(|b| b & 1 == 1)
            && self.cloud_instance_name.is_none_or(|c| c == CLOUD)
            && self.issuer.is_none_or(|i| {
                i.replace("{tenantid}", &tenant.to_string()) == super::issuer(tenant)
            });
        good.then_some(Key {
            kid: self.kid,
            n: self.n,
        })
    }
}

/// The usable keys of a key list (JWKS) of Microsoft. Keys of another kind, tenant or cloud are left
/// out. A list without a usable key is refused: it must not pass for "Microsoft has no keys".
pub(super) fn read_list(text: &str, tenant: &Uuid) -> Result<Vec<Key>, AuthError> {
    let bad = || AuthError::from(Refusal::InvalidInput);
    if text.len() > MAX_LIST_BYTES {
        return Err(bad());
    }
    let raw: RawList = serde_json::from_str(text).map_err(|_| bad())?;
    if raw.keys.len() > MAX_KEYS {
        return Err(bad());
    }
    let mut keys: Vec<Key> = Vec::new();
    for value in raw.keys {
        let read = serde_json::from_value::<RawKey>(value).ok();
        let Some(key) = read.and_then(|k| k.usable(tenant)) else {
            continue;
        };
        if keys.contains(&key) {
            continue;
        }
        if keys.iter().any(|k| k.kid == key.kid) {
            return Err(bad());
        }
        keys.push(key);
    }
    if keys.is_empty() {
        return Err(bad());
    }
    Ok(keys)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyState {
    /// Reported, opens nothing.
    Reported,
    Accepted,
    /// Removed by an administrator. Reports do not bring it back.
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Report {
    by: String,
    at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct Record {
    key: Key,
    state: KeyState,
    /// Since when it is in this state, and through whom.
    since: i64,
    by: Vec<String>,
    /// For a reported key: who saw it at Microsoft. For an accepted one: who did not see it any more.
    reports: Vec<Report>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Set {
    keys: Vec<Record>,
}

/// A key for the settings page and the audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningKey {
    pub kid: String,
    /// SHA-256 over key id, modulus and exponent. Names the key in every call.
    pub fingerprint: String,
    pub state: KeyState,
    pub since: i64,
    /// Identities of the administrators who brought it into this state.
    pub by: Vec<String>,
    /// Reported key: who saw it. Accepted key: who did not see it any more.
    pub reported_by: Vec<String>,
}

/// What a report changed. For the audit; every entry has raised an alert too.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KeyChanges {
    /// Seen for the first time, not accepted yet.
    pub reported: Vec<SigningKey>,
    pub accepted: Vec<SigningKey>,
    /// Not listed any more, removed after two reports.
    pub removed: Vec<SigningKey>,
}

impl Record {
    fn view(&self) -> SigningKey {
        SigningKey {
            kid: self.key.kid.clone(),
            fingerprint: self.key.fingerprint(),
            state: self.state,
            since: self.since,
            by: self.by.clone(),
            reported_by: self.reports.iter().map(|r| r.by.clone()).collect(),
        }
    }

    fn turn(&mut self, state: KeyState, by: Vec<String>, now: i64) {
        self.state = state;
        self.since = now;
        self.by = by;
        self.reports.clear();
    }

    /// Notes a report, in place of an older one of the same administrator.
    fn note(&mut self, by: &str, now: i64) {
        self.reports.retain(|r| r.by != by);
        self.reports.push(Report {
            by: by.to_owned(),
            at: now,
        });
    }
}

/// Says whether two identities are proved to be two people.
pub(super) type TwoPeople<'a> = &'a dyn Fn(&str, &str) -> Result<bool, AuthError>;

/// Two reporters who are two people, if there are any.
fn pair(reports: &[Report], two: TwoPeople<'_>) -> Result<Option<Vec<String>>, AuthError> {
    for (i, a) in reports.iter().enumerate() {
        for b in &reports[i + 1..] {
            if two(&a.by, &b.by)? {
                return Ok(Some(vec![a.by.clone(), b.by.clone()]));
            }
        }
    }
    Ok(None)
}

pub(super) struct KeyStore {
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
    /// Tenant and client: an application can have keys of its own.
    id: String,
}

impl KeyStore {
    pub(super) fn new(store: Arc<dyn Store>, clock: Arc<dyn Clock>, id: String) -> Self {
        Self { store, clock, id }
    }

    fn read(&self) -> Result<Set, AuthError> {
        let set = load(&*self.store, Table::OidcKeys, &self.id, self.clock.now_ms())?;
        Ok(set.unwrap_or_default())
    }

    /// All keys are one record, so whoever comes second sees what the first one did.
    fn change<T>(&self, f: impl FnMut(&mut Set) -> Result<T, AuthError>) -> Result<T, AuthError> {
        let (now, table) = (self.clock.now_ms(), Table::OidcKeys);
        // False: the record is there already.
        let _ = save_new(&*self.store, table, &self.id, &Set::default(), None, now)?;
        update(&*self.store, table, &self.id, now, f)?.ok_or(AuthError::Internal("signing keys"))
    }

    pub(super) fn list(&self) -> Result<Vec<SigningKey>, AuthError> {
        Ok(self.read()?.keys.iter().map(Record::view).collect())
    }

    pub(super) fn accepted(&self, kid: &str) -> Result<Vec<Key>, AuthError> {
        let all = self.read()?.keys.into_iter();
        Ok(all
            .filter(|r| r.state == KeyState::Accepted && r.key.kid == kid)
            .map(|r| r.key)
            .collect())
    }

    pub(super) fn is_accepted(&self, fingerprint: &str) -> Result<bool, AuthError> {
        let set = self.read()?;
        Ok(set
            .keys
            .iter()
            .any(|r| r.state == KeyState::Accepted && r.key.fingerprint() == fingerprint))
    }

    /// What the browser of an administrator reads at Microsoft. A new key is accepted, and one that is
    /// gone is removed, when two people reported it from sessions that do not rest on that very key.
    /// `rests_on`: fingerprint of the key behind the session of the reporter.
    pub(super) fn report(
        &self,
        by: &str,
        rests_on: Option<&str>,
        listed: &[Key],
        two: TwoPeople<'_>,
    ) -> Result<KeyChanges, AuthError> {
        let now = self.clock.now_ms();
        self.change(|set| {
            let mut changes = KeyChanges::default();
            for record in &mut set.keys {
                record.reports.retain(|r| r.at + REPORT_TTL_MS > now);
            }
            for key in listed {
                if set.keys.iter().any(|r| r.key == *key) {
                    continue;
                }
                let mut record = Record {
                    key: key.clone(),
                    state: KeyState::Reported,
                    since: now,
                    by: vec![by.to_owned()],
                    reports: Vec::new(),
                };
                if rests_on != Some(key.fingerprint().as_str()) {
                    record.note(by, now);
                }
                changes.reported.push(record.view());
                set.keys.push(record);
            }
            for record in &mut set.keys {
                let is_listed = listed.contains(&record.key);
                let counts = rests_on != Some(record.key.fingerprint().as_str());
                match (record.state, is_listed) {
                    // Seen by this administrator again, or not any more.
                    (KeyState::Accepted, true) | (KeyState::Reported, false) => {
                        record.reports.retain(|r| r.by != by);
                    }
                    (KeyState::Accepted, false) | (KeyState::Reported, true) if counts => {
                        record.note(by, now);
                        let Some(who) = pair(&record.reports, two)? else {
                            continue;
                        };
                        if is_listed {
                            record.turn(KeyState::Accepted, who, now);
                            changes.accepted.push(record.view());
                        } else {
                            record.turn(KeyState::Removed, who, now);
                            changes.removed.push(record.view());
                        }
                    }
                    _ => {}
                }
            }
            // Gone at Microsoft is not "forbidden": such a key may come back like a new one.
            set.keys.retain(|r| {
                let gone = changes
                    .removed
                    .iter()
                    .any(|k| k.fingerprint == r.key.fingerprint());
                let forgotten = r.state == KeyState::Reported
                    && r.reports.is_empty()
                    && !listed.contains(&r.key);
                !gone && !forgotten
            });
            changes.reported.retain(|k| {
                changes
                    .accepted
                    .iter()
                    .all(|a| a.fingerprint != k.fingerprint)
            });
            Ok(changes)
        })
    }

    /// One administrator confirmed these keys. All of them must be known or in `listed`.
    pub(super) fn accept(
        &self,
        by: &str,
        fingerprints: &[String],
        listed: &[Key],
    ) -> Result<Vec<SigningKey>, AuthError> {
        let now = self.clock.now_ms();
        self.change(|set| {
            let mut accepted = Vec::new();
            for wanted in fingerprints {
                let known = set.keys.iter().position(|r| r.key.fingerprint() == *wanted);
                let at = match (known, listed.iter().find(|k| k.fingerprint() == *wanted)) {
                    (Some(at), _) => at,
                    (None, Some(key)) => {
                        set.keys.push(Record {
                            key: key.clone(),
                            state: KeyState::Reported,
                            since: now,
                            by: Vec::new(),
                            reports: Vec::new(),
                        });
                        set.keys.len() - 1
                    }
                    (None, None) => return Err(Refusal::InvalidInput.into()),
                };
                let record = &mut set.keys[at];
                if record.state != KeyState::Accepted {
                    record.turn(KeyState::Accepted, vec![by.to_owned()], now);
                    accepted.push(record.view());
                }
            }
            Ok(accepted)
        })
    }

    /// Of any state. None: no such key, or removed already.
    pub(super) fn remove(
        &self,
        by: &str,
        fingerprint: &str,
    ) -> Result<Option<SigningKey>, AuthError> {
        let now = self.clock.now_ms();
        self.change(|set| {
            let mut keys = set.keys.iter_mut();
            let found = keys.find(|r| r.key.fingerprint() == fingerprint);
            Ok(found.filter(|r| r.state != KeyState::Removed).map(|r| {
                r.turn(KeyState::Removed, vec![by.to_owned()], now);
                r.view()
            }))
        })
    }
}
