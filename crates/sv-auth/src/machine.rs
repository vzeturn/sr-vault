//! Identities of applications: role id with secret id, client certificate, AWS access key.
use crate::cidr::{Cidr, allowed};
use crate::clock::Clock;
use crate::crypto::{Secret, random, random_token, same, sha256_hex};
use crate::error::{AuthError, Refusal, unless_lost};
use crate::principal::Principal;
use crate::session::{Session, SessionKind};
use crate::store::{Store, Table, decode, load, save_new, update};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;
use sv_types::admin::JwtTrust;
use sv_types::{AuthMethod, Machine, MachineCredentials};

mod jwt;
#[cfg(test)]
mod jwt_tests;
mod limits;
#[cfg(test)]
mod tests;

pub use jwt::{Keys, MAX_JWKS_BYTES, key_id as token_key_id};
pub use limits::{DEFAULT_SECRET_DAYS, MAX_OVERLAP_HOURS, MAX_SECRET_DAYS};
use limits::{SecretLimits, check_days};

/// Longest life of a machine token and of temporary keys.
const MAX_TTL_SECS: u32 = 12 * 3600;

#[derive(Clone, Serialize, Deserialize)]
struct Record {
    id: String,
    name: String,
    role_id: String,
    /// SHA-256 is enough: the secret id has 256 random bits, so there is nothing to guess.
    secret_hash: String,
    allowed_cidrs: Vec<String>,
    cert_fingerprints: Vec<String>,
    access_key_id: String,
    token_ttl_secs: u32,
    enabled: bool,
    last_used: Option<i64>,
    /// Goes up when credentials are renewed or taken away. Tokens and temporary keys made before that
    /// stop working with it.
    #[serde(default)]
    generation: u64,
    #[serde(default)]
    secret: SecretLimits,
    #[serde(default)]
    jwt: Option<JwtTrust>,
}

#[derive(Serialize, Deserialize)]
struct KeyRecord {
    machine_id: String,
    /// Needed in clear, because the server computes the same HMAC as the client.
    #[serde(with = "crate::crypto::stored")]
    secret_access_key: Secret,
    session_token_hash: Option<String>,
    /// For temporary keys: the state of the machine they were made in.
    #[serde(default)]
    generation: u64,
    #[serde(default)]
    expires_at: Option<i64>,
}

/// What an administrator sets.
#[derive(Debug, Clone)]
pub struct MachineInput {
    pub name: String,
    /// Must not be empty. "0.0.0.0/0" has to be written out by the one who wants it.
    pub allowed_cidrs: Vec<String>,
    /// SHA-256 of the client certificates in hex, colons allowed.
    pub cert_fingerprints: Vec<String>,
    pub token_ttl_secs: u32,
    /// Life of the secret id in days, 0 for no end. None: 90 days for a new machine, else as it was.
    pub secret_days: Option<u32>,
    /// Sign-ins that one secret id allows, 0 for no limit. None: as it was.
    pub secret_max_uses: Option<u32>,
    /// None: unchanged. All fields empty: no sign-in with a token.
    pub jwt: Option<JwtTrust>,
}

/// A second secret id for the change from one to the other. Shown once.
pub struct RotatedSecret {
    pub role_id: String,
    pub secret_id: Secret,
    /// Until then the old one works too.
    pub previous_until: Option<i64>,
}

/// A machine that proved who it is.
#[derive(Debug, Clone)]
pub struct MachineIdentity {
    pub principal: Principal,
    pub token_ttl_ms: i64,
    /// End of the token or temporary key that was shown. None: the permanent credentials.
    pub valid_until: Option<i64>,
    /// Shown was a temporary key. It cannot make another one.
    pub temporary: bool,
    pub(crate) generation: u64,
}

/// Short-lived AWS keys. Shown once.
#[derive(Debug)]
pub struct TemporaryKey {
    pub access_key_id: String,
    pub secret_access_key: Secret,
    pub session_token: Secret,
    pub expires_at: i64,
}

/// Material for one signature check.
pub(crate) struct SigningKey {
    access_key_id: String,
    pub machine_id: String,
    pub secret_access_key: Secret,
    pub session_token_hash: Option<String>,
    generation: u64,
    expires_at: Option<i64>,
}

#[derive(Clone)]
pub struct Machines {
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
}

fn key_id(prefix: &str) -> Result<String, AuthError> {
    const LETTERS: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let raw = random::<16>()?;
    let tail = raw.iter().map(|b| char::from(LETTERS[usize::from(b & 31)]));
    Ok(prefix.chars().chain(tail).collect())
}

fn fingerprint(text: &str) -> Result<String, AuthError> {
    let f: String = text
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    if f.len() == 64 && f.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(f)
    } else {
        Err(AuthError::Config(
            "a certificate fingerprint is 64 hex digits (SHA-256)".into(),
        ))
    }
}

fn check_input(input: &MachineInput) -> Result<MachineInput, AuthError> {
    let name = input.name.trim();
    // ASCII only: names that look the same must be the same.
    if name.is_empty() || name.len() > 128 || !name.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return Err(AuthError::Config(
            "machine name: 1 to 128 letters, digits, spaces and signs without accents".into(),
        ));
    }
    if input.allowed_cidrs.is_empty() {
        return Err(AuthError::Config("give at least one address range".into()));
    }
    for c in &input.allowed_cidrs {
        Cidr::parse(c)?;
    }
    if !(60..=MAX_TTL_SECS).contains(&input.token_ttl_secs) {
        return Err(AuthError::Config(
            "token life: 60 seconds to 12 hours".into(),
        ));
    }
    check_days(input.secret_days)?;
    if let Some(trust) = input.jwt.as_ref().filter(|t| !t.is_empty()) {
        jwt::check_trust(trust)?;
    }
    let mut fps = input
        .cert_fingerprints
        .iter()
        .map(|f| fingerprint(f))
        .collect::<Result<Vec<_>, _>>()?;
    fps.sort();
    fps.dedup();
    Ok(MachineInput {
        name: name.to_owned(),
        cert_fingerprints: fps,
        ..input.clone()
    })
}

impl Record {
    fn view(&self) -> Machine {
        Machine {
            id: self.id.clone(),
            name: self.name.clone(),
            allowed_cidrs: self.allowed_cidrs.clone(),
            cert_fingerprints: self.cert_fingerprints.clone(),
            access_key_id: Some(self.access_key_id.clone()),
            token_ttl_secs: self.token_ttl_secs,
            enabled: self.enabled,
            last_used: self.last_used,
            secret_days: self.secret.days,
            secret_expires_at: self.secret.expires_at,
            secret_max_uses: self.secret.max_uses,
            secret_uses: self.secret.uses,
            previous_secret_until: self.secret.previous_until(),
            jwt: self.jwt.clone(),
        }
    }

    fn index_keys(&self) -> Vec<String> {
        let mut keys = vec![format!("name:{}", self.name.to_ascii_lowercase())];
        keys.push(format!("role:{}", self.role_id));
        keys.extend(self.cert_fingerprints.iter().map(|f| format!("cert:{f}")));
        keys
    }
}

struct Credentials {
    shown: MachineCredentials,
    secret_hash: String,
}

fn new_credentials(role_id: String) -> Result<Credentials, AuthError> {
    let secret_id = random_token()?;
    Ok(Credentials {
        secret_hash: sha256_hex(secret_id.expose().as_bytes()),
        shown: MachineCredentials {
            role_id,
            secret_id: secret_id.expose().to_owned(),
            access_key_id: key_id("SVAK")?,
            secret_access_key: random_token()?.expose().to_owned(),
        },
    })
}

impl Machines {
    #[must_use]
    pub fn new(store: Arc<dyn Store>, clock: Arc<dyn Clock>) -> Self {
        Self { store, clock }
    }

    /// The credentials are shown once: the secret id is stored only as a hash.
    pub fn create(&self, input: &MachineInput) -> Result<(Machine, MachineCredentials), AuthError> {
        let input = check_input(input)?;
        let now = self.clock.now_ms();
        let c = new_credentials(uuid::Uuid::new_v4().to_string())?;
        let record = Record {
            id: uuid::Uuid::new_v4().to_string(),
            name: input.name,
            role_id: c.shown.role_id.clone(),
            secret_hash: c.secret_hash,
            allowed_cidrs: input.allowed_cidrs,
            cert_fingerprints: input.cert_fingerprints,
            access_key_id: c.shown.access_key_id.clone(),
            token_ttl_secs: input.token_ttl_secs,
            enabled: true,
            last_used: None,
            generation: 0,
            secret: SecretLimits::new(
                input.secret_days.unwrap_or(DEFAULT_SECRET_DAYS),
                input.secret_max_uses.unwrap_or(0),
                now,
            ),
            jwt: input.jwt.filter(|t| !t.is_empty()),
        };
        // A crash between these writes leaves index entries that lead to no machine: nobody gets in.
        self.claim(&record.index_keys(), &record.id, now)?;
        self.save_key(&c.shown, &record.id, now)?;
        if !save_new(&*self.store, Table::Machine, &record.id, &record, None, now)? {
            return Err(AuthError::Internal("machine id"));
        }
        Ok((record.view(), c.shown))
    }

    fn claim(&self, keys: &[String], id: &str, now: i64) -> Result<(), AuthError> {
        for (n, key) in keys.iter().enumerate() {
            if self
                .store
                .insert_new(Table::MachineIndex, key, id.as_bytes(), None, now)?
            {
                continue;
            }
            // Leftover of a crash or of a machine that is gone: take it over.
            let holder = self.lookup(key, now)?;
            if holder.is_none() {
                self.store.take(Table::MachineIndex, key, now)?;
                if self
                    .store
                    .insert_new(Table::MachineIndex, key, id.as_bytes(), None, now)?
                {
                    continue;
                }
            }
            for k in &keys[..n] {
                self.store.take(Table::MachineIndex, k, now)?;
            }
            return Err(AuthError::Config(
                "this name or certificate belongs to another machine".into(),
            ));
        }
        Ok(())
    }

    fn save_key(&self, c: &MachineCredentials, id: &str, now: i64) -> Result<(), AuthError> {
        let record = KeyRecord {
            machine_id: id.to_owned(),
            secret_access_key: Secret::from(c.secret_access_key.as_str()),
            session_token_hash: None,
            generation: 0,
            expires_at: None,
        };
        if save_new(
            &*self.store,
            Table::AwsKey,
            &c.access_key_id,
            &record,
            None,
            now,
        )? {
            Ok(())
        } else {
            Err(AuthError::Internal("access key id"))
        }
    }

    fn lookup(&self, index: &str, now: i64) -> Result<Option<Record>, AuthError> {
        let Some(id) = self.store.get(Table::MachineIndex, index, now)? else {
            return Ok(None);
        };
        let id = String::from_utf8_lossy(&id).into_owned();
        let record: Option<Record> = load(&*self.store, Table::Machine, &id, now)?;
        // The index is only a pointer: the machine itself must still claim the key.
        Ok(record.filter(|r| r.index_keys().iter().any(|k| k == index)))
    }

    fn by_id(&self, id: &str) -> Result<Option<Record>, AuthError> {
        Ok(load(&*self.store, Table::Machine, id, self.clock.now_ms())?)
    }

    pub fn get(&self, id: &str) -> Result<Option<Machine>, AuthError> {
        Ok(self.by_id(id)?.map(|r| r.view()))
    }

    /// The name with which the machine signs in. It is not secret, but the page of the machine does not show it.
    pub fn role_id(&self, id: &str) -> Result<Option<String>, AuthError> {
        Ok(self.by_id(id)?.map(|r| r.role_id))
    }

    /// Does a machine have this AWS key now?
    pub fn has_key(&self, access_key_id: &str) -> Result<bool, AuthError> {
        Ok(self.signing_key(access_key_id)?.is_some())
    }

    pub fn list(&self) -> Result<Vec<Machine>, AuthError> {
        self.store
            .list(Table::Machine, self.clock.now_ms())?
            .iter()
            .map(|(_, raw)| Ok(decode::<Record>(raw)?.view()))
            .collect()
    }

    /// Changes the settings. Switching the machine off or removing a certificate ends its tokens and
    /// temporary keys.
    pub fn update(
        &self,
        id: &str,
        input: &MachineInput,
        enabled: bool,
    ) -> Result<Machine, AuthError> {
        let input = check_input(input)?;
        let now = self.clock.now_ms();
        let old = self.by_id(id)?.ok_or(Refusal::UnknownAccount)?;
        let mut new = old.clone();
        new.name.clone_from(&input.name);
        new.cert_fingerprints.clone_from(&input.cert_fingerprints);
        let (before, after) = (old.index_keys(), new.index_keys());
        let added: Vec<_> = after
            .iter()
            .filter(|k| !before.contains(k))
            .cloned()
            .collect();
        self.claim(&added, id, now)?;
        let view = update(&*self.store, Table::Machine, id, now, |r: &mut Record| {
            let kept = |f| input.cert_fingerprints.contains(f);
            if (r.enabled && !enabled) || !r.cert_fingerprints.iter().all(kept) {
                r.generation = r.generation.wrapping_add(1);
            }
            r.name.clone_from(&input.name);
            r.cert_fingerprints.clone_from(&input.cert_fingerprints);
            r.allowed_cidrs.clone_from(&input.allowed_cidrs);
            r.token_ttl_secs = input.token_ttl_secs;
            r.enabled = enabled;
            if let Some(trust) = &input.jwt {
                let trust = Some(trust.clone()).filter(|t| !t.is_empty());
                if r.jwt != trust {
                    // Tokens made while something else was trusted end.
                    if r.jwt.is_some() {
                        r.generation = r.generation.wrapping_add(1);
                    }
                    r.jwt = trust;
                }
            }
            if let Some(days) = input.secret_days {
                r.secret.set_days(days, now);
            }
            if let Some(max) = input.secret_max_uses {
                r.secret.max_uses = max;
            }
            if !enabled {
                r.secret.drop_previous();
            }
            Ok::<_, AuthError>(r.view())
        })?
        .ok_or(Refusal::UnknownAccount)?;
        for k in before.iter().filter(|k| !after.contains(k)) {
            self.drop_row(Table::MachineIndex, k, now)?;
        }
        Ok(view)
    }

    /// New secret id and access key. The old ones stop working at once, and with them every token and
    /// temporary key that was made with them.
    pub fn renew_credentials(&self, id: &str) -> Result<MachineCredentials, AuthError> {
        let now = self.clock.now_ms();
        let old = self.by_id(id)?.ok_or(Refusal::UnknownAccount)?;
        let c = new_credentials(old.role_id)?;
        self.save_key(&c.shown, id, now)?;
        let replaced = update(&*self.store, Table::Machine, id, now, |r: &mut Record| {
            r.secret_hash.clone_from(&c.secret_hash);
            r.secret.renew(now);
            r.generation = r.generation.wrapping_add(1);
            let before = std::mem::replace(&mut r.access_key_id, c.shown.access_key_id.clone());
            Ok::<_, AuthError>(before)
        })?
        .ok_or(Refusal::UnknownAccount)?;
        self.drop_row(Table::AwsKey, &replaced, now)?;
        Ok(c.shown)
    }

    /// A new secret id only. With an overlap the old one and the tokens go on; with 0 the old one and
    /// every token, temporary key and the access key end at once. A disabled machine has no overlap.
    pub fn rotate_secret(&self, id: &str, overlap_hours: u32) -> Result<RotatedSecret, AuthError> {
        if overlap_hours > MAX_OVERLAP_HOURS {
            return Err(AuthError::Config("overlap: 0 to 24 hours".into()));
        }
        let now = self.clock.now_ms();
        let secret_id = random_token()?;
        let hash = sha256_hex(secret_id.expose().as_bytes());
        let (role_id, previous_until) =
            update(&*self.store, Table::Machine, id, now, |r: &mut Record| {
                let overlap = if r.enabled { overlap_hours } else { 0 };
                r.secret.rotate(&r.secret_hash, overlap, now)?;
                if overlap == 0 {
                    r.generation = r.generation.wrapping_add(1);
                }
                r.secret_hash.clone_from(&hash);
                Ok::<_, AuthError>((r.role_id.clone(), r.secret.previous_until()))
            })?
            .ok_or(Refusal::UnknownAccount)?;
        Ok(RotatedSecret {
            role_id,
            secret_id,
            previous_until,
        })
    }

    /// Takes an index or a key away whose machine does not name it any more. One that is damaged opens
    /// nothing, so it must not stop the rest.
    fn drop_row(&self, table: Table, key: &str, now: i64) -> Result<(), AuthError> {
        let done = self.store.take(table, key, now).map_err(AuthError::from);
        unless_lost(done, "way in of a machine").map(|_| ())
    }

    /// Removes the machine and every way in. Close its sessions as well.
    pub fn delete(&self, id: &str) -> Result<bool, AuthError> {
        let now = self.clock.now_ms();
        let Some(raw) = self.store.take(Table::Machine, id, now)? else {
            return Ok(false);
        };
        let r: Record = decode(&raw)?;
        for k in r.index_keys() {
            self.drop_row(Table::MachineIndex, &k, now)?;
        }
        self.drop_row(Table::AwsKey, &r.access_key_id, now)?;
        // Its temporary keys. Those that cannot be listed work no more either: their machine is gone.
        let all = self.store.list(Table::AwsKey, now).map_err(AuthError::from);
        for (key, raw) in unless_lost(all, "keys of machines")?.unwrap_or_default() {
            let read = decode::<KeyRecord>(&raw).map_err(AuthError::from);
            if unless_lost(read, "key of a machine")?.is_some_and(|k| k.machine_id == id) {
                self.drop_row(Table::AwsKey, &key, now)?;
            }
        }
        Ok(true)
    }

    /// Sign-in with role id and secret id.
    pub fn check_secret(
        &self,
        role_id: &str,
        secret_id: &Secret,
        ip: IpAddr,
    ) -> Result<MachineIdentity, AuthError> {
        let now = self.clock.now_ms();
        let found = self.lookup(&format!("role:{role_id}"), now)?;
        let given = sha256_hex(secret_id.expose().as_bytes());
        let Some(found) = found else {
            // The same work as for a known name.
            let _ = same(given.as_bytes(), b"");
            return Err(Refusal::UnknownAccount.into());
        };
        // Checked and counted in one write: of two sign-ins only one gets the last use.
        let r = update(
            &*self.store,
            Table::Machine,
            &found.id,
            now,
            |r: &mut Record| {
                let shown = r
                    .secret
                    .shown(&given, &r.secret_hash, now)
                    .ok_or(Refusal::BadCredentials)?;
                check_place(r, ip)?;
                r.secret.consume(shown, now)?;
                Ok::<_, AuthError>(r.clone())
            },
        )?
        .ok_or(Refusal::UnknownAccount)?;
        self.admit(&r, ip, AuthMethod::MachineSecret, None, false)
    }

    /// Sign-in with a client certificate. `leaf_der` must come from a finished TLS handshake: only the
    /// handshake proves that the client owns the key.
    pub fn check_certificate(
        &self,
        leaf_der: &[u8],
        ip: IpAddr,
    ) -> Result<MachineIdentity, AuthError> {
        let now = self.clock.now_ms();
        let print = sha256_hex(leaf_der);
        let r = self
            .lookup(&format!("cert:{print}"), now)?
            .ok_or(Refusal::CertificateUnknown)?;
        let (_, cert) = x509_parser::parse_x509_certificate(leaf_der)
            .map_err(|_| Refusal::CertificateUnknown)?;
        let v = cert.validity();
        let secs = now.div_euclid(1000);
        if secs < v.not_before.timestamp() || secs > v.not_after.timestamp() {
            return Err(Refusal::CertificateOutOfDate.into());
        }
        self.admit(&r, ip, AuthMethod::MachineCert, None, false)
    }

    /// For every request with a machine token: the machine may have been switched off, its credentials
    /// may have been renewed, or the token may come from another place.
    pub fn check_session(
        &self,
        session: &Session,
        ip: IpAddr,
    ) -> Result<MachineIdentity, AuthError> {
        if session.kind != SessionKind::Machine {
            return Err(Refusal::SessionInvalid.into());
        }
        let r = self
            .by_id(machine_id(&session.principal.id))?
            .ok_or(Refusal::UnknownAccount)?;
        // First the plain reason, for the audit.
        check_place(&r, ip)?;
        if r.generation != session.generation {
            return Err(Refusal::CredentialsReplaced.into());
        }
        let until = Some(session.expires_at);
        self.admit(&r, ip, session.principal.method, until, false)
    }

    fn admit(
        &self,
        r: &Record,
        ip: IpAddr,
        method: AuthMethod,
        valid_until: Option<i64>,
        temporary: bool,
    ) -> Result<MachineIdentity, AuthError> {
        check_place(r, ip)?;
        let now = self.clock.now_ms();
        // For the display only, so once a minute is enough.
        if r.last_used.is_none_or(|t| now - t >= 60_000) {
            update(
                &*self.store,
                Table::Machine,
                &r.id,
                now,
                |r: &mut Record| {
                    r.last_used = Some(now);
                    Ok::<_, AuthError>(())
                },
            )?;
        }
        Ok(MachineIdentity {
            principal: Principal::new(
                format!("machine:{}", r.id),
                method,
                r.name.to_ascii_lowercase(),
                r.name.clone(),
                Vec::new(),
            ),
            token_ttl_ms: i64::from(r.token_ttl_secs) * 1000,
            valid_until,
            temporary,
            generation: r.generation,
        })
    }

    /// Temporary AWS keys with a session token, for a machine that is signed in already. They never
    /// live longer than what the machine signed in with, and cannot make new ones.
    pub fn issue_temporary(&self, who: &MachineIdentity) -> Result<TemporaryKey, AuthError> {
        if who.temporary {
            return Err(Refusal::TemporaryCredentials.into());
        }
        let now = self.clock.now_ms();
        let r = self
            .by_id(machine_id(&who.principal.id))?
            .ok_or(Refusal::UnknownAccount)?;
        if !r.enabled {
            return Err(Refusal::MachineDisabled.into());
        }
        if r.generation != who.generation {
            return Err(Refusal::CredentialsReplaced.into());
        }
        let longest = now + i64::from(r.token_ttl_secs) * 1000;
        let expires_at = who.valid_until.map_or(longest, |end| end.min(longest));
        if expires_at <= now {
            return Err(Refusal::SessionInvalid.into());
        }
        let key = TemporaryKey {
            access_key_id: key_id("SVST")?,
            secret_access_key: random_token()?,
            session_token: random_token()?,
            expires_at,
        };
        let record = KeyRecord {
            machine_id: r.id,
            secret_access_key: key.secret_access_key.clone(),
            session_token_hash: Some(sha256_hex(key.session_token.expose().as_bytes())),
            // If the credentials are renewed at this moment, the key is born dead.
            generation: who.generation,
            expires_at: Some(expires_at),
        };
        let end = Some(key.expires_at);
        if !save_new(
            &*self.store,
            Table::AwsKey,
            &key.access_key_id,
            &record,
            end,
            now,
        )? {
            return Err(AuthError::Internal("access key id"));
        }
        Ok(key)
    }

    pub(crate) fn signing_key(&self, access_key_id: &str) -> Result<Option<SigningKey>, AuthError> {
        let now = self.clock.now_ms();
        let k: Option<KeyRecord> = load(&*self.store, Table::AwsKey, access_key_id, now)?;
        let Some(k) = k else { return Ok(None) };
        // A permanent key counts only while the machine names it (renewal, crash in between), a
        // temporary one only while the credentials are the ones it was made with.
        let current = self.by_id(&k.machine_id)?.is_some_and(|r| {
            if k.session_token_hash.is_some() {
                r.generation == k.generation
            } else {
                r.access_key_id == access_key_id
            }
        });
        Ok(current.then_some(SigningKey {
            access_key_id: access_key_id.to_owned(),
            generation: k.generation,
            expires_at: k.expires_at,
            machine_id: k.machine_id,
            secret_access_key: k.secret_access_key,
            session_token_hash: k.session_token_hash,
        }))
    }

    pub(crate) fn admit_signed(
        &self,
        key: &SigningKey,
        ip: IpAddr,
    ) -> Result<MachineIdentity, AuthError> {
        let r = self
            .by_id(&key.machine_id)?
            .ok_or(Refusal::UnknownAccount)?;
        let temporary = key.session_token_hash.is_some();
        // The credentials may have been renewed since the key was read.
        let current = if temporary {
            r.generation == key.generation
        } else {
            r.access_key_id == key.access_key_id && !r.secret.key_ended
        };
        if !current {
            return Err(Refusal::CredentialsReplaced.into());
        }
        // The key came with the secret id and lives as long. A temporary one has an end of its own.
        if !temporary && r.secret.ended(self.clock.now_ms()) {
            return Err(Refusal::SecretExpired.into());
        }
        self.admit(&r, ip, AuthMethod::SigV4, key.expires_at, temporary)
    }
}

/// Does this stored machine hold limits or a trusted issuer? A version before them would drop them at its next
/// write, so the file must refuse it. What cannot be read counts as yes.
#[must_use]
pub fn needs_new_version(stored: &[u8]) -> bool {
    decode::<Record>(stored).map_or(true, |r| r.jwt.is_some() || r.secret.in_use())
}

fn machine_id(identity: &str) -> &str {
    identity.strip_prefix("machine:").unwrap_or_default()
}

fn check_place(r: &Record, ip: IpAddr) -> Result<(), AuthError> {
    if !r.enabled {
        return Err(Refusal::MachineDisabled.into());
    }
    if !allowed(&r.allowed_cidrs, ip) {
        return Err(Refusal::AddressNotAllowed.into());
    }
    Ok(())
}
