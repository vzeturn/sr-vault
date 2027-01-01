//! Made-up Microsoft: signed ID tokens, and a vault around them.
#![allow(dead_code)]
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{KeyPair as _, RsaEncoding, RsaKeyPair};
use aws_lc_rs::{hmac, rand, rsa, signature};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::net::IpAddr;
use std::pin::pin;
use std::sync::{Arc, LazyLock, Mutex, mpsc};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use sv_auth::alert::{Alert, AlertSink};
use sv_auth::clock::ManualClock;
use sv_auth::crypto::{random_token, sha256_hex};
use sv_auth::ldap::PasswordDirectory;
use sv_auth::local::{HashCost, LocalAccounts};
use sv_auth::oidc::{AccountChoice, Administrators, KeyChanges, KeyState};
use sv_auth::oidc::{OidcService, OidcSettings, SigningKey};
use sv_auth::person::People;
use sv_auth::saml::SamlService;
use sv_auth::session::{NewSession, SessionPolicy, Sessions};
use sv_auth::signin::{
    EnrolStart, FirstFactor, OidcOutcome, Realm, SignIn, SignInParts, SignInPolicy,
};
use sv_auth::store::{Bytes, MemoryStore, Store, StoreError, Table};
use sv_auth::throttle::{Throttle, ThrottleConfig};
use sv_auth::ticket::Tickets;
use sv_auth::totp::{TotpPolicy, TotpService, code_for_tests};
use sv_auth::{AuthError, Clock, Principal, Refusal, Secret};
use sv_types::AuthMethod;

pub const T0: i64 = 1_800_000_000_000;
pub const TENANT: &str = "11111111-2222-4333-8444-555555555555";
pub const CLIENT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
pub const ANN: &str = "a0000000-0000-4000-8000-000000000001";
pub const BOB: &str = "b0000000-0000-4000-8000-000000000002";
pub const CARL: &str = "c0000000-0000-4000-8000-000000000003";
pub const DORA: &str = "d0000000-0000-4000-8000-000000000004";
pub const PAGE: &str = "https://vault.example.test/signin/microsoft";

/// Keys are slow to make, so one run shares them.
pub static MAIN: LazyLock<Signer> = LazyLock::new(|| Signer::new("main-key"));
pub static NEXT: LazyLock<Signer> = LazyLock::new(|| Signer::new("next-key"));

pub fn b64(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub struct Signer {
    pub kid: String,
    pub pair: RsaKeyPair,
}

impl Signer {
    pub fn new(kid: &str) -> Self {
        Self::sized(kid, rsa::KeySize::Rsa2048)
    }

    pub fn sized(kid: &str, size: rsa::KeySize) -> Self {
        let key = rsa::KeyPair::generate(size).unwrap();
        let der: aws_lc_rs::encoding::Pkcs8V1Der<'_> = key.as_der().unwrap();
        Self {
            kid: kid.into(),
            pair: RsaKeyPair::from_pkcs8(der.as_ref()).unwrap(),
        }
    }

    pub fn jwk(&self) -> Value {
        let public = self.pair.public_key();
        json!({
            "kty": "RSA", "use": "sig", "kid": self.kid, "x5t": self.kid,
            "n": b64(public.modulus().big_endian_without_leading_zero()),
            "e": b64(public.exponent().big_endian_without_leading_zero()),
            "issuer": "https://login.microsoftonline.com/{tenantid}/v2.0",
            "cloud_instance_name": "microsoftonline.com",
        })
    }

    pub fn sign(&self, how: &dyn RsaEncoding, message: &[u8]) -> Vec<u8> {
        let mut out = vec![0; self.pair.public_modulus_len()];
        self.pair
            .sign(how, &rand::SystemRandom::new(), message, &mut out)
            .unwrap();
        out
    }

    pub fn token(&self, claims: &Value) -> String {
        self.token_with(
            &json!({"typ": "JWT", "alg": "RS256", "kid": self.kid}),
            claims,
        )
    }

    /// Signed the way that the header names.
    pub fn token_with(&self, header: &Value, claims: &Value) -> String {
        self.token_of(&header.to_string(), &claims.to_string())
    }

    pub fn token_of(&self, header: &str, claims: &str) -> String {
        let signed = format!("{}.{}", b64(header), b64(claims));
        let read: Value = serde_json::from_str(header).unwrap();
        let signature = match read["alg"].as_str().unwrap_or_default() {
            "none" => Vec::new(),
            // The classic confusion: the public key as shared key.
            "HS256" => {
                let key = hmac::Key::new(hmac::HMAC_SHA256, self.pair.public_key().as_ref());
                hmac::sign(&key, signed.as_bytes()).as_ref().to_vec()
            }
            "RS384" => self.sign(&signature::RSA_PKCS1_SHA384, signed.as_bytes()),
            "PS256" => self.sign(&signature::RSA_PSS_SHA256, signed.as_bytes()),
            _ => self.sign(&signature::RSA_PKCS1_SHA256, signed.as_bytes()),
        };
        format!("{signed}.{}", b64(signature))
    }
}

pub fn list(keys: &[&Signer]) -> String {
    let keys: Vec<_> = keys.iter().map(|k| k.jwk()).collect();
    json!({ "keys": keys }).to_string()
}

type Hook = Box<dyn FnOnce() + Send>;

/// The second one runs at the next alert of this code: a way to do something in the middle of a call.
#[derive(Default)]
pub struct Alerts(
    pub Mutex<Vec<Alert>>,
    pub Mutex<Option<(&'static str, Hook)>>,
);

impl AlertSink for Alerts {
    fn raise(&self, alert: Alert) {
        let mut hook = self.1.lock().unwrap();
        let now = hook.take_if(|(code, _)| *code == alert.code());
        drop(hook);
        self.0.lock().unwrap().push(alert);
        if let Some((_, run)) = now {
            run();
        }
    }
}

impl Alerts {
    pub fn count(&self, code: &str) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.code() == code)
            .count()
    }
}

/// The records, with a way to look at the moment between two writes of one call.
#[derive(Default)]
pub struct Records {
    inner: MemoryStore,
    /// Runs once after the next write to this table.
    after: Mutex<Option<(Table, Hook)>>,
    /// Lasting records that are damaged or gone, by key.
    lost: Mutex<HashSet<(Table, String)>>,
}

impl Records {
    /// What the vault answers for the name of a lost record.
    fn whole(&self, table: Table, key: &str) -> Result<(), StoreError> {
        let lost = self.lost.lock().unwrap();
        if lost.contains(&(table, key.to_owned())) {
            return Err(StoreError("integrity"));
        }
        Ok(())
    }

    fn written(&self, table: Table) {
        let mut hook = self.after.lock().unwrap();
        let now = hook.take_if(|(t, _)| *t == table);
        drop(hook);
        if let Some((_, run)) = now {
            run();
        }
    }
}

impl Store for Records {
    fn get(&self, table: Table, key: &str, now: i64) -> Result<Option<Bytes>, StoreError> {
        self.whole(table, key)?;
        self.inner.get(table, key, now)
    }

    fn insert_new(
        &self,
        table: Table,
        key: &str,
        value: &[u8],
        expires_at: Option<i64>,
        now: i64,
    ) -> Result<bool, StoreError> {
        self.whole(table, key)?;
        let done = self.inner.insert_new(table, key, value, expires_at, now)?;
        if done {
            self.written(table);
        }
        Ok(done)
    }

    fn replace(
        &self,
        table: Table,
        key: &str,
        expected: &[u8],
        value: &[u8],
        now: i64,
    ) -> Result<bool, StoreError> {
        self.whole(table, key)?;
        let done = self.inner.replace(table, key, expected, value, now)?;
        if done {
            self.written(table);
        }
        Ok(done)
    }

    fn take(&self, table: Table, key: &str, now: i64) -> Result<Option<Bytes>, StoreError> {
        self.whole(table, key)?;
        let taken = self.inner.take(table, key, now)?;
        if taken.is_some() {
            self.written(table);
        }
        Ok(taken)
    }

    fn list(&self, table: Table, now: i64) -> Result<Vec<(String, Bytes)>, StoreError> {
        if self.lost.lock().unwrap().iter().any(|(t, _)| *t == table) {
            return Err(StoreError("integrity"));
        }
        self.inner.list(table, now)
    }

    fn count(&self, table: Table) -> Result<usize, StoreError> {
        self.inner.count(table)
    }

    fn purge_expired(&self, now: i64) -> Result<usize, StoreError> {
        self.inner.purge_expired(now)
    }
}

/// Persons and identities that the policy calls administrators, and those of them who are no owners.
#[derive(Default)]
pub struct Admins(pub Mutex<HashSet<String>>, pub Mutex<HashSet<String>>);

impl Administrators for Admins {
    fn is_administrator(&self, who: &Principal) -> bool {
        let all = self.0.lock().unwrap();
        all.contains(&who.person) || all.contains(&who.id)
    }

    fn is_owner(&self, who: &Principal) -> bool {
        self.is_administrator(who) && !self.1.lock().unwrap().contains(&who.person)
    }
}

/// An open request as the browser knows it.
pub struct Round {
    pub state: String,
    pub nonce: String,
    pub browser: String,
}

/// A ticket for the link, with the cookie of the browser it was made for.
pub struct Ticket {
    pub secret: Secret,
    pub browser: String,
}

/// Real time that a test may take. They all together need a few seconds.
const LIMIT: Duration = Duration::from_secs(60);

/// A lock that is taken twice stops a test for good, and no runtime can break that off. This ends the run
/// instead and names the test.
pub struct Limit {
    _alive: mpsc::Sender<()>,
}

impl Limit {
    fn new() -> Self {
        let (alive, ended) = mpsc::channel::<()>();
        let test = std::thread::current().name().unwrap_or("?").to_owned();
        std::thread::spawn(move || {
            if ended.recv_timeout(LIMIT) == Err(mpsc::RecvTimeoutError::Timeout) {
                // Not eprintln: that would be kept back for the report of a test that never ends.
                let _ = writeln!(
                    std::io::stderr(),
                    "{test} hangs: still running after {LIMIT:?}"
                );
                std::process::abort();
            }
        });
        Self { _alive: alive }
    }
}

pub struct World {
    _limit: Limit,
    pub s: SignIn,
    pub local: Arc<LocalAccounts>,
    pub clock: Arc<ManualClock>,
    pub store: Arc<Records>,
    pub alerts: Arc<Alerts>,
    pub admins: Arc<Admins>,
    /// The TOTP apps of the people.
    pub apps: Arc<Mutex<HashMap<String, Secret>>>,
    /// The name of a Microsoft account, where it is not the usual one.
    pub names: Arc<Mutex<HashMap<String, Value>>>,
}

pub fn settings() -> OidcSettings {
    OidcSettings {
        enabled: true,
        tenant_id: TENANT.into(),
        client_id: CLIENT.into(),
        redirect_uri: PAGE.into(),
        equal_suffixes: Vec::new(),
    }
}

pub fn ip(n: u8) -> IpAddr {
    IpAddr::from([10, 0, 0, n])
}

/// Nothing in these tests really waits, so threads can call what is async too.
pub fn at_once<T>(work: impl Future<Output = T>) -> T {
    match pin!(work).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(done) => done,
        Poll::Pending => panic!("it waits"),
    }
}

pub fn why<T>(r: Result<T, AuthError>) -> Option<Refusal> {
    r.err().and_then(|e| e.refusal())
}

impl World {
    /// Name at Microsoft: that of the directory account, for the accounts of these tests.
    fn name_of(&self, oid: &str) -> Value {
        let own = self.names.lock().unwrap().get(oid).cloned();
        own.unwrap_or_else(|| {
            let all = [(ANN, "ann"), (BOB, "bob"), (CARL, "carl"), (DORA, "dora")];
            let known = all.iter().find(|(o, _)| *o == oid);
            known.map_or_else(|| json!(null), |(_, n)| format!("{n}@corp.test").into())
        })
    }

    /// Does something between the next write to this table and the rest of that call.
    pub fn after(&self, table: Table, run: impl FnOnce() + Send + 'static) {
        *self.store.after.lock().unwrap() = Some((table, Box::new(run)));
    }

    /// This record is damaged from now on: the vault answers for its name and for the list of its group as
    /// `tests/it/lost.rs` of sv-core shows.
    pub fn lose(&self, table: Table, key: &str) {
        let new = self.store.lost.lock().unwrap().insert((table, key.into()));
        assert!(new, "lost already");
    }

    /// An owner takes the damaged record out of the vault: now there is none.
    pub fn take_out(&self, table: Table, key: &str) {
        assert!(self.store.lost.lock().unwrap().remove(&(table, key.into())));
        self.store.take(table, key, self.clock.now_ms()).unwrap();
    }

    /// Did what waited for a write happen?
    pub fn has_run(&self) -> bool {
        self.store.after.lock().unwrap().is_none()
    }

    pub fn rename(&self, oid: &str, name: &str) {
        let name = if name.is_empty() {
            json!(null)
        } else {
            name.into()
        };
        self.names.lock().unwrap().insert(oid.to_owned(), name);
    }

    pub fn new(directory: Option<Arc<dyn PasswordDirectory>>, now: i64) -> Self {
        let store = Arc::new(Records::default());
        Self::on(store, directory, now, &settings())
    }

    /// With the records of an earlier one: a restart with other settings.
    pub fn on(
        store: Arc<Records>,
        directory: Option<Arc<dyn PasswordDirectory>>,
        now: i64,
        settings: &OidcSettings,
    ) -> Self {
        let clock = Arc::new(ManualClock::new(now));
        let (admins, apps) = (Arc::default(), Arc::default());
        let rules = (SignInPolicy::default(), None);
        Self::build(store, clock, directory, admins, apps, settings, rules)
    }

    /// Another server beside this one: same records, time, people and settings.
    pub fn twin(&self, directory: Option<Arc<dyn PasswordDirectory>>) -> Self {
        let (admins, apps) = (self.admins.clone(), self.apps.clone());
        let (store, clock) = (self.store.clone(), self.clock.clone());
        let rules = (SignInPolicy::default(), None);
        Self::build(store, clock, directory, admins, apps, &settings(), rules)
    }

    /// The same vault after a change of the rules, as after a reload. With `saml` that is the provider.
    pub fn ruled(
        &self,
        directory: Option<Arc<dyn PasswordDirectory>>,
        policy: SignInPolicy,
        saml: Option<Arc<SamlService>>,
    ) -> Self {
        let (admins, apps) = (self.admins.clone(), self.apps.clone());
        let (store, clock) = (self.store.clone(), self.clock.clone());
        let mut with = settings();
        with.enabled = saml.is_none();
        Self::build(store, clock, directory, admins, apps, &with, (policy, saml))
    }

    fn build(
        store: Arc<Records>,
        clock: Arc<ManualClock>,
        directory: Option<Arc<dyn PasswordDirectory>>,
        admins: Arc<Admins>,
        apps: Arc<Mutex<HashMap<String, Secret>>>,
        settings: &OidcSettings,
        (policy, saml): (SignInPolicy, Option<Arc<SamlService>>),
    ) -> Self {
        let cost = HashCost {
            memory_kib: 64,
            passes: 1,
            lanes: 1,
        };
        let local = Arc::new(LocalAccounts::new(store.clone(), clock.clone(), cost).unwrap());
        let alerts = Arc::new(Alerts::default());
        let oidc = OidcService::new(
            settings,
            store.clone(),
            clock.clone(),
            admins.clone(),
            alerts.clone(),
        );
        let s = SignIn::new(SignInParts {
            throttle: Throttle::new(ThrottleConfig::default(), clock.clone()).unwrap(),
            directory,
            local: local.clone(),
            saml,
            oidc: Some(Arc::new(oidc.unwrap())),
            people: People::new(store.clone(), clock.clone()),
            tickets: Tickets::new(store.clone(), clock.clone()),
            totp: TotpService::new(
                store.clone(),
                clock.clone(),
                "Vault",
                TotpPolicy::default(),
                alerts.clone(),
            ),
            sessions: Sessions::new(store.clone(), clock.clone(), SessionPolicy::default()),
            alerts: alerts.clone(),
            policy,
        });
        Self {
            _limit: Limit::new(),
            s: s.unwrap(),
            local,
            clock,
            store,
            alerts,
            admins,
            apps,
            names: Arc::default(),
        }
    }

    pub fn start(&self) -> Round {
        self.start_to(None, None)
    }

    pub fn start_to(&self, browser: Option<&str>, path: Option<&str>) -> Round {
        let account = AccountChoice::SignedIn;
        let start = self.s.oidc_start(ip(1), browser, path, account).unwrap();
        let url = url::Url::parse(start.redirect_url.expose()).unwrap();
        let get = |name: &str| {
            let mut pairs = url.query_pairs();
            pairs.find(|(n, _)| n == name).unwrap().1.into_owned()
        };
        Round {
            state: get("state"),
            nonce: get("nonce"),
            browser: start.browser.expose().to_owned(),
        }
    }

    /// What Microsoft says about a person who signs in now. It dates its tokens back by five minutes.
    pub fn claims(&self, oid: &str, round: &Round) -> Value {
        let issued = self.clock.now_ms() / 1000 - 300;
        json!({
            "aud": CLIENT, "iss": format!("https://login.microsoftonline.com/{TENANT}/v2.0"),
            "iat": issued, "nbf": issued, "exp": issued + 3900,
            "name": "Ann Example", "preferred_username": self.name_of(oid),
            "nonce": round.nonce, "oid": oid, "sub": "per-application", "tid": TENANT, "ver": "2.0",
        })
    }

    pub async fn finish(&self, round: &Round, token: &str) -> Result<OidcOutcome, AuthError> {
        let done = self.s.oidc_finish(&round.state, token, &round.browser);
        done.await.map_err(|refused| refused.error)
    }

    /// The whole way with one change to the claims.
    pub async fn come_as(
        &self,
        signer: &Signer,
        oid: &str,
        change: impl FnOnce(&mut Value),
    ) -> Result<OidcOutcome, AuthError> {
        let round = self.start();
        let mut claims = self.claims(oid, &round);
        change(&mut claims);
        self.finish(&round, &signer.token(&claims)).await
    }

    pub async fn come(&self, oid: &str) -> Result<OidcOutcome, AuthError> {
        self.come_as(&MAIN, oid, |_| {}).await
    }

    /// Of somebody who is linked, or without a directory.
    pub async fn session(&self, signer: &Signer, oid: &str) -> NewSession {
        match self.come_as(signer, oid, |_| {}).await.unwrap() {
            OidcOutcome::SignedIn { session, .. } => *session,
            OidcOutcome::LinkNeeded { .. } => panic!("link needed"),
            OidcOutcome::FactorNeeded { .. } => panic!("factor needed"),
        }
    }

    pub async fn ticket(&self, oid: &str) -> Ticket {
        self.ticket_on(&MAIN, oid).await
    }

    pub async fn ticket_on(&self, signer: &Signer, oid: &str) -> Ticket {
        let round = self.start();
        let token = signer.token(&self.claims(oid, &round));
        let OidcOutcome::LinkNeeded { ticket, .. } = self.finish(&round, &token).await.unwrap()
        else {
            panic!("signed in without a link")
        };
        Ticket {
            secret: ticket,
            browser: round.browser,
        }
    }

    /// The first factor of the link, in the browser of the ticket.
    pub async fn begin(
        &self,
        ticket: &Ticket,
        name: &str,
        password: &Secret,
        from: u8,
    ) -> Result<FirstFactor, AuthError> {
        let (t, browser) = (ticket.secret.expose(), &ticket.browser);
        let done = self.s.oidc_link(t, browser, name, password, ip(from));
        done.await.map_err(|refused| refused.error)
    }

    /// Password and code for the link, whatever comes out of it.
    pub async fn ask_link(&self, oid: &str, name: &str, password: &Secret) -> NewSession {
        let ticket = self.ticket(oid).await;
        let first = self.begin(&ticket, name, password, 1).await.unwrap();
        self.second(&first).unwrap()
    }

    /// Links with password and code and signs in at Microsoft once more.
    pub async fn link(&self, oid: &str, name: &str, password: &Secret) -> NewSession {
        self.ask_link(oid, name, password).await;
        self.session(&MAIN, oid).await
    }

    /// The rest of a sign-in with a password: a code, or the enrolment with the code of an administrator.
    pub fn second(&self, first: &FirstFactor) -> Result<NewSession, AuthError> {
        let (ticket, key) = (first.ticket.expose(), first.principal.factor_key());
        if first.enrolled {
            return self.s.second_factor(ticket, &self.code_of(key), ip(1));
        }
        let admin = self.s.issue_enrol_code(key)?;
        let start = self.s.enrol_begin(ticket, admin.expose(), ip(1))?;
        self.confirm(key, &start)
    }

    /// The person puts the new secret into the app and types the first code.
    pub fn confirm(&self, key: &str, start: &EnrolStart) -> Result<NewSession, AuthError> {
        let secret = start.enrolment.secret_base32.clone();
        self.apps.lock().unwrap().insert(key.to_owned(), secret);
        let code = self.code_of(key);
        self.s.enrol_confirm(start.ticket.expose(), &code, ip(1))
    }

    /// The same Microsoft session with a code of the vault, or a new one after the first enrolment.
    pub async fn with_totp(&self, new: NewSession) -> NewSession {
        let key = new.session.principal.factor_key().to_owned();
        let token = new.token.expose();
        if self.s.totp().is_enrolled(&key).unwrap() {
            let done = self.s.step_up_totp(token, &self.code_of(&key), ip(1));
            let session = done.unwrap();
            return NewSession { session, ..new };
        }
        let admin = self.s.issue_enrol_code(&key).unwrap();
        let start = self.s.oidc_enrol_begin(token, admin.expose(), ip(1));
        self.confirm(&key, &start.await.unwrap()).unwrap()
    }

    pub fn code_of(&self, key: &str) -> String {
        let secret = self.apps.lock().unwrap()[key].clone();
        self.code(secret.expose())
    }

    /// Code of the TOTP app, each time from a new time step.
    pub fn code(&self, secret: &str) -> String {
        self.clock.advance(30_000);
        code_for_tests(secret, self.clock.now_ms()).unwrap()
    }

    /// Sign-in with name, password and code: a session with a fresh step-up, and the TOTP secret.
    pub async fn with_password(
        &self,
        realm: Realm,
        name: &str,
        password: &Secret,
    ) -> (NewSession, String) {
        let first = self.s.password(realm, name, password, ip(1)).await.unwrap();
        let session = self.second(&first).unwrap();
        let secret = self.apps.lock().unwrap()[first.principal.factor_key()].clone();
        (session, secret.expose().to_owned())
    }

    /// An administrator with a break-glass account and a fresh step-up.
    pub async fn root(&self, name: &str) -> NewSession {
        // No vowels: the password must not hold the name, not even by chance.
        let signs: Vec<char> = "bcdfgjkmpqvwxzBCDFGJKMPQVWXZ-+=".chars().collect();
        let random = random_token().unwrap();
        let random = random.expose().bytes();
        let password = Secret::new(random.map(|b| signs[b as usize % signs.len()]).collect());
        self.local.create(name, password.clone()).await.unwrap();
        let (session, _) = self.with_password(Realm::BreakGlass, name, &password).await;
        self.make_admin(&session);
        session
    }

    pub fn make_admin(&self, session: &NewSession) {
        let person = session.session.principal.person.clone();
        self.admins.0.lock().unwrap().insert(person);
    }

    /// An administrator who is no owner, from now on.
    pub fn no_owner(&self, person: &str) {
        self.admins.1.lock().unwrap().insert(person.to_owned());
    }

    /// A code of the app of this person.
    pub fn code_for(&self, who: &NewSession) -> String {
        self.code_of(who.session.principal.factor_key())
    }

    /// A fresh step-up in the session.
    pub fn second_code(&self, who: &NewSession) {
        let (code, token) = (self.code_for(who), who.token.expose());
        self.s.step_up_totp(token, &code, ip(1)).unwrap();
    }

    /// Setup: accepts all keys of the list.
    pub fn accept(&self, admin: &NewSession, keys: &[&Signer]) -> Vec<SigningKey> {
        let all: Vec<_> = keys.iter().map(|k| self.fingerprint(k)).collect();
        self.try_accept(admin, &all, Some(&list(keys))).unwrap()
    }

    /// With a right code in the call.
    pub fn try_accept(
        &self,
        admin: &NewSession,
        all: &[String],
        list: Option<&str>,
    ) -> Result<Vec<SigningKey>, AuthError> {
        let (code, token) = (self.code_for(admin), admin.token.expose());
        at_once(self.s.oidc_accept_keys(token, &code, all, list, ip(1)))
    }

    /// With a right code in the call.
    pub fn remove(&self, admin: &NewSession, key: &Signer) -> Result<bool, AuthError> {
        let (code, print) = (self.code_for(admin), self.fingerprint(key));
        self.s
            .oidc_remove_key(admin.token.expose(), &code, &print, ip(1))
    }

    pub fn try_report(&self, who: &NewSession, list: &str) -> Result<KeyChanges, AuthError> {
        at_once(self.s.oidc_report_keys(who.token.expose(), list))
    }

    pub fn report(&self, who: &NewSession, list: &str) -> KeyChanges {
        self.try_report(who, list).unwrap()
    }

    /// Every key that is known, as an administrator sees it who does nothing else.
    pub fn keys(&self) -> Vec<SigningKey> {
        let id = "local:reader".to_owned();
        self.admins.0.lock().unwrap().insert(id.clone());
        let none = String::new;
        let who = Principal::new(id, AuthMethod::BreakGlass, none(), none(), Vec::new());
        let reader = self.s.sessions().open_browser(who, false).unwrap();
        let all = self.s.oidc_keys(reader.token.expose()).unwrap();
        self.s.sessions().close(reader.token.expose()).unwrap();
        all
    }

    pub fn state(&self, key: &Signer) -> Option<KeyState> {
        let (wanted, all) = (self.fingerprint(key), self.keys());
        all.iter()
            .find(|k| k.fingerprint == wanted)
            .map(|k| k.state)
    }

    pub fn fingerprint(&self, key: &Signer) -> String {
        let modulus = key.jwk()["n"].as_str().unwrap().to_owned();
        sha256_hex(format!("{}\n{modulus}\nAQAB", key.kid).as_bytes())
    }

    /// A directory account that is an administrator, signed in with password and code.
    pub async fn admin(&self, password: &Secret, name: &str) -> NewSession {
        let done = self.with_password(Realm::Directory, name, password).await;
        self.make_admin(&done.0);
        done.0
    }

    /// A Microsoft account that is an administrator, without a directory, and gave the code of the vault.
    /// The policy names the identity itself, so it can be looked up at any time.
    pub async fn microsoft_admin(&self, signer: &Signer, oid: &str) -> NewSession {
        let session = self.session(signer, oid).await;
        self.make_admin(&session);
        self.with_totp(session).await
    }

    /// Another service on the same records, for what the sign-in flow does not offer.
    pub fn service(&self) -> OidcService {
        OidcService::new(
            &settings(),
            self.store.clone(),
            self.clock.clone(),
            self.admins.clone(),
            self.alerts.clone(),
        )
        .unwrap()
    }

    /// With an administrator, and MAIN accepted.
    pub async fn ready(
        directory: Option<Arc<dyn PasswordDirectory>>,
        now: i64,
    ) -> (Self, NewSession) {
        let w = Self::new(directory, now);
        let root = w.root("root").await;
        w.accept(&root, &[&MAIN]);
        (w, root)
    }
}
