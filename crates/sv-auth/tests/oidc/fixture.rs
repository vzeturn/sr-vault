//! A stand-in for Microsoft: signing keys made for this run, tokens written by hand, and a whole sign-in
//! service around it with a fake clock.
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{KeyPair as _, RsaEncoding, RsaKeyPair};
use aws_lc_rs::{hmac, rand, rsa, signature};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, Mutex};
use sv_auth::alert::{Alert, AlertSink};
use sv_auth::clock::ManualClock;
use sv_auth::crypto::random_token;
use sv_auth::ldap::PasswordDirectory;
use sv_auth::local::{HashCost, LocalAccounts};
use sv_auth::oidc::{Administrators, OidcService, OidcSettings, SigningKey};
use sv_auth::person::People;
use sv_auth::session::{NewSession, SessionPolicy, Sessions};
use sv_auth::signin::{EnrolStart, FirstFactor, OidcOutcome, Realm, SignIn, SignInParts};
use sv_auth::store::MemoryStore;
use sv_auth::throttle::{Throttle, ThrottleConfig};
use sv_auth::ticket::Tickets;
use sv_auth::totp::{TotpPolicy, TotpService, code_for_tests};
use sv_auth::{AuthError, Clock, Principal, Refusal, Secret};

pub const T0: i64 = 1_800_000_000_000;
pub const TENANT: &str = "11111111-2222-4333-8444-555555555555";
pub const CLIENT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
pub const ANN: &str = "a0000000-0000-4000-8000-000000000001";
pub const BOB: &str = "b0000000-0000-4000-8000-000000000002";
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

/// Persons and identities that the policy calls administrators.
#[derive(Default)]
pub struct Admins(pub Mutex<HashSet<String>>);

impl Administrators for Admins {
    fn is_administrator(&self, who: &Principal) -> bool {
        let all = self.0.lock().unwrap();
        all.contains(&who.person) || all.contains(&who.id)
    }
}

/// An open request as the browser knows it.
pub struct Round {
    pub state: String,
    pub nonce: String,
    pub browser: String,
}

pub struct World {
    pub s: SignIn,
    pub local: Arc<LocalAccounts>,
    pub clock: Arc<ManualClock>,
    pub store: Arc<MemoryStore>,
    pub alerts: Arc<Alerts>,
    pub admins: Arc<Admins>,
    /// The TOTP apps of the people.
    pub apps: Mutex<HashMap<String, Secret>>,
}

pub fn settings() -> OidcSettings {
    OidcSettings {
        enabled: true,
        tenant_id: TENANT.into(),
        client_id: CLIENT.into(),
        redirect_uri: PAGE.into(),
    }
}

pub fn ip(n: u8) -> IpAddr {
    IpAddr::from([10, 0, 0, n])
}

pub fn why<T>(r: Result<T, AuthError>) -> Option<Refusal> {
    r.err().and_then(|e| e.refusal())
}

impl World {
    pub fn new(directory: Option<Arc<dyn PasswordDirectory>>, now: i64) -> Self {
        let store = Arc::new(MemoryStore::default());
        Self::on(store, directory, now, &settings())
    }

    /// With the records of an earlier one: a restart with other settings.
    pub fn on(
        store: Arc<MemoryStore>,
        directory: Option<Arc<dyn PasswordDirectory>>,
        now: i64,
        settings: &OidcSettings,
    ) -> Self {
        let clock = Arc::new(ManualClock::new(now));
        let cost = HashCost {
            memory_kib: 64,
            passes: 1,
            lanes: 1,
        };
        let local = Arc::new(LocalAccounts::new(store.clone(), clock.clone(), cost).unwrap());
        let (alerts, admins) = (Arc::new(Alerts::default()), Arc::new(Admins::default()));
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
            saml: None,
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
        });
        Self {
            s,
            local,
            clock,
            store,
            alerts,
            admins,
            apps: Mutex::default(),
        }
    }

    pub fn start(&self) -> Round {
        self.start_to(None, None)
    }

    pub fn start_to(&self, browser: Option<&str>, path: Option<&str>) -> Round {
        let start = self.s.oidc_start(ip(1), browser, path).unwrap();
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
            "name": "Ann Example", "preferred_username": "ann@example.test",
            "nonce": round.nonce, "oid": oid, "sub": "per-application", "tid": TENANT, "ver": "2.0",
        })
    }

    pub async fn finish(&self, round: &Round, token: &str) -> Result<OidcOutcome, AuthError> {
        self.s
            .oidc_finish(&round.state, token, &round.browser)
            .await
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
        }
    }

    pub async fn ticket(&self, oid: &str) -> Secret {
        match self.come(oid).await.unwrap() {
            OidcOutcome::LinkNeeded { ticket, .. } => ticket,
            OidcOutcome::SignedIn { .. } => panic!("signed in without a link"),
        }
    }

    /// Links with password and code and signs in at Microsoft once more.
    pub async fn link(&self, oid: &str, name: &str, password: &Secret) -> NewSession {
        let ticket = self.ticket(oid).await;
        let first = self.s.oidc_link(ticket.expose(), name, password, ip(1));
        self.second(&first.await.unwrap()).unwrap();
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
        // Digits only: the password must not hold the name, not even by chance.
        let random = random_token().unwrap();
        let digits = random.expose().bytes().map(|b| b.to_string());
        let password = Secret::new(digits.collect());
        self.local.create(name, password.clone()).await.unwrap();
        let (session, _) = self.with_password(Realm::BreakGlass, name, &password).await;
        self.make_admin(&session);
        session
    }

    pub fn make_admin(&self, session: &NewSession) {
        let person = session.session.principal.person.clone();
        self.admins.0.lock().unwrap().insert(person);
    }

    /// Setup: accepts all keys of the list with a fresh step-up.
    pub fn accept(&self, admin: &NewSession, keys: &[&Signer]) -> Vec<SigningKey> {
        let all: Vec<_> = keys.iter().map(|k| self.fingerprint(k)).collect();
        let done = self
            .s
            .oidc_accept_keys(admin.token.expose(), &all, Some(&list(keys)));
        done.unwrap()
    }

    pub fn fingerprint(&self, key: &Signer) -> String {
        let shown = self.service().read_keys(&list(&[key])).unwrap();
        shown[0].fingerprint.clone()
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
