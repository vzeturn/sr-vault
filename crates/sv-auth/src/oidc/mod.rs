//! Microsoft sign-in with an existing app registration (ADR 0001): OpenID Connect, code flow with PKCE,
//! redeemed by the browser. The server never contacts Microsoft and asks for no client secret.
//!
//! The way: [`OidcService::start`] sends the browser to Microsoft; the page [`CALLBACK_PATH`] asks for the
//! verifier with [`OidcService::exchange`], redeems the code at Microsoft and posts the ID token, which
//! [`OidcService::finish`] checks. The sign-in flow around it is in [`crate::signin`].
mod keys;
mod names;
mod problem;
mod requests;
mod token;

use crate::alert::{Alert, AlertSink};
use crate::clock::Clock;
use crate::crypto::{Secret, random_token, same, sha256, sha256_hex, stored};
use crate::error::{AuthError, Refusal};
use crate::person::oidc_identity;
use crate::principal::{MicrosoftSignIn, Principal, login_of};
use crate::redirect::{REQUEST_TTL_MS, Starts, browser_value};
use crate::signin::Evidence;
use crate::store::{Store, Table, decode, load, save_new};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use keys::{Judged, KeyStore};
use names::Suffixes;
use requests::Requests;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use sv_types::AuthMethod;
use token::{Expected, Token};
use uuid::Uuid;

pub use keys::{KeyChanges, KeyState, REPORT_TTL_MS, SigningKey};
pub(crate) use keys::{Reporter, Standing};
pub use problem::explain;
pub use requests::{LINK_REQUEST_TTL_MS, LinkRequest};
pub use token::SKEW_MS;
pub(crate) use token::{Header, split};

/// Name of the cookie that ties a request to the browser that made it.
pub const BROWSER_COOKIE: &str = "__Host-sv-oidc";
/// Page of the vault that Microsoft sends the browser back to.
pub const CALLBACK_PATH: &str = "/signin/microsoft";
/// Only this address may be opened by the page [`CALLBACK_PATH`] (CSP connect-src).
pub const MICROSOFT: &str = "https://login.microsoftonline.com";
const MAX_RETURN_PATH: usize = 512;
/// Anybody can cause this alert, so it comes seldom for each key id, and for many ids at once.
const UNKNOWN_KEY_ALERT_MS: i64 = 10 * 60_000;
const MAX_UNKNOWN_KEYS: usize = 50;

/// What an administrator enters. There is no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcSettings {
    /// False: nobody can sign in this way, but the signing keys can be prepared.
    pub enabled: bool,
    /// GUID of the tenant. Names such as "common" are refused.
    pub tenant_id: String,
    /// GUID of the app registration.
    pub client_id: String,
    /// `https://VAULT/signin/microsoft`, as entered in the app registration.
    pub redirect_uri: String,
    /// Pairs of endings of names that count as equal when a Microsoft account is linked, for companies
    /// that write "ann@corp.example" in the directory and "ann@example.com" at Microsoft.
    #[serde(default)]
    pub equal_suffixes: Vec<[String; 2]>,
}

/// Which Microsoft account signs in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AccountChoice {
    /// Whoever is signed in at Microsoft already comes in without a question.
    #[default]
    SignedIn,
    /// "Use another account": Microsoft shows the list of accounts.
    Ask,
}

/// The policy of the server says who is an administrator and who is an owner, which are two ranks. Asked for
/// everything that touches the keys.
pub trait Administrators: Send + Sync {
    /// True for an owner as well.
    fn is_administrator(&self, who: &Principal) -> bool;
    /// Whoever brings a key in can sign in as anybody, also as an owner. So only an owner may do it.
    fn is_owner(&self, who: &Principal) -> bool;
}

/// Value of the Set-Cookie header. Lax is enough: the page of the vault makes every request that needs the
/// cookie.
pub(crate) fn set_cookie(browser: &str) -> Secret {
    Secret::new(format!(
        "{BROWSER_COOKIE}={browser}; Path=/; Max-Age={}; Secure; HttpOnly; SameSite=Lax",
        REQUEST_TTL_MS / 1000
    ))
}

pub(crate) fn hash_of_browser(browser: &str) -> String {
    sha256_hex(browser.as_bytes())
}

/// Where to send the browser, and the cookie it has to bring back.
#[derive(Debug)]
pub struct OidcStart {
    /// Holds state and nonce.
    pub redirect_url: Secret,
    /// Value of [`BROWSER_COOKIE`].
    pub browser: Secret,
}

impl OidcStart {
    /// Value of the Set-Cookie header, to be sent with the redirect.
    #[must_use]
    pub fn set_cookie(&self) -> Secret {
        set_cookie(self.browser.expose())
    }
}

/// What the page needs to redeem the code: a form post to `token_url` with grant_type
/// authorization_code, client_id, redirect_uri, code and code_verifier.
#[derive(Debug)]
pub struct OidcExchange {
    pub token_url: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_verifier: Secret,
}

/// A token that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcSignIn {
    /// Identity of the Microsoft account, without groups.
    pub principal: Principal,
    pub return_path: String,
    /// What the token says about the second factor.
    pub evidence: Evidence,
}

#[derive(Serialize, Deserialize)]
struct Request {
    nonce_hash: String,
    #[serde(with = "stored")]
    verifier: Secret,
    /// Hash of the value in [`BROWSER_COOKIE`].
    browser_hash: String,
    started_at: i64,
    return_path: String,
}

pub struct OidcService {
    enabled: bool,
    tenant: Uuid,
    client: Uuid,
    redirect_uri: String,
    suffixes: Suffixes,
    keys: KeyStore,
    /// Links that wait for an administrator.
    pub(crate) requests: Requests,
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
    administrators: Arc<dyn Administrators>,
    alerts: Arc<dyn AlertSink>,
    starts: Starts,
    /// Key ids that were told, and when. The empty id stands for "too many".
    unknown_keys_told: Mutex<HashMap<String, i64>>,
}

fn issuer(tenant: &Uuid) -> String {
    format!("{MICROSOFT}/{tenant}/v2.0")
}

fn config_error(text: &str) -> AuthError {
    AuthError::Config(format!("Microsoft sign-in: {text}"))
}

fn guid(text: &str, what: &str) -> Result<Uuid, AuthError> {
    Uuid::try_parse(text.trim())
        .ok()
        .filter(|g| !g.is_nil() && !g.is_max())
        .ok_or_else(|| config_error(&format!("the {what} must be a GUID")))
}

/// A path on this server, or "/". The browser goes there after the sign-in.
fn return_path(asked: Option<&str>) -> String {
    let good = |p: &&str| {
        p.len() <= MAX_RETURN_PATH
            && p.starts_with('/')
            && p.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
            // "//host" is another server, and "/.//host" becomes that when a browser tidies it up.
            && !p.contains("//")
            && !p.contains("/.")
    };
    asked.filter(good).unwrap_or("/").to_owned()
}

impl OidcService {
    pub fn new(
        settings: &OidcSettings,
        store: Arc<dyn Store>,
        clock: Arc<dyn Clock>,
        administrators: Arc<dyn Administrators>,
        alerts: Arc<dyn AlertSink>,
    ) -> Result<Self, AuthError> {
        let tenant = guid(&settings.tenant_id, "tenant id")?;
        let client = guid(&settings.client_id, "client id")?;
        let redirect_uri = settings.redirect_uri.trim();
        let plain = url::Url::parse(redirect_uri).is_ok_and(|u| {
            u.scheme() == "https"
                && u.host_str().is_some()
                && u.username().is_empty()
                && u.password().is_none()
                && u.path() == CALLBACK_PATH
                && u.query().is_none()
                && u.fragment().is_none()
                // Microsoft compares the text, so it must be written the usual way.
                && u.as_str() == redirect_uri
        });
        if !plain {
            return Err(config_error(
                "the redirect address must be https://VAULT/signin/microsoft",
            ));
        }
        Ok(Self {
            enabled: settings.enabled,
            tenant,
            client,
            redirect_uri: redirect_uri.to_owned(),
            suffixes: Suffixes::new(&settings.equal_suffixes)?,
            keys: KeyStore::new(store.clone(), clock.clone(), format!("{tenant}|{client}")),
            requests: Requests::new(store.clone(), clock.clone()),
            store,
            clock,
            administrators,
            alerts,
            starts: Starts::new(Table::OidcRequest),
            unknown_keys_told: Mutex::default(),
        })
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Where the browser of an administrator reads the signing keys, those of the application included.
    #[must_use]
    pub fn keys_url(&self) -> String {
        let (tenant, client) = (&self.tenant, &self.client);
        format!("{MICROSOFT}/{tenant}/discovery/v2.0/keys?appid={client}")
    }

    /// `browser` is the value of [`BROWSER_COOKIE`] in the request, if there is one. Send
    /// [`OidcStart::set_cookie`] with the redirect in any case. A `path` that could lead to another server
    /// is replaced by "/".
    pub fn start(
        &self,
        ip: IpAddr,
        browser: Option<&str>,
        path: Option<&str>,
        account: AccountChoice,
    ) -> Result<OidcStart, AuthError> {
        let now = self.clock.now_ms();
        self.starts.sign_in(&*self.store, ip, now)?;
        let browser = browser_value(browser)?;
        let (state, nonce, verifier) = (random_token()?, random_token()?, random_token()?);
        let challenge = URL_SAFE_NO_PAD.encode(sha256(verifier.expose().as_bytes()));
        let request = Request {
            nonce_hash: sha256_hex(nonce.expose().as_bytes()),
            verifier,
            browser_hash: hash_of_browser(browser.expose()),
            started_at: now,
            return_path: return_path(path),
        };
        let key = sha256_hex(state.expose().as_bytes());
        let end = Some(now + REQUEST_TTL_MS);
        if !save_new(&*self.store, Table::OidcRequest, &key, &request, end, now)? {
            return Err(AuthError::Internal("oidc state"));
        }
        let mut url = url::Url::parse(&format!(
            "{MICROSOFT}/{}/oauth2/v2.0/authorize",
            self.tenant
        ))
        .map_err(|_| AuthError::Internal("oidc address"))?;
        url.query_pairs_mut()
            .append_pair("client_id", &self.client.to_string())
            .append_pair("response_type", "code")
            .append_pair("redirect_uri", &self.redirect_uri)
            // The part behind "#" reaches the page only, no log of a server.
            .append_pair("response_mode", "fragment")
            .append_pair("scope", "openid profile")
            .append_pair("state", state.expose())
            .append_pair("nonce", nonce.expose())
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        if account == AccountChoice::Ask {
            url.query_pairs_mut()
                .append_pair("prompt", "select_account");
        }
        Ok(OidcStart {
            redirect_url: Secret::new(url.into()),
            browser,
        })
    }

    /// The open request behind a state, if this browser made it.
    fn request(
        &self,
        state: &str,
        browser: &str,
        now: i64,
    ) -> Result<(String, Request), AuthError> {
        let key = sha256_hex(state.as_bytes());
        let request: Request = load(&*self.store, Table::OidcRequest, &key, now)?
            .ok_or(Refusal::OidcRequestUnknown)?;
        let given = hash_of_browser(browser);
        if !same(given.as_bytes(), request.browser_hash.as_bytes()) {
            return Err(Refusal::OidcBrowserMismatch.into());
        }
        Ok((key, request))
    }

    /// Uses the request up. A wrong browser leaves it to its owner; of two callers one gets it.
    fn take(&self, state: &str, browser: &str, now: i64) -> Result<Request, AuthError> {
        let (key, _) = self.request(state, browser, now)?;
        let raw = self.store.take(Table::OidcRequest, &key, now)?;
        let raw = raw.ok_or(Refusal::OidcRequestUnknown)?;
        Ok(decode(&raw)?)
    }

    /// For the page that got the code. `browser`: value of the cookie, or empty.
    pub fn exchange(&self, state: &str, browser: &str) -> Result<OidcExchange, AuthError> {
        let (_, request) = self.request(state, browser, self.clock.now_ms())?;
        Ok(OidcExchange {
            token_url: format!("{MICROSOFT}/{}/oauth2/v2.0/token", self.tenant),
            client_id: self.client.to_string(),
            redirect_uri: self.redirect_uri.clone(),
            code_verifier: request.verifier,
        })
    }

    /// Microsoft answered with an error, at the page or when the code was redeemed. Ends the request. The
    /// texts of Microsoft go no further; show [`explain`].
    pub fn failed(&self, state: &str, browser: &str, error: &str, description: &str) -> AuthError {
        match self.take(state, browser, self.clock.now_ms()) {
            Ok(_) => problem::read(error, description).into(),
            Err(e) => e,
        }
    }

    /// Checks an ID token. The request is used up first, so a second post with the same state fails even
    /// when both arrive together.
    pub fn finish(
        &self,
        state: &str,
        id_token: &str,
        browser: &str,
    ) -> Result<OidcSignIn, AuthError> {
        let now = self.clock.now_ms();
        let request = self.take(state, browser, now)?;
        let token = Token::read(id_token)?;
        let keys = self.keys.accepted(&token.kid)?;
        if keys.is_empty() {
            self.tell_unknown_key(&token.kid, now);
            return Err(Refusal::OidcKeyUnknown.into());
        }
        let key = keys
            .iter()
            .find(|k| k.verifies(token.signed.as_bytes(), &token.signature))
            .ok_or(Refusal::OidcSignature)?;
        let claims = token.claims()?;
        let object_id = claims.check(&Expected {
            tenant: &self.tenant,
            client: &self.client,
            started_at: request.started_at,
            now,
        })?;
        let nonce = claims.nonce.as_deref().ok_or(Refusal::OidcNonce)?;
        let nonce_hash = sha256_hex(nonce.as_bytes());
        if !same(nonce_hash.as_bytes(), request.nonce_hash.as_bytes()) {
            return Err(Refusal::OidcNonce.into());
        }
        let shown = |t: &str| -> String {
            let clean = t.chars().filter(|c| !c.is_control());
            clean.take(256).collect()
        };
        let name = claims.preferred_username.as_deref().and_then(login_of);
        let login = name.clone().unwrap_or_else(|| object_id.to_string());
        let display = claims.name.as_deref().map(shown);
        let display = display.filter(|d| !d.trim().is_empty());
        let mut principal = Principal::new(
            oidc_identity(&self.tenant, &object_id),
            AuthMethod::Saml,
            login.clone(),
            display.unwrap_or(login),
            Vec::new(),
        );
        principal.microsoft = Some(MicrosoftSignIn {
            key: key.fingerprint(),
            registration: self.registration(),
            name,
            app_roles: claims.app_roles()?,
        });
        Ok(OidcSignIn {
            principal,
            evidence: claims.evidence(),
            return_path: request.return_path,
        })
    }

    /// Each id is told by itself: made-up ones must not hide the new key of Microsoft.
    fn tell_unknown_key(&self, kid: &str, now: i64) {
        let mut told = self
            .unknown_keys_told
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        told.retain(|_, at| *at + UNKNOWN_KEY_ALERT_MS > now);
        if told.contains_key(kid) {
            return;
        }
        let alert = if told.len() < MAX_UNKNOWN_KEYS {
            told.insert(kid.to_owned(), now);
            Alert::SigningKeyUnknown {
                kid: kid.to_owned(),
            }
        } else if told.insert(String::new(), now).is_none() {
            Alert::SigningKeysUnknown
        } else {
            return;
        };
        drop(told);
        self.alerts.raise(alert);
    }

    fn registration(&self) -> String {
        format!("{}|{}", self.tenant, self.client)
    }

    /// May a sign-in through Microsoft of a while ago still count? Not if this way is switched off, belongs
    /// to another app registration, or rests on a key that is gone.
    pub(crate) fn backs(&self, sign_in: &MicrosoftSignIn) -> Result<bool, AuthError> {
        Ok(self.enabled
            && sign_in.registration == self.registration()
            && self.keys.is_accepted(&sign_in.key)?)
    }

    /// Is the name at Microsoft the principal name or the mail address of the directory account? False if
    /// there is no name.
    pub(crate) fn names_agree(&self, microsoft: &Principal, account: &Principal) -> bool {
        let name = microsoft.microsoft.as_ref().and_then(|m| m.name.as_deref());
        name.is_some_and(|name| {
            let own = [Some(account.login.as_str()), account.mail.as_deref()];
            own.into_iter()
                .flatten()
                .any(|own| self.suffixes.same_name(name, own))
        })
    }

    // ----- Signing keys. The sign-in flow checks the session; the role is checked here.

    pub(crate) fn administrator(&self, who: &Principal) -> Result<(), AuthError> {
        if self.administrators.is_administrator(who) {
            Ok(())
        } else {
            Err(Refusal::NotAdministrator.into())
        }
    }

    pub(crate) fn owner(&self, who: &Principal) -> Result<(), AuthError> {
        self.administrator(who)?;
        if self.administrators.is_owner(who) {
            Ok(())
        } else {
            Err(Refusal::NotOwner.into())
        }
    }

    pub(crate) fn is_accepted(&self, fingerprint: &str) -> Result<bool, AuthError> {
        self.keys.is_accepted(fingerprint)
    }

    /// Every key that is known here, in any state.
    pub(crate) fn keys(&self, who: &Principal) -> Result<Vec<SigningKey>, AuthError> {
        self.administrator(who)?;
        self.keys.list()
    }

    /// The usable keys of a key list, to be shown before an administrator confirms them.
    pub(crate) fn read_keys(
        &self,
        who: &Principal,
        list: &str,
    ) -> Result<Vec<SigningKey>, AuthError> {
        self.administrator(who)?;
        let known = self.keys.list()?;
        let now = self.clock.now_ms();
        let keys = keys::read_list(list, &self.tenant)?.into_iter().map(|k| {
            let fingerprint = k.fingerprint();
            let old = known.iter().find(|o| o.fingerprint == fingerprint);
            old.cloned().unwrap_or(SigningKey {
                kid: k.kid,
                fingerprint,
                state: KeyState::Reported,
                since: now,
                by: Vec::new(),
                reported_by: Vec::new(),
            })
        });
        Ok(keys.collect())
    }

    /// Everybody whose report of a key is open.
    pub(crate) fn reporters(&self) -> Result<Vec<Reporter>, AuthError> {
        self.keys.reporters()
    }

    /// An error while the record of the signing keys is damaged or gone.
    pub(crate) fn keys_are_whole(&self) -> Result<(), AuthError> {
        self.keys.is_whole()
    }

    /// Whether a person of this source ("oidc:TENANT") can come in now: the tenant is the one of the settings, and
    /// there is a key to check the answer with.
    pub(crate) fn takes(&self, source: &str) -> Result<bool, AuthError> {
        Ok(self.enabled
            && source.strip_prefix("oidc:") == Some(self.tenant.to_string().as_str())
            && self.keys.has_accepted()?)
    }

    /// Drops the open reports and the waiting links that rest on an identity, a person or a signing key.
    pub(crate) fn forget(&self, key: &str) -> Result<(), AuthError> {
        self.keys.forget(key)?;
        self.requests.forget(key)
    }

    /// `judged`: what every reporter is at this moment, `who` included. None: somebody is missing there.
    pub(crate) fn report(
        &self,
        who: &Reporter,
        list: &str,
        judged: &[(Reporter, Standing)],
        two: &dyn Fn(&str, &str) -> Result<bool, AuthError>,
        alive: &dyn Fn() -> Result<(), AuthError>,
    ) -> Result<Option<KeyChanges>, AuthError> {
        let listed = keys::read_list(list, &self.tenant)?;
        let judged = Judged {
            all: judged,
            two,
            alive,
        };
        let Some(changes) = self.keys.report(who, &listed, &judged)? else {
            return Ok(None);
        };
        for k in &changes.reported {
            self.alerts.raise(Alert::SigningKeyReported {
                kid: k.kid.clone(),
                fingerprint: k.fingerprint.clone(),
                by: who.by.clone(),
            });
        }
        self.tell_accepted(&changes.accepted);
        self.tell_removed(&changes.removed);
        Ok(Some(changes))
    }

    pub(crate) fn accept(
        &self,
        who: &Principal,
        fingerprints: &[String],
        list: Option<&str>,
    ) -> Result<Vec<SigningKey>, AuthError> {
        self.owner(who)?;
        let listed = match list {
            Some(text) => keys::read_list(text, &self.tenant)?,
            None => Vec::new(),
        };
        let accepted = self.keys.accept(&who.id, fingerprints, &listed)?;
        self.tell_accepted(&accepted);
        Ok(accepted)
    }

    pub(crate) fn remove(&self, who: &Principal, fingerprint: &str) -> Result<bool, AuthError> {
        self.administrator(who)?;
        let removed = self.keys.remove(&who.id, fingerprint)?;
        self.tell_removed(removed.as_slice());
        Ok(removed.is_some())
    }

    fn tell_accepted(&self, keys: &[SigningKey]) {
        for k in keys {
            self.alerts.raise(Alert::SigningKeyAccepted {
                kid: k.kid.clone(),
                fingerprint: k.fingerprint.clone(),
                by: k.by.clone(),
            });
        }
    }

    fn tell_removed(&self, keys: &[SigningKey]) {
        for k in keys {
            self.alerts.raise(Alert::SigningKeyRemoved {
                kid: k.kid.clone(),
                fingerprint: k.fingerprint.clone(),
                by: k.by.clone(),
            });
        }
    }
}
