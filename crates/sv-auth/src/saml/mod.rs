//! SAML 2.0 service provider (SPEC section 6). The server never contacts the identity provider.
//!
//! Three layers, each of which must agree: [`guard`] allows one document shape only; samael verifies
//! the signatures and reads the values from the very bytes that were signed; [`rules`] checks the
//! values again and compares the identity with what the guard saw.
mod guard;
mod rules;

use crate::clock::Clock;
use crate::crypto::{Secret, hex, random_token, same, sha256_hex};
use crate::error::{AuthError, Refusal};
use crate::principal::Principal;
use crate::session::{SessionHandle, StepUpPurpose};
use crate::store::{Store, Table, decode, load, save_new};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use samael::{
    Binding, EntityDescriptor, ExpectedRequest, ServiceProvider, SignaturePolicy, SignedDuration,
    Timestamp, ToXmlDocument,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use sv_types::SamlSettings;

/// Clock difference that is accepted.
pub const SKEW_MS: i64 = 120_000;
/// Time a person has for the sign-in at the identity provider.
pub const REQUEST_TTL_MS: i64 = 10 * 60_000;
pub const CERT_WARNING_MS: i64 = 60 * 24 * 60 * 60_000;
const MAX_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_ISSUE_DELAY_SECS: i64 = 300;
/// Name of the cookie that ties a request to the browser that made it.
pub const BROWSER_COOKIE: &str = "__Host-sv-saml";
/// The identity provider must have asked the person after the request. This much is left for its clock;
/// a sign-in that was made so shortly before the request counts as a fresh one.
pub const STEP_UP_TOLERANCE_MS: i64 = 60_000;
pub const MAX_STEP_UP_TOLERANCE_MS: i64 = 120_000;
/// Starting needs no sign-in, so it is limited: open requests in total, starts per address and per
/// IPv6 network in one window. A whole office can come from one address.
const MAX_OPEN_REQUESTS: usize = 100_000;
/// Left free for step-ups, which are limited per session.
const STEP_UP_RESERVE: usize = 10_000;
const MAX_STARTS_PER_ADDRESS: u32 = 1_000;
const MAX_STARTS_PER_NETWORK: u32 = 5_000;
const MAX_STARTS_PER_SESSION: u32 = 30;
const MAX_ADDRESSES: usize = 100_000;

/// Why the browser was sent to the identity provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SamlPurpose {
    SignIn,
    /// Fresh sign-in for an open session. The browser does not send the session cookie with the answer,
    /// so the session is remembered here.
    StepUp {
        session: SessionHandle,
        purpose: StepUpPurpose,
    },
}

/// Measured times of an answer, for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SamlClock {
    /// Clock of the identity provider minus the one of this server. The way through the browser is part
    /// of it, so a good clock shows a little below zero.
    pub idp_ahead_ms: i64,
    /// Sign-in of the person minus the start of the request. Below zero: before the request.
    pub signed_in_after_ms: i64,
}

impl std::fmt::Display for SamlClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (ahead, after) = (self.idp_ahead_ms, self.signed_in_after_ms);
        write!(
            f,
            "identity provider {ahead} ms ahead, sign-in {after} ms after the request"
        )
    }
}

#[derive(Serialize, Deserialize)]
struct RequestState {
    request_id: String,
    purpose: SamlPurpose,
    started_at: i64,
    /// Hash of the value in [`BROWSER_COOKIE`].
    browser_hash: String,
}

/// Where to send the browser, and the cookie it has to bring back.
#[derive(Debug)]
pub struct SamlStart {
    /// Holds the RelayState.
    pub redirect_url: Secret,
    /// Value of [`BROWSER_COOKIE`].
    pub browser: Secret,
}

impl SamlStart {
    /// Value of the Set-Cookie header, to be sent with the redirect. SameSite=None, because the answer
    /// is a form post from the site of the identity provider.
    #[must_use]
    pub fn set_cookie(&self) -> Secret {
        Secret::new(format!(
            "{BROWSER_COOKIE}={}; Path=/; Max-Age={}; Secure; HttpOnly; SameSite=None",
            self.browser.expose(),
            REQUEST_TTL_MS / 1000
        ))
    }
}

/// A value that this server could have made. Anything else is replaced, not stored.
fn is_browser_value(text: &str) -> bool {
    text.len() == 43
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlSignIn {
    pub principal: Principal,
    pub purpose: SamlPurpose,
    /// objectGUID of the directory account from the configured claim.
    pub directory_guid: Option<uuid::Uuid>,
    /// The person gave their credentials for this request, not some time before.
    pub fresh: bool,
    pub clock: SamlClock,
    /// SHA-256 of the identity provider certificate that signed, for the audit.
    pub signer: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdpCertificate {
    pub fingerprint_sha256: String,
    pub not_before: i64,
    pub not_after: i64,
}

impl IdpCertificate {
    /// Ends within 60 days, or has ended.
    #[must_use]
    pub fn needs_warning(&self, now: i64) -> bool {
        self.not_after - now <= CERT_WARNING_MS
    }
}

pub struct SamlService {
    sp: ServiceProvider,
    sso_url: String,
    group_attribute: Option<String>,
    guid_claim: Option<String>,
    certificates: Vec<IdpCertificate>,
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
    step_up_tolerance_ms: i64,
    starts: Mutex<HashMap<StartKey, (i64, u32)>>,
}

/// What the starts are counted for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum StartKey {
    Address(IpAddr),
    /// IPv6 /64.
    Network(IpAddr),
    Session(String),
}

fn config_error(text: &str) -> AuthError {
    AuthError::Config(format!("SAML: {text}"))
}

fn timestamp(ms: i64) -> Result<Timestamp, AuthError> {
    Timestamp::from_millisecond(ms).map_err(|_| AuthError::Internal("clock"))
}

fn check_https(text: &str, what: &str) -> Result<(), AuthError> {
    match url::Url::parse(text) {
        Ok(u) if u.scheme() == "https" && u.has_host() => Ok(()),
        _ => Err(config_error(&format!("{what} must be an https address"))),
    }
}

impl SamlService {
    /// Checks the settings and the metadata file of the identity provider.
    pub fn new(
        settings: &SamlSettings,
        store: Arc<dyn Store>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, AuthError> {
        check_https(&settings.acs_url, "the answer address (ACS)")?;
        let metadata = EntityDescriptor::from_xml_with_max_bytes(
            settings.idp_metadata_xml.trim_start_matches('\u{feff}'),
            MAX_RESPONSE_BYTES,
        )
        .map_err(|_| config_error("the metadata file is not valid"))?;
        let now = timestamp(clock.now_ms())?;
        // The policy of the library already leaves SHA-1 and RSA keys under 2048 bits out.
        let policy = SignaturePolicy::default()
            .with_max_xml_bytes(MAX_RESPONSE_BYTES)
            .with_max_signatures(2);
        let build = |enforce_validity: bool| {
            ServiceProvider::builder(settings.entity_id.trim(), settings.acs_url.trim())
                .require_assertions_signed(true)
                .want_assertions_signed(true)
                .enforce_certificate_validity(enforce_validity)
                .max_clock_skew(SignedDuration::from_millis(SKEW_MS))
                .max_issue_delay(SignedDuration::from_secs(MAX_ISSUE_DELAY_SECS))
                .signature_policy(policy.clone())
                .build_with_idp(metadata.clone())
                .map_err(|_| config_error("entity id, address or certificates are not usable"))
        };
        let sp = build(true)?;
        let sso_url = sp
            .idp_sso_url(Binding::HttpRedirect)
            .ok_or_else(|| config_error("the metadata has no redirect sign-in address"))?
            .to_owned();
        check_https(&sso_url, "the sign-in address of the identity provider")?;
        let certificates = build(false)?
            .idp_signing_certs_at(now)
            .map_err(|_| config_error("the metadata has no usable certificate or has expired"))?
            .iter()
            .map(|c| IdpCertificate {
                fingerprint_sha256: hex(&c.fingerprint_sha256()),
                not_before: c.not_before().as_millisecond(),
                not_after: c.not_after().as_millisecond(),
            })
            .collect();
        // The issuer is the first part of every identity, and "|" ends it.
        let issuer = sp.idp_entity_id();
        if !rules::usable(issuer) || issuer.contains('|') {
            return Err(config_error("the entity id of the identity provider"));
        }
        let name = |s: &str| Some(s.trim().to_owned()).filter(|s| !s.is_empty());
        Ok(Self {
            sp,
            sso_url,
            group_attribute: name(&settings.group_attribute),
            guid_claim: name(&settings.object_guid_claim),
            certificates,
            store,
            clock,
            step_up_tolerance_ms: STEP_UP_TOLERANCE_MS,
            starts: Mutex::default(),
        })
    }

    /// Checks the setting for the tolerance, also before it is saved.
    pub fn check_step_up_tolerance(ms: i64) -> Result<i64, AuthError> {
        if (0..=MAX_STEP_UP_TOLERANCE_MS).contains(&ms) {
            Ok(ms)
        } else {
            Err(config_error("the clock tolerance is 0 to 120 seconds"))
        }
    }

    /// Other tolerance than [`STEP_UP_TOLERANCE_MS`] for the clock of the identity provider in a step-up.
    pub fn with_step_up_tolerance(mut self, ms: i64) -> Result<Self, AuthError> {
        self.step_up_tolerance_ms = Self::check_step_up_tolerance(ms)?;
        Ok(self)
    }

    /// Signing certificates of the identity provider, for the settings page and the warnings.
    #[must_use]
    pub fn certificates(&self) -> &[IdpCertificate] {
        &self.certificates
    }

    /// Metadata of this server, to be imported at the identity provider.
    pub fn metadata_xml(&self) -> Result<String, AuthError> {
        let now = timestamp(self.clock.now_ms())?;
        self.sp
            .metadata_at(now)
            .ok()
            .and_then(|m| m.to_xml_document().ok())
            .ok_or(AuthError::Internal("saml metadata"))
    }

    /// Counts one start for every key, or none of them.
    fn count_start(&self, keys: &[(StartKey, u32)], now: i64) -> Result<(), AuthError> {
        let mut starts = self.starts.lock().unwrap_or_else(PoisonError::into_inner);
        let running = |e: &(i64, u32)| e.0 + REQUEST_TTL_MS > now;
        for (key, limit) in keys {
            let entry = starts.get(key).filter(|e| running(e));
            if let Some((since, _)) = entry.filter(|e| e.1 >= *limit) {
                return Err(AuthError::Throttled {
                    retry_after_ms: (since + REQUEST_TTL_MS - now).unsigned_abs(),
                });
            }
        }
        if starts.len() + keys.len() > MAX_ADDRESSES {
            starts.retain(|_, e| running(e));
            // Sessions are few and belong to people who signed in: they are always let through.
            let open = keys.iter().all(|k| matches!(k.0, StartKey::Session(_)));
            if starts.len() + keys.len() > MAX_ADDRESSES && !open {
                return Err(AuthError::Overloaded);
            }
        }
        for (key, _) in keys {
            let entry = starts.entry(key.clone()).or_insert((now, 0));
            if !running(entry) {
                *entry = (now, 0);
            }
            entry.1 += 1;
        }
        Ok(())
    }

    /// `browser` is the value of [`BROWSER_COOKIE`] in the request, if there is one: a second tab must
    /// not make the first one useless. Send [`SamlStart::set_cookie`] with the redirect in any case.
    pub fn start(
        &self,
        purpose: SamlPurpose,
        ip: IpAddr,
        browser: Option<&str>,
    ) -> Result<SamlStart, AuthError> {
        let now = self.clock.now_ms();
        let ip = ip.to_canonical();
        let (keys, limit) = match &purpose {
            SamlPurpose::StepUp { session, .. } => (
                vec![(
                    StartKey::Session(session.key().to_owned()),
                    MAX_STARTS_PER_SESSION,
                )],
                MAX_OPEN_REQUESTS + STEP_UP_RESERVE,
            ),
            SamlPurpose::SignIn => {
                let mut keys = vec![(StartKey::Address(ip), MAX_STARTS_PER_ADDRESS)];
                if ip.is_ipv6() {
                    let net = crate::throttle::counted_address(ip);
                    keys.push((StartKey::Network(net), MAX_STARTS_PER_NETWORK));
                }
                (keys, MAX_OPEN_REQUESTS)
            }
        };
        self.count_start(&keys, now)?;
        if self.store.count(Table::SamlRequest)? >= limit {
            self.store.purge_expired(now)?;
            if self.store.count(Table::SamlRequest)? >= limit {
                return Err(AuthError::Overloaded);
            }
        }
        let browser = match browser.filter(|b| is_browser_value(b)) {
            Some(b) => Secret::from(b),
            None => random_token()?,
        };
        let internal = |_| AuthError::Internal("saml request");
        let mut request = self
            .sp
            .make_authn_request_at(&self.sso_url, timestamp(now)?)
            .map_err(internal)?;
        if matches!(purpose, SamlPurpose::StepUp { .. }) {
            request.force_authn = Some(true);
        }
        let relay_state = random_token()?;
        let state = RequestState {
            request_id: request.id.clone(),
            purpose,
            started_at: now,
            browser_hash: sha256_hex(browser.expose().as_bytes()),
        };
        let key = sha256_hex(relay_state.expose().as_bytes());
        let end = Some(now + REQUEST_TTL_MS);
        if !save_new(&*self.store, Table::SamlRequest, &key, &state, end, now)? {
            return Err(AuthError::Internal("relay state"));
        }
        let url = self
            .sp
            .redirect_authn_request(&request, relay_state.expose())
            .map_err(internal)?;
        Ok(SamlStart {
            redirect_url: Secret::new(url.to_string()),
            browser,
        })
    }

    /// Handles the form post to the ACS address. The request is used up first, so a second post with the
    /// same RelayState fails even when both arrive together.
    ///
    /// `browser` is the value of [`BROWSER_COOKIE`], empty if there was none. Without it a stranger could
    /// have another person's browser finish a sign-in that the stranger began. It is compared before
    /// anything is opened, and a wrong one leaves the request to its owner.
    pub fn finish(
        &self,
        saml_response: &str,
        relay_state: &str,
        browser: &str,
    ) -> Result<SamlSignIn, AuthError> {
        let now = self.clock.now_ms();
        let key = sha256_hex(relay_state.as_bytes());
        let asked: RequestState = load(&*self.store, Table::SamlRequest, &key, now)?
            .ok_or(Refusal::SamlRequestUnknown)?;
        let given = sha256_hex(browser.as_bytes());
        if !same(given.as_bytes(), asked.browser_hash.as_bytes()) {
            return Err(Refusal::SamlBrowserMismatch.into());
        }
        let state: RequestState = self
            .store
            .take(Table::SamlRequest, &key, now)?
            .map(|raw| decode(&raw))
            .transpose()?
            .ok_or(Refusal::SamlRequestUnknown)?;
        let xml = decode_response(saml_response)?;
        let outline = guard::outline(&xml)?;
        rules::check_outline(
            &outline,
            self.sp.acs_url(),
            self.sp.idp_entity_id(),
            &state.request_id,
        )?;
        let verified = self
            .sp
            .parse_xml_response_at(
                &xml,
                ExpectedRequest::One(&state.request_id),
                timestamp(now)?,
            )
            .map_err(|e| rules::refusal_of(&e))?;
        let expected = rules::Expected {
            entity_id: self.sp.entity_id(),
            acs_url: self.sp.acs_url(),
            idp_entity_id: self.sp.idp_entity_id(),
            request_id: &state.request_id,
            now,
        };
        rules::check_assertion(&verified, &outline, &expected)?;
        let clock = SamlClock {
            idp_ahead_ms: verified.issue_instant.as_millisecond() - now,
            signed_in_after_ms: verified.authn_instant().as_millisecond() - state.started_at,
        };
        let fresh = clock.signed_in_after_ms >= -self.step_up_tolerance_ms;
        if matches!(state.purpose, SamlPurpose::StepUp { .. }) && !fresh {
            // The identity provider ignored ForceAuthn and used an old sign-in, or its clock is behind.
            return Err(AuthError::StepUpTooOld { clock });
        }
        let directory_guid = rules::directory_guid(&verified, self.guid_claim.as_deref())?;
        let principal = rules::principal(
            &verified,
            self.sp.idp_entity_id(),
            self.group_attribute.as_deref(),
            directory_guid,
        )?;
        let mark = format!("{}\n{}", self.sp.idp_entity_id(), verified.assertion_id());
        let until = verified.replay_until().as_millisecond().max(now + SKEW_MS);
        let first = self.store.insert_new(
            Table::SamlAssertion,
            &sha256_hex(mark.as_bytes()),
            b"1",
            Some(until),
            now,
        )?;
        if !first {
            return Err(Refusal::SamlReplayed.into());
        }
        Ok(SamlSignIn {
            principal,
            directory_guid,
            fresh,
            clock,
            purpose: state.purpose,
            signer: hex(&verified.signing_cert().fingerprint_sha256()),
        })
    }
}

/// Base64 (line breaks allowed, as form posts have them) to text.
fn decode_response(text: &str) -> Result<String, AuthError> {
    if text.len() > MAX_RESPONSE_BYTES * 4 / 3 {
        return Err(Refusal::SamlMalformed.into());
    }
    let compact = Secret::new(text.split_ascii_whitespace().collect());
    let raw = STANDARD
        .decode(compact.expose())
        .map_err(|_| Refusal::SamlMalformed)?;
    String::from_utf8(raw).map_err(|_| Refusal::SamlMalformed.into())
}
