//! SAML 2.0 service provider (SPEC section 6). The server never contacts the identity provider.
//!
//! Three layers, each of which must agree: [`guard`] allows one document shape only; samael verifies
//! the signatures and reads the values from the very bytes that were signed; [`rules`] checks the
//! values again and compares the identity with what the guard saw.
mod guard;
mod rules;

use crate::clock::Clock;
use crate::crypto::{Secret, hex, random_token, sha256_hex};
use crate::error::{AuthError, Refusal};
use crate::principal::Principal;
use crate::session::SessionHandle;
use crate::store::{Store, Table, decode, save_new};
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
/// Open requests in total and per address in one window. Starting needs no sign-in, so it is limited.
const MAX_OPEN_REQUESTS: usize = 50_000;
const MAX_STARTS_PER_ADDRESS: u32 = 300;
const MAX_ADDRESSES: usize = 50_000;

/// Why the browser was sent to the identity provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SamlPurpose {
    SignIn,
    /// Fresh sign-in for an open session. The browser sends no cookie with the answer, so the session
    /// is remembered here.
    StepUp(SessionHandle),
}

#[derive(Serialize, Deserialize)]
struct RequestState {
    request_id: String,
    purpose: SamlPurpose,
    started_at: i64,
}

/// Where to send the browser.
#[derive(Debug)]
pub struct SamlStart {
    pub redirect_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlSignIn {
    pub principal: Principal,
    pub purpose: SamlPurpose,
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
    certificates: Vec<IdpCertificate>,
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
    starts: Mutex<HashMap<IpAddr, (i64, u32)>>,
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
        let group_attribute = settings.group_attribute.trim();
        Ok(Self {
            sp,
            sso_url,
            group_attribute: (!group_attribute.is_empty()).then(|| group_attribute.to_owned()),
            certificates,
            store,
            clock,
            starts: Mutex::default(),
        })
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

    fn count_start(&self, ip: IpAddr, now: i64) -> Result<(), AuthError> {
        let ip = crate::throttle::counted_address(ip);
        let mut starts = self.starts.lock().unwrap_or_else(PoisonError::into_inner);
        if starts.len() >= MAX_ADDRESSES && !starts.contains_key(&ip) {
            starts.retain(|_, (since, _)| *since + REQUEST_TTL_MS > now);
            if starts.len() >= MAX_ADDRESSES {
                return Err(AuthError::Overloaded);
            }
        }
        let entry = starts.entry(ip).or_insert((now, 0));
        if entry.0 + REQUEST_TTL_MS <= now {
            *entry = (now, 0);
        }
        if entry.1 >= MAX_STARTS_PER_ADDRESS {
            return Err(AuthError::Throttled {
                retry_after_ms: (entry.0 + REQUEST_TTL_MS - now).unsigned_abs(),
            });
        }
        entry.1 += 1;
        Ok(())
    }

    pub fn start(&self, purpose: SamlPurpose, ip: IpAddr) -> Result<SamlStart, AuthError> {
        let now = self.clock.now_ms();
        self.count_start(ip, now)?;
        if self.store.count(Table::SamlRequest)? >= MAX_OPEN_REQUESTS {
            self.store.purge_expired(now)?;
            if self.store.count(Table::SamlRequest)? >= MAX_OPEN_REQUESTS {
                return Err(AuthError::Overloaded);
            }
        }
        let internal = |_| AuthError::Internal("saml request");
        let mut request = self
            .sp
            .make_authn_request_at(&self.sso_url, timestamp(now)?)
            .map_err(internal)?;
        if matches!(purpose, SamlPurpose::StepUp(_)) {
            request.force_authn = Some(true);
        }
        let relay_state = random_token()?;
        let state = RequestState {
            request_id: request.id.clone(),
            purpose,
            started_at: now,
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
            redirect_url: url.to_string(),
        })
    }

    /// Handles the form post to the ACS address. The request is used up first, so a second post with the
    /// same RelayState fails even when both arrive together.
    pub fn finish(&self, saml_response: &str, relay_state: &str) -> Result<SamlSignIn, AuthError> {
        let now = self.clock.now_ms();
        let key = sha256_hex(relay_state.as_bytes());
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
        if matches!(state.purpose, SamlPurpose::StepUp(_))
            && verified.authn_instant().as_millisecond() < state.started_at - SKEW_MS
        {
            // The identity provider ignored ForceAuthn and used an old sign-in.
            return Err(Refusal::StepUpMismatch.into());
        }
        let principal = rules::principal(&verified, self.group_attribute.as_deref())?;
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
