//! Checks on the values of a verified assertion, and the person it names.
use super::SKEW_MS;
use super::guard::Outline;
use crate::error::Refusal;
use crate::principal::Principal;
use samael::{SpError, VerifiedAssertion};
use sv_types::AuthMethod;

const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const FORMAT_TRANSIENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";

const CLAIM_OBJECT_ID: &str = "http://schemas.microsoft.com/identity/claims/objectidentifier";
const CLAIM_DISPLAY: &str = "http://schemas.microsoft.com/identity/claims/displayname";
const CLAIM_NAME: &str = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name";
const CLAIM_GROUPS: &str = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups";
const CLAIM_ROLE: &str = "http://schemas.microsoft.com/ws/2008/06/identity/claims/role";
/// Entra sends these instead of the groups when a person has more than 150.
const OVERAGE: &[&str] = &["groups.link", "_claim_names", "_claim_sources", "hasgroups"];

pub(super) struct Expected<'a> {
    pub entity_id: &'a str,
    pub acs_url: &'a str,
    pub idp_entity_id: &'a str,
    pub request_id: &'a str,
    pub now: i64,
}

/// The envelope. It may be unsigned, so nothing from it is used; it only has to fit.
pub(super) fn check_outline(
    o: &Outline,
    acs_url: &str,
    idp_entity_id: &str,
    request_id: &str,
) -> Result<(), Refusal> {
    if o.status.as_deref() != Some(STATUS_SUCCESS) {
        return Err(Refusal::SamlStatus);
    }
    if o.destination.as_deref() != Some(acs_url) {
        return Err(Refusal::SamlDestination);
    }
    if o.in_response_to.as_deref() != Some(request_id) {
        return Err(Refusal::SamlInResponseTo);
    }
    if o.response_issuer.as_deref().map(str::trim) != Some(idp_entity_id) {
        return Err(Refusal::SamlIssuer);
    }
    Ok(())
}

/// Repeats the checks of the library on the signed values, so that one fault in it is not enough.
pub(super) fn check_assertion(
    v: &VerifiedAssertion,
    outline: &Outline,
    want: &Expected<'_>,
) -> Result<(), Refusal> {
    if !v.assertion_was_signed() || v.was_encrypted() {
        return Err(Refusal::SamlSignature);
    }
    // The element that was verified must be the element that the guard looked at.
    if v.assertion_id() != outline.assertion_id
        || v.subject_name_id() != Some(outline.name_id.as_str())
    {
        return Err(Refusal::SamlStructure);
    }
    if v.issuer.value.as_deref().map(str::trim) != Some(want.idp_entity_id) {
        return Err(Refusal::SamlIssuer);
    }
    let c = v.conditions.as_ref().ok_or(Refusal::SamlAudience)?;
    let named = |a: &Vec<String>| a.iter().any(|x| x.trim() == want.entity_id);
    if c.audience_restrictions.is_empty()
        || !c.audience_restrictions.iter().all(|r| named(&r.audiences))
    {
        return Err(Refusal::SamlAudience);
    }
    let (Some(from), Some(to)) = (c.not_before, c.not_on_or_after) else {
        return Err(Refusal::SamlExpired);
    };
    let data = v.subject_confirmation_data();
    let ends = [to, data.not_on_or_after.ok_or(Refusal::SamlExpired)?];
    if want.now < from.as_millisecond() - SKEW_MS {
        return Err(Refusal::SamlNotYetValid);
    }
    if ends
        .iter()
        .any(|t| want.now >= t.as_millisecond() + SKEW_MS)
    {
        return Err(Refusal::SamlExpired);
    }
    if data.recipient.as_deref() != Some(want.acs_url) {
        return Err(Refusal::SamlRecipient);
    }
    if data.in_response_to.as_deref() != Some(want.request_id) {
        return Err(Refusal::SamlInResponseTo);
    }
    Ok(())
}

/// The only value of a claim. Two values for one person would be a choice for the attacker.
fn one<'a>(v: &'a VerifiedAssertion, name: &str) -> Result<Option<&'a str>, Refusal> {
    let mut values = v.attribute_values(name);
    let first = values.next().map(str::trim).filter(|s| !s.is_empty());
    if values.next().is_some() {
        return Err(Refusal::SamlSubject);
    }
    Ok(first)
}

fn usable(text: &str) -> bool {
    (1..=512).contains(&text.len()) && !text.chars().any(|c| c.is_control() || c.is_whitespace())
}

pub(super) fn principal(
    v: &VerifiedAssertion,
    group_attribute: Option<&str>,
) -> Result<Principal, Refusal> {
    let overage = v.attributes().any(|a| {
        let last = a.name.rsplit('/').next().unwrap_or_default();
        OVERAGE.contains(&last)
    });
    if overage {
        return Err(Refusal::SamlGroupOverage);
    }
    let name_id = v.subject_name_id().unwrap_or_default();
    let subject = match one(v, CLAIM_OBJECT_ID)? {
        Some(oid) => oid,
        // A transient id changes with every sign-in: nobody could be found again.
        None if v.subject_name_id_format() == Some(FORMAT_TRANSIENT) => {
            return Err(Refusal::SamlSubject);
        }
        None => name_id,
    };
    let login = one(v, CLAIM_NAME)?.unwrap_or(name_id);
    if !usable(subject) || !usable(login) {
        return Err(Refusal::SamlSubject);
    }
    let login = login.to_lowercase();
    let display = one(v, CLAIM_DISPLAY)?.map_or_else(
        || login.clone(),
        |d| d.chars().filter(|c| !c.is_control()).take(256).collect(),
    );
    let mut groups: Vec<String> = [group_attribute.unwrap_or(CLAIM_GROUPS), CLAIM_ROLE]
        .iter()
        .flat_map(|n| v.attribute_values(n))
        .map(|g| g.trim().to_owned())
        .filter(|g| !g.is_empty())
        .collect();
    groups.sort();
    groups.dedup();
    Ok(Principal {
        id: format!("saml:{subject}"),
        method: AuthMethod::Saml,
        login,
        display,
        groups,
    })
}

/// Library error to audit reason. The text of the error holds input and is dropped.
pub(super) fn refusal_of(e: &SpError) -> Refusal {
    use SpError as E;
    match e {
        E::SignatureValidation(_)
        | E::AssertionNotSigned
        | E::MissingDecryptionKey
        | E::DecryptionFailed => Refusal::SamlSignature,
        E::MissingIdpSigningCertificates | E::MetadataExpired { .. } => Refusal::SamlIdpCertificate,
        E::DestinationValidationError { .. } => Refusal::SamlDestination,
        E::AssertionRecipientMismatch { .. } => Refusal::SamlRecipient,
        E::AssertionInResponseToInvalid { .. } | E::ResponseInResponseToInvalid { .. } => {
            Refusal::SamlInResponseTo
        }
        E::AssertionIssuerMismatch { .. }
        | E::ResponseIssuerMismatch { .. }
        | E::MissingResponseIssuer
        | E::InvalidIssuerFormat { .. }
        | E::InvalidIssuerQualifier => Refusal::SamlIssuer,
        E::AssertionMissingConditions
        | E::AssertionMissingAudienceRestriction
        | E::AssertionConditionAudienceRestrictionFailed { .. } => Refusal::SamlAudience,
        E::AssertionConditionNotYetValid { .. }
        | E::AssertionIssuedInFuture { .. }
        | E::ResponseIssuedInFuture { .. }
        | E::AssertionAuthnInstantInFuture { .. } => Refusal::SamlNotYetValid,
        E::AssertionExpired { .. }
        | E::ResponseExpired { .. }
        | E::AssertionConditionExpired { .. }
        | E::AssertionSubjectConfirmationExpired { .. }
        | E::AssertionSubjectConfirmationNotOnOrAfterMissing
        | E::AssertionSessionExpired { .. } => Refusal::SamlExpired,
        E::ResponseBadStatusCode { .. } | E::ResponseMissingStatus => Refusal::SamlStatus,
        E::ResponseContainsMultipleAssertions | E::ResponseMissingAssertion => {
            Refusal::SamlStructure
        }
        E::ParseSamlResponse(_) | E::ParseSamlAssertion(_) => Refusal::SamlMalformed,
        _ => Refusal::SamlOther,
    }
}
