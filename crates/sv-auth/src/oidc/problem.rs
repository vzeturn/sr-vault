//! What Microsoft says instead of a code or a token, in our own words.
use crate::error::Refusal;

/// Number after "AADSTS" in the description.
fn number_in(description: &str) -> Option<u32> {
    let rest = description.split_once("AADSTS")?.1;
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

/// `error` and `description` come from the address of the page, so anybody can have written them. They
/// choose one of our texts and are never shown or logged.
pub(super) fn read(error: &str, description: &str) -> Refusal {
    match (number_in(description), error) {
        (Some(65_004), _) => Refusal::OidcDeclined,
        (Some(65_001 | 90_094 | 90_095), _) | (_, "consent_required") => {
            Refusal::OidcConsentMissing
        }
        (Some(50_105), _) => Refusal::OidcNotAssigned,
        // Wrong address; address of the type "web": Microsoft then wants a secret or refuses browsers.
        (Some(50_011 | 9_002_326 | 7_000_218), _) => Refusal::OidcRedirectAddress,
        (Some(700_016 | 90_002), _) | (_, "unauthorized_client") => Refusal::OidcApplicationUnknown,
        (None, "access_denied") => Refusal::OidcDeclined,
        _ => Refusal::OidcOther,
    }
}

/// English text for the page, for the refusals that a person can do something about.
#[must_use]
pub fn explain(refusal: Refusal) -> Option<&'static str> {
    Some(match refusal {
        Refusal::OidcConsentMissing => {
            "Nobody has allowed this app registration to read your name yet. Ask the administrator of \
             Microsoft Entra to give consent for the permissions openid and profile."
        }
        Refusal::OidcNotAssigned => {
            "Your account is not assigned to this app registration. Ask the administrator of Microsoft \
             Entra to assign you, or sign in with your directory account."
        }
        Refusal::OidcDeclined => "The sign-in at Microsoft was cancelled.",
        Refusal::OidcRedirectAddress => {
            "The address of this vault is not registered with the type Single-page application. Ask the \
             administrator of Microsoft Entra to add it to the app registration."
        }
        Refusal::OidcApplicationUnknown => {
            "Microsoft does not know this app registration. An administrator of the vault has to check \
             the tenant id and the client id."
        }
        Refusal::OidcKeyUnknown => {
            "Microsoft signed with a key that this vault has not accepted yet. Sign in with your \
             directory account; the administrators have been told."
        }
        Refusal::OidcOther => {
            "Microsoft did not complete the sign-in. Try again, or sign in with your directory account."
        }
        _ => return None,
    })
}
