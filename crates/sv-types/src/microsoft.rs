//! Microsoft sign-in with an app registration that exists already (docs/adr/0001-oidc-existing-app-registration.md).
//! Tenant id and client id are all that is asked for. There is no client secret, and no field for one.
use crate::*;

dto!(
    /// GET and PUT /settings/microsoft. Only one of SAML and this is active.
    pub struct MicrosoftSettings {
        enabled: bool,
        /// Shown on the button.
        label: String,
        tenant_id: String,
        client_id: String,
        /// Answered by the server, ignored in PUT: to be added in Entra as "Single-page application".
        #[serde(default)]
        redirect_uri: String,
        /// The vault fetches the signing keys itself, directly or through the proxy. Off: administrators' browsers report them.
        #[serde(default)]
        fetch_keys: bool,
    }
);
secret_dto!(
    /// POST /auth/microsoft/redeem with the `state` from the address: what the page /signin/microsoft needs to redeem the code at
    /// Microsoft. Only for the browser that started.
    pub struct MicrosoftRedeemRequest {
        state: String,
    }
);
shown!(MicrosoftRedeemRequest);
secret_dto!(
    pub struct MicrosoftRedeem {
        token_url: String,
        client_id: String,
        redirect_uri: String,
        code_verifier: String,
    }
);
shown!(MicrosoftRedeem, token_url, client_id);
secret_dto!(
    /// POST /auth/microsoft/finish. The page sends the ID token only, no other token.
    pub struct MicrosoftFinish {
        state: String,
        id_token: String,
    }
);
shown!(MicrosoftFinish);
secret_dto!(
    /// Exactly one of the two is set.
    pub struct MicrosoftSignIn {
        me: Option<Me>,
        /// First Microsoft sign-in of this person: the directory password is asked for once.
        link_ticket: Option<String>,
        /// Page of the vault to go to.
        return_to: String,
    }
);
shown!(MicrosoftSignIn, return_to);
secret_dto!(
    /// POST /auth/microsoft/link: proves the directory account. Answers `MicrosoftSignIn`.
    pub struct MicrosoftLinkRequest {
        ticket: String,
        username: String,
        password: String,
    }
);
shown!(MicrosoftLinkRequest);

dto!(
    /// A signing key as Microsoft publishes it. Public.
    pub struct MicrosoftKey {
        kid: String,
        /// base64url, as in the key list.
        n: String,
        e: String,
    }
);
dto!(
    /// POST /auth/microsoft/keys: the whole list that the browser of an administrator read.
    pub struct MicrosoftKeyReport {
        keys: Vec<MicrosoftKey>,
    }
);
tags!(MicrosoftKeyState {
    /// Not trusted: waits for a second administrator or a confirmation.
    Reported,
    Accepted,
    /// Accepted, and Microsoft no longer lists it.
    Leaving
});
dto!(
    /// GET /auth/microsoft/keys
    pub struct MicrosoftKeyInfo {
        kid: String,
        /// SHA-256 of the key as hex, to compare on the screen.
        fingerprint: String,
        state: MicrosoftKeyState,
        reported_by: Vec<String>,
        first_seen: TimeMs,
        last_seen: TimeMs,
        accepted_at: Option<TimeMs>,
        accepted_by: Vec<String>,
    }
);
dto!(
    /// POST /auth/microsoft/keys/{kid}, with step-up. `accept` false removes the key at once.
    pub struct MicrosoftKeyDecision {
        /// The one that was on the screen: a key that changed in between is not accepted.
        fingerprint: String,
        accept: bool,
    }
);
