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
dto!(
    /// GET /settings/microsoft: the settings, and what is still missing before they can be switched on.
    pub struct MicrosoftStatus {
        #[serde(flatten)]
        settings: MicrosoftSettings,
        /// The test sign-in passed for exactly these ids and this address, and counts until then for switching on.
        test_valid_until: Option<TimeMs>,
        /// Microsoft is on, and the vault has another address since: this one is to be registered and tested. Until then
        /// people go on with the one in the settings.
        #[serde(default)]
        next_redirect_uri: Option<String>,
        /// An emergency account with a second factor has signed in: the way back when Microsoft does not work.
        way_back: bool,
    }
);
secret_dto!(
    /// Answer of POST /settings/microsoft/test/start: the page goes to this address.
    pub struct MicrosoftStart {
        url: String,
    }
);
shown!(MicrosoftStart);
dto!(
    /// Answer of POST /settings/microsoft/test/finish. Nobody was signed in and nothing was linked.
    pub struct MicrosoftTestResult {
        ok: bool,
        message: String,
        /// Why it did not work, for a page with texts of its own: the same code as in the audit.
        #[serde(default)]
        code: Option<String>,
        /// Name of the Microsoft account that came back.
        account: Option<String>,
    }
);
secret_dto!(
    /// POST /auth/microsoft/finish and /settings/microsoft/test/finish. The page sends the ID token only, no other token,
    /// or the error that Microsoft gave.
    pub struct MicrosoftFinish {
        state: String,
        #[serde(default)]
        id_token: String,
        /// The parameter `error` of the address, or of the answer of the token address.
        #[serde(default)]
        error: Option<String>,
        #[serde(default)]
        error_description: Option<String>,
    }
);
shown!(MicrosoftFinish);
secret_dto!(
    /// Exactly one of `me`, `link_ticket` and `factor` is set.
    pub struct MicrosoftSignIn {
        me: Option<Me>,
        /// First Microsoft sign-in of this person: the directory password is asked for once.
        link_ticket: Option<String>,
        /// Page of the vault to go to.
        return_to: String,
        /// With `link_ticket`: name of the Microsoft account, to be shown with "use another account".
        #[serde(default)]
        microsoft_name: Option<String>,
        /// The vault asks for the code of its own app first, as after a password.
        #[serde(default)]
        factor: Option<NextFactor>,
    }
);
shown!(MicrosoftSignIn, return_to);
secret_dto!(
    /// POST /auth/microsoft/link: proves the directory account. Answers `MicrosoftLinkFactor`.
    pub struct MicrosoftLinkRequest {
        ticket: String,
        username: String,
        password: String,
    }
);
shown!(MicrosoftLinkRequest);
secret_dto!(
    /// Answer of POST /auth/microsoft/link. Show both names before the code is typed. The ticket goes to /auth/totp, or
    /// to /auth/totp/enrol when `enrolled` is false, as after a password.
    pub struct MicrosoftLinkFactor {
        ticket: String,
        enrolled: bool,
        /// Name of the Microsoft account.
        microsoft: String,
        /// Login of the directory account.
        directory: String,
        /// The names differ: after the code an administrator has to confirm.
        needs_administrator: bool,
    }
);
shown!(MicrosoftLinkFactor, enrolled, needs_administrator);
dto!(
    /// What became of a link after the code.
    pub struct MicrosoftLink {
        /// False: waits for an administrator.
        made: bool,
        waits_until: Option<TimeMs>,
    }
);
secret_dto!(
    /// Answer of /auth/totp: `Me`, and with a link what became of it.
    pub struct SignedIn {
        #[serde(flatten)]
        me: Me,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        link: Option<MicrosoftLink>,
    }
);
shown!(SignedIn, me, link);
dto!(
    /// GET /auth/microsoft/links: a link that waits, because the names differ.
    pub struct MicrosoftLinkInfo {
        /// Identity of the Microsoft account.
        microsoft: String,
        microsoft_name: Option<String>,
        microsoft_display: String,
        /// Identity of the directory account.
        account: String,
        account_login: String,
        account_mail: Option<String>,
        account_display: String,
        requested_at: TimeMs,
        ends_at: TimeMs,
    }
);
secret_dto!(
    /// POST /auth/microsoft/links, with step-up. Accepting needs a code of the administrator's app in this call.
    pub struct MicrosoftLinkDecision {
        microsoft: String,
        account: String,
        accept: bool,
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        next_code: Option<String>,
    }
);
shown!(MicrosoftLinkDecision, microsoft, account, accept);

dto!(
    /// A signing key as Microsoft publishes it. Public. The server also takes the whole entry of Microsoft, and then leaves
    /// out keys of another tenant, cloud or kind: hand it on unchanged.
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
    /// Not trusted: waits for a second report, one of the two from an owner, or for an owner who accepts it.
    Reported,
    Accepted,
    /// Accepted, and Microsoft no longer lists it.
    Leaving,
    /// Taken away by an administrator. Reports do not bring it back; accepting it does.
    Removed
});
dto!(
    /// GET /auth/microsoft/keys
    pub struct MicrosoftKeyInfo {
        kid: String,
        /// SHA-256 of the key as hex, to compare on the screen.
        fingerprint: String,
        state: MicrosoftKeyState,
        /// Who saw it, and for `Leaving` who did not see it any more.
        reported_by: Vec<String>,
        /// Two administrators reported it and it is still not trusted: an owner has to accept it.
        #[serde(default)]
        needs_owner: bool,
        /// Since when the key is in this state. Both hold the same time.
        first_seen: TimeMs,
        last_seen: TimeMs,
        accepted_at: Option<TimeMs>,
        accepted_by: Vec<String>,
    }
);
secret_dto!(
    /// POST /auth/microsoft/keys/{kid}, with step-up and a code of the administrator's app in this call. `accept` false
    /// removes the key at once.
    pub struct MicrosoftKeyDecision {
        /// The one that was on the screen: a key that changed in between is not accepted.
        fingerprint: String,
        accept: bool,
        #[serde(default)]
        code: String,
        #[serde(default)]
        next_code: Option<String>,
    }
);
shown!(MicrosoftKeyDecision, fingerprint, accept);
