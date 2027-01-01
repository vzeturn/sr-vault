//! Request and answer bodies of the setup, sign-in, administration and system calls.
//! Types that carry a password, share, code or token print no content with `Debug`.

use crate::*;

macro_rules! secret_dto { ($($(#[$m:meta])* $n:ident { $($(#[$fm:meta])* $f:ident : $t:ty),* $(,)? })*) => { $(
    $(#[$m])* #[derive(Clone, PartialEq, Serialize, Deserialize)] pub struct $n { $($(#[$fm])* pub $f: $t),* }
    crate::wipe::wiped!($n { $($f),* });
    impl std::fmt::Debug for $n {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(concat!(stringify!($n), "(redacted)")) }
    }
)* }; }

secret_dto! {
    /// POST /init
    InitRequest { setup_code: String, shares: u8, threshold: u8, auto_unseal: bool, owner_username: String, owner_password: String }
    /// Answer of POST /init. The shares are shown exactly once.
    InitResult { shares: Vec<String> }
    /// POST /setup/owner, only while `Status::setup_open`: the owner account is made anew. Its old password, second factor and
    /// sessions end.
    SetupOwnerRequest { setup_code: String, owner_username: String, owner_password: String }
    /// POST /setup/clock, only while `Status::setup_open`. `time`: the clock of the browser.
    SetupClockRequest { setup_code: String, time: TimeMs }
    /// POST /setup/again and /setup/restart, only while `Status::setup_open`. `again` starts from nothing and keeps the old
    /// file beside the new one; `restart` restarts the machine.
    SetupCodeRequest { setup_code: String }
    /// Answer of POST /local-accounts. The code is shown once.
    LocalAccountMade { id: Id, username: String, enrol_code: String, expires_at: TimeMs }
    /// POST /unseal, one share per call. The answer is `Status`.
    UnsealRequest { share: String }
    /// POST /restore/shares. `drill` says what the share is meant for; without it, the restore.
    RestoreShareRequest { share: String, #[serde(default)] drill: bool }
    /// POST /auth/totp/enrol. `enrol_code` is the one-time code from an admin. Not needed with an active SAML session that
    /// was confirmed for it: `step_up_required` asks for POST /auth/saml/step-up with the purpose `Enrol`.
    TotpEnrolRequest { ticket: String, enrol_code: Option<String> }
    /// Answer of POST /auth/totp/enrol. Finish with POST /auth/totp and the new ticket.
    TotpEnrolment { ticket: String, secret_base32: String, otpauth_uri: String }
    /// POST /auth/step-up. The answer is a fresh `Me`. `next_code`: see `TotpAnswer`.
    StepUpRequest { code: String, #[serde(default)] next_code: Option<String> }
    /// Answer of POST /auth/saml/step-up. The browser goes to `url`; it is good for one use.
    SamlStepUpStart { url: String }
    /// POST /auth/machine
    MachineSignIn { role_id: String, secret_id: String }
    /// POST /auth/machine/jwt. Exactly one of `machine` (the name) and `role_id`.
    MachineJwtSignIn { #[serde(default)] machine: String, #[serde(default)] role_id: String, token: String }
    /// Answer of POST /auth/machine
    MachineToken { token: String, expires_in: u32 }
    /// GET /app/secrets/{name}
    AppSecret { name: String, version: u32, values: BTreeMap<String, String> }
    /// Answer of POST /machines and POST /machines/{id}/credentials
    MachineCreated { machine: Machine, credentials: MachineCredentials }
    /// POST and PUT /local-accounts. An empty password on an edit keeps the stored one.
    LocalAccountInput { username: String, display: String, roles: Vec<SystemRole>, password: Option<String>, enabled: bool }
    /// POST /tls/import: PEM with an optional key, or a PFX file in base64 with its password.
    TlsImport { certificate_pem: Option<String>, private_key_pem: Option<String>, pfx_base64: Option<String>, pfx_password: Option<String> }
    /// Answer of PUT /settings/network. The token goes into the link to the new address.
    NetworkChange { pending: NetworkPending, confirm_token: String }
    /// POST /settings/network/confirm, sent from the new address. The token is the proof, so no session is needed there.
    NetworkConfirm { token: String }
    /// One-time code that lets a person enrol TOTP. Answer of POST /auth/enrol-codes.
    EnrolCode { code: String, expires_at: TimeMs }
}

tags!(
    /// In the order in which they are done.
    SetupStep {
        /// Enough new shares were typed back.
        Shares,
        /// The owner signed in with a second factor.
        SecondFactor,
        /// The vault was opened again after a restart.
        Reopened,
        /// The owner signed in once more after the restart.
        SignedInAgain,
    }
);
dto!(
    /// PUT /settings/auto-unseal: the TPM opens the vault after a restart, or only the shares do.
    pub struct AutoUnsealChange {
        on: bool,
    }
);

dto!(
    /// GET /setup/progress, without a sign-in. After POST /setup/finish `open` is false and the rest is empty.
    pub struct SetupProgress {
        open: bool,
        done: Vec<SetupStep>,
        /// The next step; none when only the finish is left.
        next: Option<SetupStep>,
        /// The server may restart the machine.
        can_restart: bool,
        /// The server may set the clock of the machine.
        can_set_clock: bool,
    }
);

dto!(
    /// Base colours of a brand pack as "#rrggbb". The UI derives all other tones from them and keeps text readable.
    pub struct BrandColours {
        /// The one accent, used for surfaces and markers.
        accent: String,
        /// Dark ground of the navigation and colour of the text.
        ink: String,
        /// Links and focus.
        action: String,
    }
);
dto!(
    /// Which fonts the brand pack brings. A font that is missing falls back to the bundled one.
    pub struct BrandFonts {
        headline: bool,
        subhead: bool,
        body: bool,
    }
);
dto!(
    /// GET /brand, readable without a session. Files: /brand/{logo-light.svg, logo-dark.svg, favicon,
    /// fonts/headline.woff2, fonts/subhead.woff2, fonts/body.woff2}.
    pub struct Brand {
        product_name: String,
        organisation: String,
        colours: BrandColours,
        /// Version for light grounds.
        has_logo_light: bool,
        /// Version for dark grounds.
        has_logo_dark: bool,
        #[serde(default)]
        has_favicon: bool,
        fonts: BrandFonts,
        /// Goes up with every change, so browsers fetch new files.
        #[serde(default)]
        revision: u64,
    }
);
/// Accent, ink and action of the product.
const OWN_COLOURS: [&str; 3] = ["#ffb91d", "#000000", "#000000"];
/// The former ones. A vault may still have them stored, and that is no brand of its own either.
const FORMER_COLOURS: [&str; 3] = ["#fdb913", "#152b39", "#0082c4"];
impl BrandColours {
    /// Whether these are the colours of the product, the current or the former ones.
    pub fn is_default(&self) -> bool {
        [OWN_COLOURS, FORMER_COLOURS]
            .iter()
            .any(|[accent, ink, action]| {
                self.accent.eq_ignore_ascii_case(accent)
                    && self.ink.eq_ignore_ascii_case(ink)
                    && self.action.eq_ignore_ascii_case(action)
            })
    }
}
impl Default for Brand {
    /// The neutral look of the product, without any trademark.
    fn default() -> Self {
        let [accent, ink, action] = OWN_COLOURS.map(String::from);
        Brand {
            product_name: "SR Vault".into(),
            organisation: String::new(),
            colours: BrandColours {
                accent,
                ink,
                action,
            },
            has_logo_light: false,
            has_logo_dark: false,
            has_favicon: false,
            fonts: BrandFonts {
                headline: false,
                subhead: false,
                body: false,
            },
            revision: 0,
        }
    }
}
dto!(
    /// PUT /settings/brand. The answer is `Brand`. DELETE /settings/brand goes back to the default.
    pub struct BrandInput {
        product_name: String,
        organisation: String,
        colours: BrandColours,
    }
);
tags!(
    /// PUT (raw body) and DELETE /settings/brand/assets/{slot}. The answer is `Brand`.
    BrandAsset {
        LogoLight,
        LogoDark,
        Favicon,
        FontHeadline,
        FontSubhead,
        FontBody
    }
);
dto!(
    /// GET /folders: folders the caller may list, with the number of secrets below each.
    pub struct Folder {
        path: String,
        secrets: u64,
    }
);
dto!(
    /// POST /approvals
    pub struct ApprovalInput {
        secret_id: Id,
        reason: String,
    }
);
dto!(
    /// POST /approvals/{id}/decide
    pub struct ApprovalDecision {
        approve: bool,
        /// How long the value may be shown after approval.
        minutes: u32,
        note: Option<String>,
    }
);
dto!(
    /// The claim `name` must be `value`. A value that ends in `*` is a beginning.
    #[derive(Default)]
    pub struct ClaimRule {
        name: String,
        value: String,
    }
);
dto!(
    /// Which signed tokens sign a machine in (ADR 0008). Nothing in here is secret.
    #[derive(Default)]
    pub struct JwtTrust {
        issuer: String,
        audience: String,
        claims: Vec<ClaimRule>,
        /// The key list of the issuer, pasted. Empty when `jwks_url` is set.
        #[serde(default)]
        jwks: String,
        #[serde(default)]
        jwks_url: String,
        /// CA certificate (PEM) of the server of `jwks_url`.
        #[serde(default)]
        ca: String,
    }
);
impl JwtTrust {
    /// All fields empty: the machine signs in with no token.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}
dto!(
    /// POST and PUT /machines
    pub struct MachineInput {
        name: String,
        allowed_cidrs: Vec<String>,
        cert_fingerprints: Vec<String>,
        token_ttl_secs: u32,
        enabled: bool,
        /// Absent: 90 days for a new machine, else unchanged. 0: no end date.
        #[serde(default)]
        secret_days: Option<u32>,
        /// Absent: no limit for a new machine, else unchanged. 0: no limit.
        #[serde(default)]
        secret_max_uses: Option<u32>,
        /// Absent: unchanged. All fields empty: no sign-in with a token.
        #[serde(default)]
        jwt: Option<JwtTrust>,
    }
);
dto!(
    /// POST and PUT /grants
    pub struct GrantInput {
        subject_kind: SubjectKind,
        subject: String,
        subject_display: String,
        folder: String,
        capabilities: Vec<Capability>,
        system_role: Option<SystemRole>,
        expires_at: Option<TimeMs>,
    }
);
dto!(
    /// POST and PUT /rotation-targets
    pub struct RotationTargetInput {
        name: String,
        driver: RotationDriver,
        host: String,
        port: u16,
        options: BTreeMap<String, String>,
        admin_secret_id: Option<Id>,
    }
);
dto!(
    pub struct LocalAccount {
        id: Id,
        username: String,
        display: String,
        roles: Vec<SystemRole>,
        enabled: bool,
        totp_enrolled: bool,
        last_used: Option<TimeMs>,
    }
);
dto!(
    /// POST /auth/enrol-codes: the user name the code is for.
    pub struct EnrolCodeRequest {
        username: String,
    }
);
dto!(
    /// POST /auth/saml/step-up. A confirmation is good for its purpose only.
    pub struct SamlStepUpRequest {
        purpose: StepUpPurpose,
        /// Page of the vault to come back to, see GET /auth/saml/start?return=.
        #[serde(default)]
        return_to: Option<String>,
    }
);
dto!(
    /// What holds for every company sign-in, SAML or Microsoft.
    pub struct SsoSettings {
        /// The page goes to the identity provider at once when nobody is signed in.
        #[serde(default = "yes")]
        auto_sign_in: bool,
    }
);
impl Default for SsoSettings {
    fn default() -> Self {
        Self { auto_sign_in: true }
    }
}
const fn yes() -> bool {
    true
}
dto!(
    pub struct SessionSettings {
        idle_minutes: u16,
        absolute_hours: u16,
        step_up_minutes: u16,
    }
);
dto!(
    pub struct NtpSettings {
        servers: Vec<String>,
    }
);
dto!(
    /// Empty lists mean "every address that can reach the server".
    pub struct FirewallSettings {
        ui_subnets: Vec<String>,
        app_subnets: Vec<String>,
        admin_subnets: Vec<String>,
    }
);
dto!(
    /// Answer of POST /settings/{saml,ldap,syslog}/test
    pub struct TestResult {
        ok: bool,
        message: String,
    }
);
dto!(
    /// GET /settings/network
    pub struct NetworkState {
        current: NetworkSettings,
        pending: Option<NetworkPending>,
    }
);
dto!(
    /// POST /tls/csr
    pub struct CsrRequest {
        common_name: String,
        names: Vec<String>,
    }
);
dto!(
    pub struct CsrAnswer {
        csr_pem: String,
    }
);
dto!(
    /// GET /restore and the answers of the steps of a restore. The numbers are those of this browser.
    pub struct RestoreState {
        /// A backup is there and waits for its shares, or is being written.
        waiting: bool,
        given: u8,
        /// The server starts again with the restored vault.
        done: bool,
        /// What waits is a drill: it replaces nothing.
        #[serde(default)]
        drill: bool,
    }
);
dto!(
    pub struct BackupInfo {
        id: Id,
        created_at: TimeMs,
        bytes: u64,
        sha256: String,
        created_by: String,
    }
);
dto!(
    /// GET and PUT /settings/backup: the daily backup on the data partition.
    pub struct BackupSettings {
        enabled: bool,
        /// Time of the day in UTC.
        hour: u8,
        minute: u8,
        /// Older daily backups are removed.
        keep: u32,
    }
);
dto!(
    /// GET /update and the answer of POST /update
    pub struct UpdateInfo {
        current_version: String,
        current_slot: String,
        previous_version: Option<String>,
        /// Written to the idle slot, used at the next start.
        staged_version: Option<String>,
    }
);

tags!(
    /// `NotCompared`: complete, but the last record was not compared with a copy outside this server.
    ChainState {
        Complete,
        Damaged,
        NotCompared
    }
);
dto!(
    /// GET /audit/verify
    pub struct ChainReport {
        state: ChainState,
        checked: u64,
        first_bad_seq: Option<u64>,
        last_checkpoint: Option<TimeMs>,
        /// Last time the chain was compared with the outside copy.
        compared_at: Option<TimeMs>,
    }
);

dto!(
    /// GET and POST /init/confirm and /rekey/confirm: how many of the new shares were entered back.
    /// POST takes an `UnsealRequest`. Until `done` the vault answers other calls with "shares_unconfirmed"
    /// after a setup, and keeps the old shares valid after a replacement.
    pub struct ShareCheck {
        needed: u8,
        given: u8,
        done: bool,
    }
);
dto!(
    /// POST /rekey: new recovery shares. The answer is `InitResult`.
    pub struct RekeyRequest {
        shares: u8,
        threshold: u8,
    }
);

tags!(
    /// What an edit would make weaker. Each one needs a second person.
    Weakening {
        ApprovalOff,
        ReasonOff,
        SensitivityDown,
        LeavesProtectedFolder
    }
);
dto!(
    /// GET /changes: an edit that waits for a second person. PUT /secrets/{id} answers
    /// "second_person_required" to such an edit.
    pub struct ChangeRequest {
        id: Id,
        secret_id: Id,
        secret_name: String,
        /// The name after the change.
        new_name: String,
        new_sensitivity: Sensitivity,
        weakens: Vec<Weakening>,
        requester: String,
        reason: String,
        state: ApprovalState,
        created_at: TimeMs,
        decided_by: Option<String>,
    }
);
dto!(
    /// POST /changes/{id}/decide
    pub struct ChangeDecision {
        approve: bool,
        note: Option<String>,
    }
);

tags!(
    /// Who said that two accounts belong to one person.
    LinkSource {
        Claim,
        /// The person proved the directory account once, after a Microsoft sign-in.
        Password,
        Administrator
    }
);
dto!(
    /// One way in of a person.
    pub struct Identity {
        id: Id,
        method: AuthMethod,
        account: String,
        last_used: Option<TimeMs>,
        /// None: not linked to another account.
        linked: Option<LinkSource>,
    }
);
dto!(
    /// GET /people: everybody who has signed in, with the accounts that belong together.
    pub struct Person {
        id: Id,
        display: String,
        identities: Vec<Identity>,
    }
);
dto!(
    /// POST /people/link
    pub struct LinkInput {
        saml: Id,
        ldap: Id,
    }
);
dto!(
    /// POST /people/unlink. Only for links made by an administrator.
    pub struct UnlinkInput {
        identity: Id,
    }
);

secret_dto! {
    /// POST /changes. New values are not accepted here: `change.values` must be None.
    ChangeInput { secret_id: Id, reason: String, change: SecretInput }
}
