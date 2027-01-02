//! Sign-in at Microsoft (docs/adr/0001-oidc-existing-app-registration.md): from the settings to the service of `sv-auth`,
//! the test sign-in before it is switched on, and what has to be true for that.
//!
//! The test has a service of its own, with the same settings and the same signing keys. Its requests lie in a storage of
//! its own, so what was begun as a test never opens a session, and a real sign-in never passes for a test.
use crate::authstore::SplitStore;
use crate::error::Fail;
use crate::identity::{self, local_id};
use crate::people;
use crate::settings::{self, MICROSOFT, MICROSOFT_TEST};
use crate::state::{App, Auth};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use sv_auth::oidc::{Administrators, CALLBACK_PATH, OidcService, OidcSettings};
use sv_auth::{AlertSink, AuthError, Clock, Principal, Store, StoreError};
use sv_core::{Context, KvOp, Vault};
use sv_types::{MicrosoftSettings, SubjectKind, SystemRole};
use uuid::Uuid;

/// A passed test counts this long for switching on.
pub const TEST_COUNTS_MS: i64 = sv_readiness::results::MS_TEST_COUNTS_MS;
/// Home of every personal Microsoft account: like "consumers", it is nobody's company.
const PERSONAL_ACCOUNTS: Uuid = Uuid::from_u128(0x9188_040d_6c67_4c5b_b112_36a3_04b6_6dad);

/// The address that has to be added at Microsoft. It comes from the configured name of the vault only: a name from a
/// request could send the answers of Microsoft to somebody else.
#[must_use]
pub fn redirect_uri(app: &App) -> String {
    format!("{}{CALLBACK_PATH}", app.tls.address.origin(&app.config))
}

/// What is stored, or empty settings. While Microsoft is on, the redirect address stays the one that was tested: a new
/// address of the vault must not send people to Microsoft with an address that is not registered there. Off, it is the
/// one of now.
pub fn load(app: &App) -> Result<MicrosoftSettings, Fail> {
    let stored = settings::readable(&app.vault, MICROSOFT)?;
    let mut s = stored.unwrap_or_else(|| MicrosoftSettings {
        enabled: false,
        label: String::new(),
        tenant_id: String::new(),
        client_id: String::new(),
        redirect_uri: String::new(),
        fetch_keys: false,
    });
    if !s.enabled || s.redirect_uri.is_empty() {
        s.redirect_uri = redirect_uri(app);
    }
    Ok(s)
}

/// The same settings with the redirect address of now: what a test sign-in tries.
#[must_use]
pub fn with_address_of_now(app: &App, s: &MicrosoftSettings) -> MicrosoftSettings {
    MicrosoftSettings {
        redirect_uri: redirect_uri(app),
        ..s.clone()
    }
}

/// Which redirect address a save takes: the one of now. While Microsoft is on with the same ids and nobody has tested the
/// one of now, the tested one stays, so that a new label moves nobody to an address that was never tried.
pub fn choose_address(
    app: &App,
    old: &MicrosoftSettings,
    new: &mut MicrosoftSettings,
) -> Result<(), Fail> {
    new.redirect_uri = redirect_uri(app);
    let same_ids = (&old.tenant_id, &old.client_id) == (&new.tenant_id, &new.client_id);
    if old.enabled && new.enabled && same_ids && test_valid_until(app, new)?.is_none() {
        new.redirect_uri.clone_from(&old.redirect_uri);
    }
    Ok(())
}

fn guid(text: &str) -> Option<Uuid> {
    let id = Uuid::try_parse(text.trim()).ok()?;
    (!id.is_nil() && !id.is_max()).then_some(id)
}

/// Brings the ids into the one way of writing them. Words that Microsoft also takes in place of a tenant, such as "common"
/// and "organizations", would let in people of every company.
pub fn tidy(s: &mut MicrosoftSettings) -> Result<(), Fail> {
    let (tenant, client) = (s.tenant_id.trim(), s.client_id.trim());
    if tenant.is_empty() && client.is_empty() && !s.enabled {
        (s.tenant_id, s.client_id) = (String::new(), String::new());
        return Ok(());
    }
    let tenant = guid(tenant).filter(|t| *t != PERSONAL_ACCOUNTS);
    let tenant = tenant.ok_or(Fail::invalid_because(
        "The tenant id must be the GUID of your own tenant. It is on the overview page of the app registration.",
    ))?;
    let client = guid(client).ok_or(Fail::invalid_because(
        "The client id must be a GUID. It is on the overview page of the app registration.",
    ))?;
    (s.tenant_id, s.client_id) = (tenant.to_string(), client.to_string());
    Ok(())
}

/// Same tenant, same application, same address: what a test proves.
fn same(a: &MicrosoftSettings, b: &MicrosoftSettings) -> bool {
    (&a.tenant_id, &a.client_id, &a.redirect_uri) == (&b.tenant_id, &b.client_id, &b.redirect_uri)
}

/// The last test sign-in that passed.
#[derive(Serialize, Deserialize)]
struct Proof {
    of: MicrosoftSettings,
    at: i64,
}

/// Until when the last passed test counts for exactly these settings.
pub fn test_valid_until(app: &App, s: &MicrosoftSettings) -> Result<Option<i64>, Fail> {
    let proof: Option<Proof> = settings::readable(&app.vault, MICROSOFT_TEST)?;
    let counts = |p: &Proof| same(&p.of, s) && (0..TEST_COUNTS_MS).contains(&(app.now() - p.at));
    Ok(proof.filter(counts).map(|p| p.at + TEST_COUNTS_MS))
}

/// An emergency account that can switch Microsoft off again when nobody comes in that way.
pub fn way_back(app: &App, auth: &Auth) -> Result<bool, Fail> {
    Ok(ways_back(app, auth)? > 0)
}

/// How many emergency accounts there are: enabled, owner or administrator for good, with a second factor, and
/// signed in at least once.
pub fn ways_back(app: &App, auth: &Auth) -> Result<u32, Fail> {
    let grants = app.vault.list_grants(&Context::system("microsoft"))?;
    let mut count = 0u32;
    for account in auth.local.list()?.iter().filter(|a| a.enabled) {
        let id = local_id(&account.id);
        let manages = grants.iter().any(|g| {
            g.subject_kind == SubjectKind::User
                && g.subject == id
                && g.expires_at.is_none()
                && matches!(g.system_role, Some(SystemRole::Owner | SystemRole::Admin))
        });
        if manages
            && auth.sign_in.totp().is_enrolled(&id)?
            && people::get(&app.vault, &id)?.is_some_and(|k| k.last_seen.is_some())
        {
            count = count.saturating_add(1);
        }
    }
    Ok(count)
}

/// What has to be true before people sign in at Microsoft. `old` is on already with the same ids: then only the label
/// changes, and an old test is good enough.
pub fn may_be_on(
    app: &App,
    auth: &Auth,
    old: &MicrosoftSettings,
    new: &MicrosoftSettings,
) -> Result<(), Fail> {
    if settings::is_damaged::<sv_types::SamlSettings>(&app.vault, settings::SAML)? {
        return Err(Fail::conflict_because(
            "The SAML settings are damaged, so nobody knows whether SAML was on. Save them again first.",
        ));
    }
    let saml: Option<sv_types::SamlSettings> = settings::get(&app.vault, settings::SAML)?;
    if saml.is_some_and(|s| s.enabled) {
        return Err(Fail::conflict_because(
            "SAML is on. Only one of SAML and Microsoft can be on: switch SAML off first.",
        ));
    }
    if old.enabled && same(old, new) {
        return Ok(());
    }
    if test_valid_until(app, new)?.is_none() {
        return Err(Fail::conflict_because(
            "Test the sign-in first. A passed test counts for one day, and only for these ids and this address.",
        ));
    }
    if !way_back(app, auth)? {
        return Err(Fail::conflict_because(
            "There is no way back yet: a local account with the role owner or administrator has to sign in once with \
             a second factor.",
        ));
    }
    Ok(())
}

/// True when the stored settings let people in at Microsoft, for the settings of SAML.
pub fn is_on(app: &App) -> Result<bool, Fail> {
    Ok(load(app)?.enabled)
}

/// Asked by `sv-auth` for everything that touches the signing keys and the waiting links.
struct ByRole(Arc<Vault>);

impl ByRole {
    fn has(&self, who: &Principal, one_of: &[SystemRole]) -> bool {
        match self.0.roles(&identity::actor(who)) {
            Ok(roles) => roles.iter().any(|r| one_of.contains(r)),
            Err(e) => {
                tracing::error!(code = e.code(), "the roles of an account cannot be read");
                false
            }
        }
    }
}

impl Administrators for ByRole {
    fn is_administrator(&self, who: &Principal) -> bool {
        self.has(who, &[SystemRole::Owner, SystemRole::Admin])
    }

    fn is_owner(&self, who: &Principal) -> bool {
        self.has(who, &[SystemRole::Owner])
    }
}

/// Who is an administrator or an owner, as the roles of the vault say it.
pub(crate) fn by_role(vault: &Arc<Vault>) -> Arc<dyn Administrators> {
    Arc::new(ByRole(Arc::clone(vault)))
}

/// The test sign-in: the way of a real one up to the checked token, and nothing after it.
pub struct Trial {
    pub service: OidcService,
    of: MicrosoftSettings,
    store: Arc<SplitStore>,
}

impl Trial {
    /// False after a change of the address of the vault: then the test would try the old one.
    #[must_use]
    pub fn is_of_now(&self, app: &App) -> bool {
        self.of.redirect_uri == redirect_uri(app)
    }

    /// The change that notes a passed test.
    pub fn passed(&self, now: i64) -> Result<KvOp, Fail> {
        let of = self.of.clone();
        settings::op(MICROSOFT_TEST, &Proof { of, at: now })
    }
    pub fn purge(&self, now: i64) -> Result<usize, StoreError> {
        self.store.purge_expired(now)
    }
}

/// The two services for these settings. They exist as soon as the ids are saved: the signing keys and the test come
/// before the first sign-in. A setting that is not good switches off this way in and no other.
pub fn services(
    app: &App,
    s: &MicrosoftSettings,
    store: &Arc<SplitStore>,
    alerts: &Arc<dyn AlertSink>,
) -> (Option<Arc<OidcService>>, Option<Trial>) {
    if s.tenant_id.is_empty() && s.client_id.is_empty() && !s.enabled {
        return (None, None);
    }
    let tried = with_address_of_now(app, s);
    let trial_store = Arc::new(store.beside());
    let make = |s: &MicrosoftSettings, enabled: bool, store: Arc<dyn Store>| {
        let of = OidcSettings {
            enabled,
            tenant_id: s.tenant_id.clone(),
            client_id: s.client_id.clone(),
            redirect_uri: s.redirect_uri.clone(),
            equal_suffixes: Vec::new(),
        };
        let clock: Arc<dyn Clock> = Arc::clone(&app.hooks.clock);
        let by_role = Arc::new(ByRole(Arc::clone(&app.vault)));
        OidcService::new(&of, store, clock, by_role, Arc::clone(alerts))
            .inspect_err(|e| {
                let reason = match e {
                    AuthError::Config(text) => text,
                    other => other.audit_reason(),
                };
                tracing::error!(reason, address = %s.redirect_uri, "Microsoft is off for this address");
            })
            .ok()
    };
    let real = make(s, s.enabled, store.clone()).map(Arc::new);
    let trial = make(&tried, true, trial_store.clone()).map(|service| Trial {
        service,
        of: tried.clone(),
        store: trial_store,
    });
    (real, trial)
}
