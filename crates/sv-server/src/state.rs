//! Shared state of the server. Everything that needs the open vault is built at the unseal and dropped at the seal.
use crate::back::Returns;
use crate::config::{Config, ConfigError};
use crate::denials::Denials;
use crate::error::Fail;
use crate::limits::Limiter;
use crate::tls::{TlsError, TlsState};
use crate::{authstore::SplitStore, settings, setup};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use sv_auth::cidr::Cidr;
use sv_auth::ldap::{LdapDirectory, PasswordDirectory};
use sv_auth::local::{HashCost, LocalAccounts};
use sv_auth::machine::Machines;
use sv_auth::person::People;
use sv_auth::saml::SamlService;
use sv_auth::session::{SessionPolicy, Sessions};
use sv_auth::signin::{SignIn, SignInParts};
use sv_auth::sigv4::{SigV4, SigV4Config};
use sv_auth::throttle::{Throttle, ThrottleConfig};
use sv_auth::ticket::Tickets;
use sv_auth::totp::{TotpPolicy, TotpService};
use sv_auth::{Alert, AlertSink, AuthError, Clock, Store, SystemClock};
use sv_core::{AuditEvent, AutoUnseal, Context, Options, Vault};
use sv_types::{
    AuthMethods, LdapMode, LdapSettings, Outcome, SamlSettings, SessionSettings, SsoSettings,
};
use tokio::sync::Notify;

/// Starts a rotation now: secret id, on behalf of the caller in the context. The caller's right is checked before.
pub type RotateNow = dyn Fn(&Arc<App>, &Context, &str) -> Result<(), Fail> + Send + Sync;

/// The last audit record that is known outside, for tests. Without it [`crate::syslog::confirmed`] is asked.
pub type OutsideCopy = dyn Fn(&App) -> Option<sv_core::AuditAnchor> + Send + Sync;

/// Parts that other modules or tests put in.
#[derive(Clone)]
pub struct Hooks {
    pub clock: Arc<dyn Clock>,
    /// Instead of the directory of the LDAP settings.
    pub directory: Option<Arc<dyn PasswordDirectory>>,
    pub auto_unseal: Option<Arc<dyn AutoUnseal>>,
    pub rotate: Option<Arc<RotateNow>>,
    pub outside_copy: Option<Arc<OutsideCopy>>,
    pub hash_cost: HashCost,
}

impl Default for Hooks {
    fn default() -> Self {
        Self {
            clock: Arc::new(SystemClock),
            directory: None,
            auto_unseal: None,
            rotate: None,
            outside_copy: None,
            hash_cost: HashCost::default(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error("files: {0}")]
    Io(#[from] std::io::Error),
    #[error("vault: {0}")]
    Vault(#[from] sv_core::Error),
    #[error("sign-in part: {0}")]
    Auth(#[from] AuthError),
}

/// Alerts of the sign-in part go into the audit chain, and from there to syslog and the dashboard. The log of the
/// system gets the kind and the number as well, for an operator without an account in the vault.
struct AuditAlerts(Arc<Vault>);

impl AlertSink for AuditAlerts {
    fn raise(&self, alert: Alert) {
        match &alert {
            Alert::WrongPasswords { count, .. } | Alert::WrongCodes { count, .. } => {
                tracing::warn!(alert = alert.code(), count, "sign-in alert");
            }
            _ => tracing::warn!(alert = alert.code(), "sign-in alert"),
        }
        let mut event = AuditEvent::new(&format!("auth.{}", alert.code()), Outcome::Success);
        event = match &alert {
            Alert::FactorBlocked { factor } | Alert::FactorSlowed { factor } => {
                event.target(factor, None)
            }
            Alert::WrongCodes { factor, count } => {
                event.target(factor, None).detail("count", *count)
            }
            // The name of an account that exists, never what a stranger typed.
            Alert::WrongPasswords { account, count } => {
                event.target(account, None).detail("count", *count)
            }
            Alert::FactorEnrolled { person, login } => event.target(person, Some(login)),
            Alert::PersonsLinked {
                identity,
                person,
                by,
            } => event
                .target(identity, None)
                .detail("person", person)
                .detail("by", by.as_deref().unwrap_or("claim")),
            Alert::PersonsUnlinked { identity, by } => event
                .target(identity, None)
                .detail("by", by.as_deref().unwrap_or("vault")),
            other => {
                tracing::warn!(alert = other.code(), "this alert has no details here yet");
                event
            }
        };
        if let Err(e) = self.0.record(&Context::system("sign-in"), event) {
            tracing::error!(
                alert = alert.code(),
                code = e.code(),
                "an alert could not be written to the audit chain"
            );
        }
    }
}

/// Sign-in services. They exist only while the vault is open.
pub struct Auth {
    pub sign_in: SignIn,
    pub local: Arc<LocalAccounts>,
    pub machines: Machines,
    pub sigv4: SigV4,
    pub saml: Option<Arc<SamlService>>,
    pub methods: AuthMethods,
    store: Arc<SplitStore>,
}

impl Auth {
    /// A way in whose settings a recovery has switched off says so, instead of "not switched on".
    pub fn not_off(&self, way: &str) -> Result<(), Fail> {
        match self.methods.off_after_recovery.iter().any(|w| w == way) {
            true => Err(Fail::off_after_recovery()),
            false => Ok(()),
        }
    }
    pub(crate) fn store(&self) -> &dyn Store {
        self.store.as_ref()
    }
    pub fn purge(&self, now: i64) -> Result<usize, sv_auth::StoreError> {
        self.store.purge_expired(now)
    }
}

pub struct App {
    pub config: Config,
    pub proxies: Vec<Cidr>,
    pub vault: Arc<Vault>,
    pub limiter: Limiter,
    pub tls: TlsState,
    pub denials: Denials,
    pub hooks: Hooks,
    /// Where people go after the identity provider.
    pub returns: Returns,
    /// What the page looks like, also while the vault is sealed.
    pub look: crate::brand::Shown,
    pub forwarder: crate::syslog::Forwarder,
    pub backups: crate::backup::Backups,
    /// The last check of the audit chain found damage.
    pub chain_damaged: AtomicBool,
    /// Requests since the start.
    pub requests: AtomicU64,
    /// The process cannot go on safely and must be started again.
    pub restart: Notify,
    auth: RwLock<Option<Arc<Auth>>>,
    /// Held during setup, unseal, seal and changes of the sign-in settings.
    life: Mutex<()>,
    /// Held while a break-glass account changes, so that two calls cannot remove the last owner together.
    accounts: Mutex<()>,
    changes: Mutex<()>,
}

pub struct LifeGuard<'a>(#[allow(dead_code)] MutexGuard<'a, ()>);

impl App {
    /// Opens the files. The vault stays sealed until enough shares are given.
    pub fn open(config: Config, hooks: Hooks) -> Result<Arc<Self>, StartError> {
        config.check()?;
        crate::tls::private_dir(&config.data_dir)?;
        let clock = Arc::clone(&hooks.clock);
        let options = Options {
            clock: Arc::new(move || clock.now_ms()),
            ..Options::default()
        };
        let vault = setup::open_vault(&config.data_dir, options)?;
        Self::with_vault(config, hooks, vault)
    }

    /// With a vault that is open already: for tests with a storage that fails.
    pub fn with_vault(config: Config, hooks: Hooks, vault: Vault) -> Result<Arc<Self>, StartError> {
        let app = Self {
            proxies: config.proxies()?,
            limiter: Limiter::new(&config.limits),
            tls: TlsState::open(&config.data_dir, &config.tls_names)?,
            vault: Arc::new(vault),
            denials: Denials::default(),
            hooks,
            returns: Returns::default(),
            look: crate::brand::Shown::default(),
            changes: Mutex::new(()),
            forwarder: crate::syslog::Forwarder::default(),
            backups: crate::backup::Backups::default(),
            chain_damaged: AtomicBool::new(false),
            requests: AtomicU64::new(0),
            restart: Notify::new(),
            auth: RwLock::new(None),
            life: Mutex::new(()),
            accounts: Mutex::new(()),
            config,
        };
        crate::brand::load(&app);
        if let Some(auto) = &app.hooks.auto_unseal
            && app.vault.status().auto_unseal
            && let Err(e) = app
                .vault
                .unseal_auto(&Context::system("start"), auto.as_ref())
        {
            tracing::error!(
                code = e.code(),
                "automatic unseal failed; the shares still work"
            );
        }
        app.sync_auth(&app.life());
        Ok(Arc::new(app))
    }

    #[must_use]
    pub fn now(&self) -> i64 {
        self.hooks.clock.now_ms()
    }

    pub fn life(&self) -> LifeGuard<'_> {
        LifeGuard(self.life.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// One change of the settings at a time: each is read, changed and written.
    pub fn changes(&self) -> LifeGuard<'_> {
        LifeGuard(self.changes.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn accounts(&self) -> LifeGuard<'_> {
        LifeGuard(self.accounts.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The sign-in services, or "sealed" or "recovery".
    pub fn auth(&self) -> Result<Arc<Auth>, Fail> {
        self.auth
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or_else(|| match self.vault.status().recovery {
                Some(_) => Fail::recovery(),
                None => Fail::sealed(),
            })
    }

    fn set_auth(&self, new: Option<Arc<Auth>>) {
        *self.auth.write().unwrap_or_else(PoisonError::into_inner) = new;
    }

    /// Makes the sign-in services follow the state of the vault. Call after everything that seals or unseals.
    pub fn sync_auth(&self, _life: &LifeGuard<'_>) {
        let status = self.vault.status();
        // Before a recovery is accepted nothing of the file counts, so there is nothing to sign in with.
        if status.sealed || status.recovery.is_some() {
            self.set_auth(None);
            return;
        }
        if self.auth().is_err() {
            // Without this step nobody may sign in.
            match crate::restore::forget_sessions(self).and_then(|()| self.build_auth(None)) {
                Ok(a) => {
                    self.set_auth(Some(a));
                    crate::brand::sync(self);
                }
                Err(f) => tracing::error!(code = f.code, "the sign-in services cannot start"),
            }
        }
    }

    /// New sign-in services for a vault that begins from nothing.
    pub fn renew_auth(&self, life: &LifeGuard<'_>) {
        self.set_auth(None);
        self.sync_auth(life);
    }

    /// After a change of the SAML, LDAP or session settings. Open tickets and SAML requests go on.
    pub fn reload_auth(&self) -> Result<(), Fail> {
        let _life = self.life();
        let old = self.auth()?;
        self.set_auth(Some(self.build_auth(Some(&old))?));
        Ok(())
    }

    fn build_auth(&self, old: Option<&Auth>) -> Result<Arc<Auth>, Fail> {
        let clock = Arc::clone(&self.hooks.clock);
        let store = old.map_or_else(
            || Arc::new(SplitStore::new(Arc::clone(&self.vault))),
            |o| Arc::clone(&o.store),
        );
        let kept: Arc<dyn Store> = store.clone();

        let sso: SsoSettings = settings::get(&self.vault, settings::SSO)?.unwrap_or_default();
        // A wrong setting switches off this way in, never the break-glass accounts.
        let saml: Option<SamlSettings> = settings::get(&self.vault, settings::SAML)?;
        let saml = saml.filter(|s| s.enabled);
        let off_after_recovery = crate::recovery::ways_off(&self.vault)?;
        let label = saml.as_ref().map(|s| s.label.clone()).unwrap_or_default();
        let saml = saml.and_then(|s| {
            SamlService::new(&s, Arc::clone(&kept), Arc::clone(&clock))
                .and_then(|made| made.with_step_up_tolerance(settings::tolerance_ms(&s)))
                .inspect_err(|e| tracing::error!(reason = e.audit_reason(), "SAML is off"))
                .ok()
                .map(Arc::new)
        });
        let ldap: Option<LdapSettings> = settings::get(&self.vault, settings::LDAP)?;
        let directory = match (&self.hooks.directory, ldap) {
            (Some(d), _) => Some(Arc::clone(d)),
            (None, Some(s)) if s.mode != LdapMode::Off => {
                LdapDirectory::new(&s, Arc::clone(&clock))
                    .inspect_err(|e| tracing::error!(reason = e.audit_reason(), "LDAP is off"))
                    .ok()
                    .map(|d| Arc::new(d) as Arc<dyn PasswordDirectory>)
            }
            _ => None,
        };
        let ldap_off = off_after_recovery.iter().any(|w| w == settings::LDAP);
        let directory = directory.filter(|_| !ldap_off);
        let session: Option<SessionSettings> = settings::get(&self.vault, settings::SESSION)?;
        let policy = session.map_or_else(SessionPolicy::default, |s| SessionPolicy {
            idle_ms: i64::from(s.idle_minutes.clamp(1, 1440)) * 60_000,
            absolute_ms: i64::from(s.absolute_hours.clamp(1, 24)) * 3_600_000,
            step_up_ms: i64::from(s.step_up_minutes.clamp(1, 60)) * 60_000,
        });

        let local = Arc::new(LocalAccounts::new(
            Arc::clone(&kept),
            Arc::clone(&clock),
            self.hooks.hash_cost,
        )?);
        let machines = Machines::new(Arc::clone(&kept), Arc::clone(&clock));
        let sigv4 = SigV4::new(
            SigV4Config::default(),
            machines.clone(),
            Arc::clone(&kept),
            Arc::clone(&clock),
        )?;
        let methods = AuthMethods {
            saml: saml.is_some(),
            ldap: directory.is_some(),
            local: true,
            sso_label: label,
            microsoft: false,
            auto_sign_in: saml.is_some() && sso.auto_sign_in,
            off_after_recovery,
        };
        let alerts: Arc<dyn AlertSink> = Arc::new(AuditAlerts(Arc::clone(&self.vault)));
        let sign_in = SignIn::new(SignInParts {
            throttle: Throttle::new(ThrottleConfig::default(), Arc::clone(&clock))?,
            directory,
            local: Arc::clone(&local),
            saml: saml.clone(),
            oidc: None,
            people: People::new(Arc::clone(&kept), Arc::clone(&clock)),
            tickets: Tickets::new(Arc::clone(&kept), Arc::clone(&clock)),
            totp: TotpService::new(
                Arc::clone(&kept),
                Arc::clone(&clock),
                "SR Vault",
                TotpPolicy::default(),
                Arc::clone(&alerts),
            ),
            sessions: Sessions::new(kept, clock, policy),
            alerts,
        })?;
        Ok(Arc::new(Auth {
            sign_in,
            local,
            machines,
            sigv4,
            saml,
            methods,
            store,
        }))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use sv_core::{AuditFilter, ShareOptions};

    #[test]
    fn an_alert_says_whom_it_is_about() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::open(&dir.path().join("v.db"), Options::default()).unwrap();
        let ctx = Context::system("test");
        vault.init(&ctx, ShareOptions::default()).unwrap();
        let vault = Arc::new(vault);
        let sink = AuditAlerts(Arc::clone(&vault));
        let account = || "break.glass".to_owned();
        sink.raise(Alert::WrongPasswords {
            account: account(),
            count: 20,
        });
        sink.raise(Alert::WrongCodes {
            factor: account(),
            count: 10,
        });
        let all = vault
            .audit_query(&ctx, &AuditFilter::default(), None, 10)
            .unwrap()
            .items;
        for (action, count) in [("auth.wrong_passwords", "20"), ("auth.wrong_codes", "10")] {
            let a = all.iter().find(|a| a.action == action).unwrap();
            assert!(a.target_id.as_deref() == Some("break.glass"));
            assert_eq!(a.details["count"], count);
        }
    }
}
