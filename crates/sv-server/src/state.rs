//! Shared state of the server. Everything that needs the open vault is built at the unseal and dropped at the seal.
use crate::back::Returns;
use crate::config::{Config, ConfigError};
use crate::denials::Denials;
use crate::error::Fail;
use crate::limits::Limiter;
use crate::machine::Machine;
use crate::machine_tries::MachineTries;
use crate::microsoft::Trial;
use crate::temp::Temp;
use crate::tls::{TlsError, TlsState};
use crate::{
    authstore, authstore::SplitStore, brand, phase, restore, settings, setup, withdrawals,
};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, Weak};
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
use sv_types::{AuthMethods, LdapMode, LdapSettings, Outcome, SamlSettings, SessionSettings};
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
    /// Restart and clock of the machine. None: a person does it by hand.
    pub machine: Option<Arc<dyn Machine>>,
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
            machine: None,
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
            Alert::MicrosoftCodesBlocked { factor } => event.target(factor, None),
            Alert::LinkRequested {
                identity,
                person,
                ends_at,
            } => event
                .target(identity, None)
                .detail("person", person)
                .detail("ends_at", *ends_at),
            Alert::LinkRefused {
                identity,
                person,
                by,
            } => event
                .target(identity, None)
                .detail("person", person)
                .detail("by", by),
            Alert::SigningKeyReported {
                kid,
                fingerprint,
                by,
            } => event.target(fingerprint, Some(kid)).detail("by", by),
            Alert::SigningKeyAccepted {
                kid,
                fingerprint,
                by,
            }
            | Alert::SigningKeyRemoved {
                kid,
                fingerprint,
                by,
            } => event
                .target(fingerprint, Some(kid))
                .detail("by", by.join(", ")),
            Alert::SigningKeyUnknown { kid } => event.detail("kid", kid),
            Alert::SigningKeysUnknown => event,
            Alert::OwnerReset { account } => event.target(account, None),
            // A new kind of alert is still recorded with its code, and the log says that details are missing.
            other => {
                tracing::error!(alert = other.code(), "this alert has no details here yet");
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
    /// The same one that checks the passwords, for questions about somebody who is not signing in.
    pub directory: Option<Arc<dyn PasswordDirectory>>,
    pub methods: AuthMethods,
    /// The test sign-in at Microsoft. None: tenant id and client id are not saved.
    pub trial: Option<Trial>,
    store: Arc<SplitStore>,
    /// Where the services of this moment are.
    slot: Weak<RwLock<Option<Arc<Auth>>>>,
}

type Slot = Arc<RwLock<Option<Arc<Auth>>>>;

/// The last call on replaced services has ended, and only then is its answer sent. It can have opened a session by
/// settings that are gone, for example of Microsoft after that was switched off.
impl Drop for Auth {
    fn drop(&mut self) {
        let Some(slot) = self.slot.upgrade() else {
            return;
        };
        let now = slot.read().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(now) = now
            && let Err(e) = now.sign_in.close_unbacked_sessions()
        {
            tracing::error!(
                reason = e.audit_reason(),
                "sessions of the settings from before are still open"
            );
        }
    }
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
    /// When the vault was opened, in milliseconds: used signatures from before are not known any more.
    #[must_use]
    pub fn opened_at(&self) -> i64 {
        self.store.opened_at
    }

    /// There is such a key for signed calls. Says nothing about who may use it.
    pub fn knows_aws_key(&self, id: &str, now: i64) -> Result<bool, sv_auth::StoreError> {
        Ok(self.store.get(sv_auth::Table::AwsKey, id, now)?.is_some())
    }

    pub fn purge(&self, now: i64) -> Result<usize, sv_auth::StoreError> {
        let trial = self.trial.as_ref().map_or(Ok(0), |t| t.purge(now))?;
        Ok(trial + self.store.purge_expired(now)?)
    }
}

pub struct App {
    pub config: Config,
    pub proxies: Vec<Cidr>,
    pub vault: Arc<Vault>,
    pub limiter: Limiter,
    /// Files on their way in and out.
    pub temp: Arc<Temp>,
    pub tls: TlsState,
    pub denials: Denials,
    pub machine_tries: MachineTries,
    pub hooks: Hooks,
    /// Where people go after the identity provider.
    pub returns: Returns,
    /// What the page looks like, also while the vault is sealed.
    pub look: crate::brand::Shown,
    pub forwarder: crate::syslog::Forwarder,
    /// Which servers the machine lets the vault contact.
    pub ways_out: crate::outbound::Ways,
    pub appliance: crate::appliance::Watch,
    pub backups: crate::backup::Backups,
    /// The last check of the audit chain found damage.
    pub chain_damaged: AtomicBool,
    /// Requests since the start.
    pub requests: AtomicU64,
    /// The process cannot go on safely and must be started again.
    pub restart: Notify,
    auth: Slot,
    /// Held during setup, unseal, seal and changes of the sign-in settings.
    life: Mutex<()>,
    /// Held while a break-glass account changes, so that two calls cannot remove the last owner together.
    accounts: Mutex<()>,
    changes: Mutex<()>,
    /// Lost notes for which everything has ended already, see withdrawals.rs.
    withdrawals: Mutex<BTreeSet<String>>,
    pub(crate) setup: phase::Watch,
}

pub struct LifeGuard<'a>(#[allow(dead_code)] MutexGuard<'a, ()>);

/// Collections with rows without an end. While one of these rows is lost and nobody knows which, the vault does
/// not say of any of them that a row was never there.
#[must_use]
pub fn lasting() -> Vec<String> {
    let own = [
        settings::COLLECTION,
        brand::COLLECTION,
        withdrawals::COLLECTION,
        restore::REVIEW.0,
        phase::COLLECTION,
    ];
    let own = own.map(str::to_owned).into_iter();
    own.chain(authstore::LASTING.map(authstore::collection))
        .collect()
}

impl App {
    /// Opens the files. The vault stays sealed until enough shares are given.
    pub fn open(config: Config, hooks: Hooks) -> Result<Arc<Self>, StartError> {
        config.check()?;
        crate::tls::private_dir(&config.data_dir)?;
        let clock = Arc::clone(&hooks.clock);
        let options = Options {
            clock: Arc::new(move || clock.now_ms()),
            lasting: lasting(),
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
            temp: Temp::open(&config)?,
            tls: TlsState::open(&config.data_dir, &config.tls_names)?,
            vault: Arc::new(vault),
            denials: Denials::default(),
            machine_tries: MachineTries::new(Arc::clone(&hooks.clock))?,
            hooks,
            returns: Returns::default(),
            look: crate::brand::Shown::default(),
            changes: Mutex::new(()),
            forwarder: crate::syslog::Forwarder::default(),
            ways_out: crate::outbound::Ways::default(),
            appliance: Default::default(),
            backups: crate::backup::Backups::default(),
            chain_damaged: AtomicBool::new(false),
            requests: AtomicU64::new(0),
            restart: Notify::new(),
            auth: Slot::default(),
            life: Mutex::new(()),
            accounts: Mutex::new(()),
            withdrawals: Mutex::default(),
            setup: phase::Watch::default(),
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

    /// One change that takes something away at a time, see withdrawals.rs.
    pub fn withdrawals(&self) -> MutexGuard<'_, BTreeSet<String>> {
        self.withdrawals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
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
        let old = {
            let mut slot = self.auth.write().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *slot, new)
        };
        // Not while the slot is locked: see the end of [`Auth`].
        drop(old);
    }

    /// Whether the vault is still being set up: then only the routes of the setup answer (ADR 0006).
    #[must_use]
    pub fn setup_is_open(&self) -> bool {
        self.setup.is_open()
    }

    /// Makes the sign-in services follow the state of the vault. Call after everything that seals or unseals.
    pub fn sync_auth(&self, _life: &LifeGuard<'_>) {
        let status = self.vault.status();
        // Before a recovery is accepted nothing of the file counts, so there is nothing to sign in with.
        let shut = status.sealed || status.recovery.is_some();
        if shut {
            self.set_auth(None);
        }
        let first = !shut && self.auth().is_err();
        // What a restored backup brings along goes before anybody asks for the state of its setup.
        let ready = if first {
            restore::forget_sessions(self)
        } else {
            Ok(())
        };
        let state = setup::follow(self);
        if !first {
            return;
        }
        let services = ready
            .and_then(|()| match state {
                // During the setup a session of before a restart shows nothing.
                phase::State::Open(_) => {
                    restore::empty(&self.vault, &authstore::collection(sv_auth::Table::Session))
                }
                _ => Ok(()),
            })
            .and_then(|()| self.build_auth(None));
        match services {
            Ok(a) => {
                self.set_auth(Some(a));
                brand::sync(self);
            }
            // Without this step nobody may sign in.
            Err(f) => tracing::error!(code = f.code, "the sign-in services cannot start"),
        }
    }

    /// New sign-in services for a vault that begins from nothing.
    pub fn renew_auth(&self, life: &LifeGuard<'_>) {
        self.set_auth(None);
        self.sync_auth(life);
    }

    /// After a change of the settings for signing in. Open tickets and requests to SAML and Microsoft go on; an open test of
    /// the Microsoft sign-in ends.
    pub fn reload_auth(&self) -> Result<(), Fail> {
        let _life = self.life();
        let old = self.auth()?;
        let new = self.build_auth(Some(&old))?;
        self.set_auth(Some(Arc::clone(&new)));
        // A sign-in through the old settings can have ended after the new services looked at the sessions. One that
        // still runs is looked at when it ends, see the end of [`Auth`].
        new.sign_in.close_unbacked_sessions()?;
        Ok(())
    }

    fn build_auth(&self, old: Option<&Auth>) -> Result<Arc<Auth>, Fail> {
        let clock = Arc::clone(&self.hooks.clock);
        let store = old.map_or_else(
            || Arc::new(SplitStore::new(Arc::clone(&self.vault), self.now())),
            |o| Arc::clone(&o.store),
        );
        let kept: Arc<dyn Store> = store.clone();

        // A wrong or damaged setting switches off this way in, never the break-glass accounts.
        let sso = settings::sso(&self.vault)?;
        let saml: Option<SamlSettings> = settings::readable(&self.vault, settings::SAML)?;
        let saml = saml.filter(|s| s.enabled);
        let mut off_after_recovery = crate::recovery::ways_off(&self.vault)?;
        let label = saml.as_ref().map(|s| s.label.clone()).unwrap_or_default();
        let saml = saml.and_then(|s| {
            SamlService::new(&s, Arc::clone(&kept), Arc::clone(&clock))
                .and_then(|made| made.with_step_up_tolerance(settings::tolerance_ms(&s)))
                .inspect_err(|e| tracing::error!(reason = e.audit_reason(), "SAML is off"))
                .ok()
                .map(Arc::new)
        });
        let ldap: Option<LdapSettings> = settings::readable(&self.vault, settings::LDAP)?;
        let directory_wanted = ldap.as_ref().is_some_and(|s| s.mode != LdapMode::Off);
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
        // Whether the directory was on is not known until an owner has looked at its settings.
        let directory_wanted = directory_wanted || ldap_off;
        let session = if settings::is_damaged::<SessionSettings>(&self.vault, settings::SESSION)? {
            // What was set may have been shorter than the defaults.
            tracing::error!("the session settings are damaged; the shortest times hold");
            Some(settings::STRICT_SESSION)
        } else {
            settings::get(&self.vault, settings::SESSION)?
        };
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
        let mut wanted = crate::microsoft::load(self)?;
        if wanted.enabled && saml.is_some() {
            // The routes do not let this happen. Both together would let nobody in at all.
            tracing::error!("SAML and Microsoft are both on; Microsoft stays off");
            wanted.enabled = false;
        }
        if wanted.enabled && directory_wanted && directory.is_none() {
            // Without a directory every account of the tenant comes in without the link to a directory account.
            tracing::error!("the directory cannot be used; Microsoft stays off");
            wanted.enabled = false;
            if ldap_off && !off_after_recovery.iter().any(|w| w == settings::MICROSOFT) {
                off_after_recovery.push(settings::MICROSOFT.into());
            }
        }
        let alerts: Arc<dyn AlertSink> = Arc::new(AuditAlerts(Arc::clone(&self.vault)));
        let (oidc, trial) = crate::microsoft::services(self, &wanted, &store, &alerts).unzip();
        let microsoft = oidc.as_ref().is_some_and(|o| o.is_enabled());
        let methods = AuthMethods {
            saml: saml.is_some(),
            ldap: directory.is_some(),
            local: true,
            sso_label: if microsoft { wanted.label } else { label },
            microsoft,
            auto_sign_in: (saml.is_some() || microsoft) && sso.auto_sign_in,
            off_after_recovery,
        };
        let sign_in = SignIn::new(SignInParts {
            throttle: Throttle::new(ThrottleConfig::default(), Arc::clone(&clock))?,
            directory: directory.clone(),
            local: Arc::clone(&local),
            saml: saml.clone(),
            oidc,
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
            directory,
            methods,
            trial,
            store,
            slot: Arc::downgrade(&self.auth),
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

    /// Every alert of the sign-in reaches the audit, which goes on to the system log, with everything it says.
    #[test]
    fn every_alert_is_recorded_with_all_it_says() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::open(&dir.path().join("v.db"), Options::default()).unwrap();
        let ctx = Context::system("test");
        vault.init(&ctx, ShareOptions::default()).unwrap();
        let vault = Arc::new(vault);
        let sink = AuditAlerts(Arc::clone(&vault));
        let t = str::to_owned;
        let (kid, fingerprint, by) = (|| t("a-kid"), || t("a-fingerprint"), || t("an-admin"));
        let (identity, person, factor) = (|| t("an-identity"), || t("a-person"), || t("a-factor"));
        let all = [
            Alert::FactorBlocked { factor: factor() },
            Alert::FactorSlowed { factor: factor() },
            Alert::MicrosoftCodesBlocked { factor: factor() },
            Alert::WrongCodes {
                factor: factor(),
                count: 4711,
            },
            Alert::WrongPasswords {
                account: t("an-account"),
                count: 4711,
            },
            Alert::FactorEnrolled {
                person: person(),
                login: t("a-login"),
            },
            Alert::PersonsLinked {
                identity: identity(),
                person: person(),
                by: Some(by()),
            },
            Alert::PersonsUnlinked {
                identity: identity(),
                by: Some(by()),
            },
            Alert::LinkRequested {
                identity: identity(),
                person: person(),
                ends_at: 4711,
            },
            Alert::LinkRefused {
                identity: identity(),
                person: person(),
                by: by(),
            },
            Alert::SigningKeyReported {
                kid: kid(),
                fingerprint: fingerprint(),
                by: by(),
            },
            Alert::SigningKeyAccepted {
                kid: kid(),
                fingerprint: fingerprint(),
                by: vec![by()],
            },
            Alert::SigningKeyRemoved {
                kid: kid(),
                fingerprint: fingerprint(),
                by: vec![by()],
            },
            Alert::SigningKeyUnknown { kid: kid() },
            Alert::SigningKeysUnknown,
            Alert::OwnerReset {
                account: identity(),
            },
        ];
        // A new alert in sv-auth makes this list too short.
        let source = include_str!("../../sv-auth/src/alert.rs");
        assert_eq!(source.matches(" => \"").count(), all.len());
        for alert in all {
            let said = format!("{alert:?}");
            let action = format!("auth.{}", alert.code());
            sink.raise(alert);
            let filter = AuditFilter {
                action: Some(action.clone()),
                ..AuditFilter::default()
            };
            let found = vault.audit_query(&ctx, &filter, None, 10).unwrap().items;
            assert_eq!(found.len(), 1, "{action}");
            let record = format!("{:?}", found[0]);
            for word in [
                "a-kid",
                "a-fingerprint",
                "an-admin",
                "an-identity",
                "a-person",
                "a-factor",
                "an-account",
                "a-login",
                "4711",
            ] {
                assert!(
                    !said.contains(word) || record.contains(word),
                    "{action} does not say {word}"
                );
            }
        }
    }
}
