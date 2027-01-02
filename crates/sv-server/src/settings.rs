//! Settings kept in the vault, one JSON record per name. Checks of the content belong to the route that changes it.
use crate::error::Fail;
use serde::{Serialize, de::DeserializeOwned};
use sv_auth::saml::SamlService;
use sv_core::{AuditEvent, Context, KvOp, SecretBytes, Vault};
use sv_types::{SamlSettings, SessionSettings, SsoSettings};

pub const COLLECTION: &str = "settings";
pub const SAML: &str = "saml";
pub const SSO: &str = "sso";
pub const LDAP: &str = "ldap";
pub const SESSION: &str = "session";
pub const SYSLOG: &str = "syslog";
pub const MICROSOFT: &str = "microsoft";
/// Not a setting: the last test sign-in that passed.
pub const MICROSOFT_TEST: &str = "microsoft-test";
/// Not a setting: what the last test of the directory said about its service account.
pub const LDAP_TEST: &str = "ldap-test";
pub const BACKUP: &str = "backup";
pub const SIGN_IN: &str = "sign_in";
/// Not a setting: a recovery knew that a record is gone and nobody can say which one. While this stands, a setting that is
/// not there is damaged, not "never set". An owner removes it on the list of the recovery.
pub const MAY_BE_LOST: &str = "may-be-lost";

pub fn get<T: DeserializeOwned>(vault: &Vault, name: &str) -> Result<Option<T>, Fail> {
    match vault.kv_get(COLLECTION, name)? {
        None if vault.kv_get(COLLECTION, MAY_BE_LOST)?.is_some() => Err(Fail::record_damaged()),
        None => Ok(None),
        Some(item) => serde_json::from_slice(item.value.expose())
            .map(Some)
            .map_err(|_| {
                tracing::error!(name, "a stored setting cannot be read");
                Fail::internal()
            }),
    }
}

/// Like [`get`], but a record that cannot be read counts as none, so the page can save a new one and the other ways to
/// sign in go on. [`get`] has written it to the log.
pub fn readable<T: DeserializeOwned>(vault: &Vault, name: &str) -> Result<Option<T>, Fail> {
    match get(vault, name) {
        Err(f) if f.damaged() => Ok(None),
        other => other,
    }
}

/// For the time in which the settings of the sessions are damaged: short, and still enough to repair them.
pub const STRICT_SESSION: SessionSettings = SessionSettings {
    idle_minutes: 5,
    absolute_hours: 1,
    step_up_minutes: 5,
};

/// Is there a record that cannot be read? Then nobody knows what was set, which is not the same as nothing.
pub fn is_damaged<T: DeserializeOwned>(vault: &Vault, name: &str) -> Result<bool, Fail> {
    match get::<T>(vault, name) {
        Ok(_) => Ok(false),
        Err(f) if f.damaged() => Ok(true),
        Err(f) => Err(f),
    }
}

/// While the record is damaged nobody is sent on without a click: that may be what it said.
pub fn sso(vault: &Vault) -> Result<SsoSettings, Fail> {
    if is_damaged::<SsoSettings>(vault, SSO)? {
        return Ok(SsoSettings {
            auto_sign_in: false,
        });
    }
    Ok(get(vault, SSO)?.unwrap_or_default())
}

#[must_use]
pub fn tolerance_ms(s: &SamlSettings) -> i64 {
    i64::from(s.step_up_tolerance_seconds) * 1000
}

/// To be called by the route that saves the SAML settings: a wrong tolerance would switch SAML off.
pub fn check_saml(s: &SamlSettings) -> Result<(), Fail> {
    SamlService::check_step_up_tolerance(tolerance_ms(s))
        .map(drop)
        .map_err(|_| Fail::invalid_because("The clock tolerance is 0 to 120 seconds."))
}

/// The change and its audit record are one transaction.
pub fn put<T: Serialize>(
    vault: &Vault,
    ctx: &Context,
    name: &str,
    value: &T,
    event: AuditEvent,
) -> Result<(), Fail> {
    vault.kv_write(ctx, vec![op(name, value)?], vec![event])?;
    Ok(())
}

pub fn op<T: Serialize>(name: &str, value: &T) -> Result<KvOp, Fail> {
    let bytes = serde_json::to_vec(value).map_err(|_| Fail::internal())?;
    Ok(KvOp::Put {
        collection: COLLECTION.into(),
        key: name.into(),
        value: SecretBytes::new(bytes),
        expires_at: None,
        expected: None,
    })
}
