//! The setting "sign_in": passwords only for the emergency accounts, and a second factor that is seen in the signed
//! answer of the identity provider.
use crate::error::Fail;
use crate::settings::{self, SIGN_IN};
use crate::state::App;
use crate::{microsoft, people};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use sv_auth::signin::{OnlyProvider, Proved, SignInPolicy};
use sv_core::{Context, Vault};
use sv_types::{AuthMethod, SecondFactorRule, SignInRules, SystemRole};

const MAX_ACR_VALUES: usize = 10;

#[derive(Default, Serialize, Deserialize)]
pub struct Stored {
    #[serde(flatten)]
    pub rules: SignInRules,
    /// When "only the provider" was switched on, 0 while it is off. Sessions kept at that moment stay.
    #[serde(default)]
    pub since: i64,
}

/// No record: nothing is switched on. A record that cannot be read, or that a recovery left unconfirmed: nobody
/// knows what was set, so both rules hold.
pub fn load(vault: &Vault) -> Result<Stored, Fail> {
    let unproven = vault.unproven_collection(&Context::system("settings"))?;
    let listed = unproven
        .iter()
        .any(|r| r.collection == settings::COLLECTION && r.item.key == SIGN_IN);
    let unconfirmed = listed && vault.kv_get(settings::COLLECTION, SIGN_IN)?.is_none();
    if settings::is_damaged::<Stored>(vault, SIGN_IN)? || unconfirmed {
        return Ok(Stored {
            rules: SignInRules {
                only_provider: true,
                second_factor: SecondFactorRule::Proved,
                acr_values: Vec::new(),
            },
            since: 0,
        });
    }
    Ok(settings::get(vault, SIGN_IN)?.unwrap_or_default())
}

#[must_use]
pub fn policy(vault: &Arc<Vault>, stored: &Stored) -> SignInPolicy {
    let rules = &stored.rules;
    SignInPolicy {
        only_provider: rules.only_provider.then(|| OnlyProvider {
            since: stored.since,
            owners: microsoft::by_role(vault),
        }),
        proved: (rules.second_factor == SecondFactorRule::Proved).then(|| Proved {
            classes: rules.acr_values.clone(),
        }),
    }
}

pub fn check(rules: &SignInRules) -> Result<(), Fail> {
    let good = |v: &String| !v.is_empty() && v.len() <= 256 && !v.chars().any(char::is_control);
    if rules.acr_values.len() > MAX_ACR_VALUES || !rules.acr_values.iter().all(good) {
        return Err(Fail::invalid_because(
            "At most 10 authentication context values, each of 1 to 256 characters.",
        ));
    }
    Ok(())
}

/// What stands in the way of "only the provider": "no_provider", "no_administrator".
pub fn missing(app: &App) -> Result<Vec<String>, Fail> {
    let auth = app.auth()?;
    let mut missing = Vec::new();
    if !auth.methods.saml && !auth.methods.microsoft {
        missing.push("no_provider".to_owned());
    }
    // Somebody who has had a session through the provider that is set up now: proof that this way leads in.
    for known in people::all(&app.vault)? {
        if known.method != AuthMethod::Saml
            || known.last_seen.is_none()
            || !auth.sign_in.takes_from_source_of(&known.id)?
        {
            continue;
        }
        let roles = people::roles(app, &known.id)?;
        if roles.contains(&SystemRole::Owner) || roles.contains(&SystemRole::Admin) {
            return Ok(missing);
        }
    }
    missing.push("no_administrator".to_owned());
    Ok(missing)
}

/// True while passwords are for emergencies only: then the last provider stays on.
pub fn only_provider(app: &App) -> Result<bool, Fail> {
    Ok(load(&app.vault)?.rules.only_provider)
}

pub const LAST_PROVIDER: &str = "Only the identity provider may be used to sign in: switch that off first, then the \
                                 provider.";
