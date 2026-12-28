//! The step on the console for an owner who lost the phone or the password (ADR 0006): enough shares, the name of an
//! emergency account that has the role owner, and a new password. It ends the old password, the second factor and the
//! sessions of that one account. Nothing else of the vault changes, and the vault stays open all the time.
use crate::authstore::{Change, audited};
use crate::error::{Fail, admin_fail};
use crate::identity::local_id;
use crate::setup::{try_owner, wait};
use crate::state::App;
use crate::ways_back;
use sv_auth::{Secret, Table};
use sv_core::{AuditEvent, Context};
use sv_types::Outcome;
use sv_types::recovery::{Recovered, ResetOwnerRequest};
use zeroize::Zeroizing;

const ACTION: &str = "owner.reset";

/// Every step may be the last one before a stop: the shares, the name and a password again bring it to its end.
pub fn accept(app: &App, mut input: ResetOwnerRequest) -> Result<Recovered, Fail> {
    let shares = std::mem::take(&mut input.shares);
    let shares: Vec<_> = shares.into_iter().map(Zeroizing::new).collect();
    let password = Zeroizing::new(std::mem::take(&mut input.owner_password));
    let _accounts = app.accounts();
    let _life = app.life();
    let owners = ways_back::open(app)?.owners?;
    let system = Context::system("console");
    let auth = app.auth()?;
    let given: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
    // Both are always asked, so that the time says nothing either.
    let proven = app.vault.proves_shares(&given).is_ok();
    let name = input.owner_username.trim();
    let owner = owners
        .into_iter()
        .find(|o| o.username.eq_ignore_ascii_case(name));
    let Some(owner) = owner.filter(|_| proven) else {
        // Without the name: whoever typed it may have typed something else into the wrong field.
        app.refused(&system, AuditEvent::new(ACTION, Outcome::Denied));
        // One answer for wrong shares, a wrong name, and a name that is no such owner: nobody learns names here.
        return Err(Fail::owner_not_proven());
    };
    try_owner(
        &app.hooks,
        &owner.username,
        Secret::new(password.to_string()),
    )?;

    let id = local_id(&owner.id);
    // First of all: what follows is never done without the word about it.
    auth.sign_in.owner_was_reset(&id);
    let event = |what: &str| {
        AuditEvent::new(ACTION, Outcome::Success)
            .target(&id, Some(&owner.username))
            .detail("changed", what)
    };
    let to = Change::Put(Table::LocalAccount);
    audited(app, &system, to, event("password"), || {
        wait(
            auth.sign_in
                .set_local_password(&owner.username, Secret::new(password.to_string())),
        )
        .map_err(admin_fail)
    })?;
    let to = Change::Delete(Table::Totp);
    audited(app, &system, to, event("second_factor"), || {
        auth.sign_in.reset_factor(&id)
    })?;
    auth.sign_in.withdraw(&id)?;
    let code = auth.sign_in.issue_enrol_code(&id)?;
    tracing::warn!("an owner got a new password with shares on the console");
    Ok(Recovered {
        owner_username: owner.username,
        enrol_code: code.expose().to_owned(),
        off: 0,
    })
}
