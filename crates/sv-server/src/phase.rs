//! Whether the vault is still being set up (ADR 0006). While it is, it holds nothing, and the setup code is the guard of
//! everything the first owner may need. After "Finish" the code is gone, and no way leads back.
//!
//! The vault keeps the phase in a row that is protected like a grant. A row that is lost, damaged or switched off, and a
//! vault that holds more than a setup makes, count as finished: in doubt the strict rules hold.
use crate::authstore::collection;
use crate::error::Fail;
use crate::{appliance, people, withdrawals};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Mutex, PoisonError};
use sv_auth::Table;
use sv_auth::crypto::{random_token, sha256_hex};
use sv_core::{AuditEvent, AuditFilter, Contents, Context, KvOp, SecretBytes, Vault};
use sv_types::admin::SetupStep;
use sv_types::{Outcome, SubjectKind, SystemRole};

pub const COLLECTION: &str = "setup";
const KEY: &str = "phase";
/// Of versions before the phases. It ends by itself and says nothing any more.
const OWNER_CODE: &str = "owner_code";
/// Every change of the row has this action, and no other record has it.
pub const ACTION: &str = "setup.phase";

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Phase {
    pub open: bool,
    /// Identity of the first owner. None while the owner is made anew.
    pub owner: Option<String>,
    /// The opening of the vault in which the second factor was set up.
    pub factor_in: Option<String>,
    /// The owner signed in with it in a later opening.
    pub signed_in: bool,
}

impl Phase {
    fn is(&self, step: SetupStep, opening: Option<&str>) -> bool {
        match step {
            SetupStep::Shares => true,
            SetupStep::SecondFactor => self.factor_in.is_some(),
            SetupStep::Reopened => {
                self.factor_in.is_some() && (self.signed_in || self.factor_in.as_deref() != opening)
            }
            SetupStep::SignedInAgain => self.factor_in.is_some() && self.signed_in,
        }
    }

    /// The steps that are done, in their order, and the next one.
    #[must_use]
    pub fn steps(&self, opening: Option<&str>) -> (Vec<SetupStep>, Option<SetupStep>) {
        let done: Vec<_> = STEPS
            .into_iter()
            .take_while(|s| self.is(*s, opening))
            .collect();
        let next = STEPS.get(done.len()).copied();
        (done, next)
    }

    /// A new owner or a new second factor: everything after it has to be shown again.
    pub fn factor_gone(&mut self) {
        self.factor_in = None;
        self.signed_in = false;
    }
}

const STEPS: [SetupStep; 4] = [
    SetupStep::Shares,
    SetupStep::SecondFactor,
    SetupStep::Reopened,
    SetupStep::SignedInAgain,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// No vault yet, or one whose shares nobody has given back. The setup can be repeated from its start.
    Before,
    /// Its shares are confirmed; what the vault says is known only when it is open.
    Sealed,
    Open(Phase),
    Closed,
}

/// What the vault says now. May write: a vault of an earlier version gets its row, and one that is not empty any more gets
/// a closed one, so that taking things out again opens nothing.
#[must_use]
pub fn read(vault: &Vault) -> State {
    let s = vault.status();
    if s.recovery.is_some() || s.failed {
        return State::Closed;
    }
    if !s.initialised || !s.shares_confirmed {
        return State::Before;
    }
    if s.sealed {
        return State::Sealed;
    }
    decide(vault).unwrap_or_else(|e| {
        tracing::warn!(
            code = e.code,
            "the state of the setup is not certain, so the setup counts as finished"
        );
        State::Closed
    })
}

fn decide(vault: &Vault) -> Result<State, Fail> {
    let system = Context::system("setup");
    let Some((phase, revision)) = row(vault)? else {
        let Some(owner) = never_used(vault, &system)? else {
            return Ok(State::Closed);
        };
        let phase = Phase {
            open: true,
            owner: Some(owner),
            ..Phase::default()
        };
        save(vault, &system, &phase, 0, "adopted")?;
        return Ok(State::Open(phase));
    };
    if !phase.open {
        return Ok(State::Closed);
    }
    if nothing_beyond(&vault.contents()?, phase.owner.as_deref()) {
        return Ok(State::Open(phase));
    }
    save(vault, &system, &closed(), revision, "not_empty")?;
    tracing::warn!("the vault holds more than a setup makes, so the setup is finished");
    Ok(State::Closed)
}

/// The row with its revision. One that cannot be read is an error, never "no row".
pub fn row(vault: &Vault) -> Result<Option<(Phase, u64)>, Fail> {
    let Some(item) = vault.kv_get(COLLECTION, KEY)? else {
        return Ok(None);
    };
    let phase = serde_json::from_slice(item.value.expose()).map_err(|_| Fail::record_damaged())?;
    Ok(Some((phase, item.revision)))
}

#[must_use]
pub fn closed() -> Phase {
    Phase::default()
}

/// After a recovery, whatever the row said before.
pub fn close(vault: &Vault, system: &Context) -> Result<(), Fail> {
    let mut put = op(&closed(), 0)?;
    if let KvOp::Put { expected, .. } = &mut put {
        *expected = None;
    }
    vault.kv_write(system, vec![put], vec![event("recovered")])?;
    Ok(())
}

/// `expected`: the revision that was read, 0 for no row. Somebody else's change in between is a conflict.
pub fn op(phase: &Phase, expected: u64) -> Result<KvOp, Fail> {
    let value = serde_json::to_vec(phase).map_err(|_| Fail::internal())?;
    Ok(KvOp::Put {
        collection: COLLECTION.into(),
        key: KEY.into(),
        value: SecretBytes::new(value),
        expires_at: None,
        expected: Some(expected),
    })
}

#[must_use]
pub fn event(step: &str) -> AuditEvent {
    AuditEvent::new(ACTION, Outcome::Success).detail("step", step)
}

fn save(
    vault: &Vault,
    ctx: &Context,
    phase: &Phase,
    expected: u64,
    step: &str,
) -> Result<(), Fail> {
    vault.kv_write(ctx, vec![op(phase, expected)?], vec![event(step)])?;
    Ok(())
}

/// Changes the row, or makes it when there is none.
pub fn change(
    vault: &Vault,
    ctx: &Context,
    step: &str,
    with: impl FnOnce(&mut Phase),
) -> Result<Phase, Fail> {
    let (mut phase, revision) = row(vault)?.unwrap_or_default();
    let old = phase.clone();
    with(&mut phase);
    if phase != old || revision == 0 {
        save(vault, ctx, &phase, revision, step)?;
    }
    Ok(phase)
}

/// Does the vault hold only what a setup makes: one account, one second factor, one grant?
///
/// `owner` None: a new owner is being made, so the old one or the new one may be there or not.
fn nothing_beyond(c: &Contents, owner: Option<&str>) -> bool {
    if c.secrets != 0 || c.approvals != 0 || c.grants.len() > 1 {
        return false;
    }
    let grants = c.grants.iter().all(|g| {
        g.subject_kind == SubjectKind::User
            && g.system_role == Some(SystemRole::Owner)
            && g.capabilities.is_empty()
            && g.folder.is_empty()
            && g.expires_at.is_none()
            && owner.is_none_or(|o| g.subject == o)
    });
    let (accounts, factors) = (collection(Table::LocalAccount), collection(Table::Totp));
    let lasting = crate::state::lasting();
    let (mut account_rows, mut factor_rows) = (0, 0);
    for r in &c.rows {
        if r.collection == accounts {
            account_rows += 1;
        } else if r.collection == factors {
            factor_rows += 1;
            if owner.is_some_and(|o| r.key != sha256_hex(o.as_bytes())) {
                return false;
            }
        } else {
            let known = match r.collection.as_str() {
                COLLECTION => r.key == KEY || r.key == OWNER_CODE,
                // Names of people without rights, the place in the list of the console, and notes of what is being taken.
                people::COLLECTION | appliance::COLLECTION | withdrawals::COLLECTION => true,
                // Written by the schedule, not by anybody.
                c if c == crate::controls::CHAIN.0 => true,
                // Sessions, tickets and codes end by themselves.
                other => r.ends && !lasting.iter().any(|l| l == other),
            };
            if !known {
                return false;
            }
        }
    }
    let one_owner = owner.is_none() || (account_rows == 1 && c.grants.len() == 1);
    grants && account_rows <= 1 && factor_rows <= 1 && one_owner
}

/// A vault without a row was made by an earlier version. Its setup goes on only when it is certain that nobody has used
/// it: nothing in it, and no trace of a second factor, a sign-in or an earlier phase. Gives its owner.
fn never_used(vault: &Vault, system: &Context) -> Result<Option<String>, Fail> {
    let contents = vault.contents()?;
    let [grant] = contents.grants.as_slice() else {
        return Ok(None);
    };
    let owner = grant.subject.clone();
    let factors = collection(Table::Totp);
    if !nothing_beyond(&contents, Some(&owner))
        || contents.rows.iter().any(|r| r.collection == factors)
    {
        return Ok(None);
    }
    // Without the start of the chain nobody knows what was in it.
    for action in [
        "auth.factor_enrolled",
        "auth.sign_in",
        ACTION,
        "audit.prune",
    ] {
        if happened(vault, system, action)? {
            return Ok(None);
        }
    }
    Ok(Some(owner))
}

fn happened(vault: &Vault, system: &Context, action: &str) -> Result<bool, Fail> {
    let filter = AuditFilter {
        action: Some(action.to_owned()),
        outcome: Some(Outcome::Success),
        ..AuditFilter::default()
    };
    let mut cursor = None;
    loop {
        let page = vault.audit_query(system, &filter, cursor.as_deref(), 100)?;
        if !page.items.is_empty() {
            return Ok(true);
        }
        if page.next_cursor.is_none() {
            return Ok(false);
        }
        cursor = page.next_cursor;
    }
}

/// What this process knows of the setup.
#[derive(Default)]
pub struct Watch {
    open: AtomicBool,
    /// This process has seen the vault in use. Then no file can open the setup again while the vault is sealed.
    finished: AtomicBool,
    /// A name for the time from one opening of the vault to the next. A restart has another one.
    opening: Mutex<Option<String>>,
}

impl Watch {
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.open.load(SeqCst)
    }

    /// A sealed vault does not say in which phase it is. Then what this process has seen counts, and after a start the
    /// code file, which a vault in use does not have.
    pub(crate) fn follow(&self, state: &State, has_code: impl FnOnce() -> bool) {
        let open = match state {
            State::Before | State::Open(_) => true,
            State::Sealed => !self.finished.load(SeqCst) && has_code(),
            State::Closed => false,
        };
        if !matches!(state, State::Sealed) {
            self.finished.store(!open, SeqCst);
        }
        self.open.store(open, SeqCst);
    }

    /// Call when the vault was opened or sealed.
    pub(crate) fn opened(&self, sealed: bool) -> Result<(), Fail> {
        let mut now = self.opening.lock().unwrap_or_else(PoisonError::into_inner);
        if sealed {
            *now = None;
        } else if now.is_none() {
            *now = Some(random_token()?.expose().to_owned());
        }
        Ok(())
    }

    #[must_use]
    pub fn opening(&self) -> Option<String> {
        let now = self.opening.lock().unwrap_or_else(PoisonError::into_inner);
        now.clone()
    }
}

/// The name of a step as the interface knows it.
#[must_use]
pub fn name(step: SetupStep) -> &'static str {
    match step {
        SetupStep::Shares => "shares",
        SetupStep::SecondFactor => "second_factor",
        SetupStep::Reopened => "reopened",
        SetupStep::SignedInAgain => "signed_in_again",
    }
}
