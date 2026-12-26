//! Microsoft sign-in with an existing app registration: cases O1 to P29 of docs/tests/sv-auth.md.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod fixture;
mod flow;
mod half_way;
mod keys;
mod keys_now;
mod keys_owner;
mod lost;
mod person;
mod person_ends;
mod token;
mod waiting;

use fixture::*;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use sv_auth::crypto::random_token;
use sv_auth::ldap::{AccountGate, PasswordDirectory};
use sv_auth::{AuthError, Principal, Refusal, Secret};
use sv_types::AuthMethod;

#[derive(Clone)]
pub struct Account {
    pub id: String,
    pub groups: Vec<String>,
    /// Some: the directory does not let the account in.
    pub closed: Option<Refusal>,
    pub mail: Option<String>,
}

/// Accounts by name, all with one password.
pub struct Directory {
    pub name: String,
    pub accounts: Mutex<HashMap<String, Account>>,
    pub down: AtomicBool,
    pub password: Secret,
    /// Runs once while the directory is asked for an account, and may change the answer.
    pub meanwhile: Mutex<Option<Meanwhile>>,
}

type Meanwhile = Box<dyn FnOnce(&mut Principal) + Send>;

impl Directory {
    pub fn new() -> Arc<Self> {
        let account = |n: &str| Account {
            id: format!("ldap:corp.test|{n}"),
            groups: vec![format!("cn={n}-team,dc=corp,dc=test")],
            closed: None,
            mail: None,
        };
        let names = ["ann", "bob", "carl", "dora"];
        Arc::new(Self {
            name: "corp.test".into(),
            accounts: Mutex::new(names.map(|n| (n.to_owned(), account(n))).into()),
            down: AtomicBool::new(false),
            password: random_token().unwrap(),
            meanwhile: Mutex::default(),
        })
    }

    pub fn change(&self, name: &str, f: impl FnOnce(&mut Account)) {
        f(self.accounts.lock().unwrap().get_mut(name).unwrap());
    }

    fn answer(&self, found: Option<(String, Account)>) -> Result<Principal, AuthError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(AuthError::Unavailable("ldap_connection"));
        }
        let (name, a) = found.ok_or(Refusal::UnknownAccount)?;
        if let Some(why) = a.closed {
            return Err(why.into());
        }
        let login = format!("{name}@corp.test");
        let who = Principal::new(a.id, AuthMethod::Ldap, login, name, a.groups);
        Ok(Principal {
            mail: a.mail,
            ..who
        })
    }
}

type Answer<'a> = Pin<Box<dyn Future<Output = Result<Principal, AuthError>> + Send + 'a>>;

impl PasswordDirectory for Directory {
    fn directory_id(&self) -> &str {
        &self.name
    }

    fn check<'a>(
        &'a self,
        username: &'a str,
        password: &'a Secret,
        gate: &'a dyn AccountGate,
    ) -> Answer<'a> {
        let found = self.accounts.lock().unwrap().get(username).cloned();
        let closed = found.as_ref().is_some_and(|a| !gate.admit(&a.id));
        let answer = self.answer(found.map(|a| (username.to_owned(), a)));
        let good = self.password.matches(password.expose());
        Box::pin(async move {
            match answer {
                Err(e @ AuthError::Unavailable(_)) => Err(e),
                _ if closed => Err(Refusal::AccountThrottled.into()),
                Ok(_) if !good => Err(Refusal::BadCredentials.into()),
                other => other,
            }
        })
    }

    fn look_up<'a>(&'a self, identity: &'a str) -> Answer<'a> {
        let accounts = self.accounts.lock().unwrap();
        let found = accounts.iter().find(|(_, a)| a.id == identity);
        let found = found.map(|(n, a)| (n.clone(), a.clone()));
        drop(accounts);
        let mut answer = self.answer(found);
        // No lock is held while it runs: it may ask the directory itself.
        let meanwhile = answer
            .is_ok()
            .then(|| self.meanwhile.lock().unwrap().take());
        if let (Ok(who), Some(run)) = (&mut answer, meanwhile.flatten()) {
            run(who);
        }
        Box::pin(async move { answer })
    }
}
