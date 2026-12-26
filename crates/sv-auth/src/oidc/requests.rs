//! Links that wait for an administrator, because the name at Microsoft is not the one in the directory.
//! Such a request opens nothing. It names one Microsoft account and one directory account, and only this
//! pair can be confirmed.
use crate::clock::Clock;
use crate::error::AuthError;
use crate::principal::Principal;
use crate::store::{Store, Table, decode, load, save_new};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Long enough for a weekend.
pub const LINK_REQUEST_TTL_MS: i64 = 3 * 24 * 60 * 60_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Request {
    pub microsoft: Principal,
    /// Without groups.
    pub account: Principal,
    at: i64,
}

/// For the page of the administrator. The names are what the two sides say and prove nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRequest {
    /// Identity of the Microsoft account: tenant and object id.
    pub microsoft: String,
    /// None: missing, or not a plain ASCII name.
    pub microsoft_name: Option<String>,
    pub microsoft_display: String,
    /// Identity of the directory account: directory and objectGUID.
    pub account: String,
    pub account_login: String,
    pub account_mail: Option<String>,
    pub account_display: String,
    pub requested_at: i64,
    pub ends_at: i64,
}

impl Request {
    fn answers_to(&self, key: &str) -> bool {
        self.microsoft.answers_to(key) || self.account.answers_to(key)
    }

    fn view(self) -> LinkRequest {
        LinkRequest {
            microsoft_name: self.microsoft.microsoft.and_then(|m| m.name),
            microsoft: self.microsoft.id,
            microsoft_display: self.microsoft.display,
            account: self.account.id,
            account_login: self.account.login,
            account_mail: self.account.mail,
            account_display: self.account.display,
            requested_at: self.at,
            ends_at: self.at + LINK_REQUEST_TTL_MS,
        }
    }
}

pub(crate) struct Requests {
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
}

/// No identity holds a line break.
fn key_of(microsoft: &str, account: &str) -> String {
    format!("{microsoft}\n{account}")
}

impl Requests {
    pub(super) fn new(store: Arc<dyn Store>, clock: Arc<dyn Clock>) -> Self {
        Self { store, clock }
    }

    /// In place of every older one for the same directory account, so there is one for each person at most.
    /// Returns the end.
    pub(crate) fn put(&self, microsoft: &Principal, account: &Principal) -> Result<i64, AuthError> {
        self.forget(&account.id)?;
        let at = self.clock.now_ms();
        let mut account = account.clone();
        account.groups.clear();
        let key = key_of(&microsoft.id, &account.id);
        let request = Request {
            microsoft: microsoft.clone(),
            account,
            at,
        };
        let end = at + LINK_REQUEST_TTL_MS;
        // False: the same person asked for the same at the same moment, which is as good.
        let _ = save_new(
            &*self.store,
            Table::LinkRequest,
            &key,
            &request,
            Some(end),
            at,
        )?;
        Ok(end)
    }

    pub(crate) fn get(&self, microsoft: &str, account: &str) -> Result<Option<Request>, AuthError> {
        let (key, now) = (key_of(microsoft, account), self.clock.now_ms());
        Ok(load(&*self.store, Table::LinkRequest, &key, now)?)
    }

    /// Of two callers one gets it.
    pub(crate) fn take(
        &self,
        microsoft: &str,
        account: &str,
    ) -> Result<Option<Request>, AuthError> {
        let (key, now) = (key_of(microsoft, account), self.clock.now_ms());
        let raw = self.store.take(Table::LinkRequest, &key, now)?;
        Ok(raw.map(|b| decode(&b)).transpose()?)
    }

    fn all(&self) -> Result<Vec<(String, Request)>, AuthError> {
        let all = self.store.list(Table::LinkRequest, self.clock.now_ms())?;
        all.into_iter()
            .map(|(key, raw)| Ok((key, decode(&raw)?)))
            .collect()
    }

    pub(crate) fn list(&self) -> Result<Vec<LinkRequest>, AuthError> {
        Ok(self.all()?.into_iter().map(|(_, r)| r.view()).collect())
    }

    /// Drops everything that rests on an identity, a person or a signing key.
    pub(crate) fn forget(&self, key: &str) -> Result<(), AuthError> {
        for (id, request) in self.all()? {
            if request.answers_to(key) {
                self.store
                    .take(Table::LinkRequest, &id, self.clock.now_ms())?;
            }
        }
        Ok(())
    }
}
