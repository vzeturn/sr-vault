//! The route table. One module per resource, each with its own `ROUTES`.
use crate::dispatch::Req;
use crate::error::Fail;
use crate::limits::Pool;
use crate::state::App;
use axum::http::Method;
use axum::response::Response;
use std::sync::Arc;
use sv_types::SystemRole;

pub mod access_requests;
pub mod accounts;
pub mod app;
pub mod approvals;
pub mod audit;
pub mod auth;
pub mod backup;
pub mod brand;
pub mod config_changes;
pub mod controls;
pub mod dashboard;
mod directory_check;
pub mod evidence;
pub mod grants;
pub mod machines;
pub mod metrics;
pub mod microsoft;
pub mod network;
pub mod notices;
mod outside;
pub mod persons;
pub mod readiness;
pub mod recovery;
pub mod reviews;
pub mod rotation;
pub mod secret_labels;
pub mod secret_rules;
pub mod secrets;
pub mod services;
pub mod settings;
pub mod setup;
pub mod sign_in;
pub mod system;
pub mod tls;
pub mod use_in_code;
pub mod uses;

pub(crate) use accounts::remove_without_rights as remove_account;

/// Who may call. The text says why nothing more is asked here; every other check is in the handler or in `sv-core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// No identity.
    Open(&'static str),
    /// Any signed-in person.
    Person(&'static str),
    /// A signed-in person with one of these roles. A refusal is written to the audit chain.
    Roles(&'static [SystemRole]),
    /// A machine with a token from POST /auth/machine.
    Machine(&'static str),
    /// Every request carries its own AWS signature, which the handler checks.
    Signed(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audit {
    /// Every success leaves a record of this action with the id of the request.
    Record(&'static str),
    /// Leaves none, for this reason.
    Read(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    None,
    /// At most so many bytes.
    Json(usize),
    /// Form of a browser, for the answer of the SAML identity provider.
    Form(usize),
    /// Goes to a file ([`Req::upload`]) and may take long. Without an identity only behind a [`Route::before`].
    Upload(u64),
    /// The same for a backup that is brought back. It stays, and may be larger than the memory, so it goes to the disk
    /// of the vault and leaves the reserve there.
    Restore(u64),
}

/// For small requests, above all those without an identity.
pub const SMALL: usize = 16 * 1024;
/// SPEC section 9.
pub const NORMAL: usize = 1024 * 1024;

pub type Handler = fn(&Arc<App>, &Req) -> Result<Response, Fail>;
/// Looks at the head of a request before a byte of its body is taken.
pub type Before = fn(&App, &Req) -> Result<(), Fail>;

pub struct Route {
    pub method: Method,
    pub path: &'static str,
    pub pool: Pool,
    pub access: Access,
    /// Asks for a second factor of the last minutes.
    pub step_up: bool,
    /// Also works before the setup and while the vault is sealed.
    pub while_sealed: bool,
    /// Also works while the vault is being set up. Every other route is closed until the owner has finished.
    pub in_setup: bool,
    /// Reads the whole vault or chain: gets the time of an upload.
    pub slow: bool,
    /// A page calls it by itself in the background: the call keeps no session alive.
    pub background: bool,
    pub audit: Audit,
    pub body: Body,
    /// For calls that name nobody whom the server could check before their body, see [`Route::before`]. Every open route
    /// that takes a file has one.
    pub before: Option<Before>,
    pub run: Handler,
}

impl Route {
    const fn new(method: Method, path: &'static str, access: Access, run: Handler) -> Self {
        Self {
            method,
            path,
            pool: Pool::Ui,
            access,
            step_up: false,
            while_sealed: false,
            in_setup: false,
            slow: false,
            background: false,
            audit: Audit::Read("shows no value"),
            body: Body::None,
            before: None,
            run,
        }
    }
    pub const fn get(path: &'static str, access: Access, run: Handler) -> Self {
        Self::new(Method::GET, path, access, run)
    }
    /// A POST without a body. Every change names the action that it writes to the audit chain.
    pub const fn post(
        path: &'static str,
        access: Access,
        action: &'static str,
        run: Handler,
    ) -> Self {
        Self::new(Method::POST, path, access, run).record(action)
    }
    pub const fn put(
        path: &'static str,
        access: Access,
        action: &'static str,
        run: Handler,
    ) -> Self {
        Self::new(Method::PUT, path, access, run)
            .record(action)
            .json(NORMAL)
    }
    pub const fn delete(
        path: &'static str,
        access: Access,
        action: &'static str,
        run: Handler,
    ) -> Self {
        Self::new(Method::DELETE, path, access, run).record(action)
    }
    const fn with_body(mut self, body: Body) -> Self {
        self.body = body;
        self
    }
    pub const fn json(self, max: usize) -> Self {
        self.with_body(Body::Json(max))
    }
    pub const fn form(self, max: usize) -> Self {
        self.with_body(Body::Form(max))
    }
    pub const fn upload(self, max: u64) -> Self {
        self.with_body(Body::Upload(max))
    }
    pub const fn restore(self, max: u64) -> Self {
        self.with_body(Body::Restore(max))
    }
    pub const fn pool(mut self, pool: Pool) -> Self {
        self.pool = pool;
        self
    }
    /// What an open route can see from the head alone. A body costs a place and memory, so nobody gets them for
    /// nothing. Used only for [`Access::Open`] and [`Access::Signed`]; for everybody else the identity comes first.
    pub const fn before(mut self, check: Before) -> Self {
        self.before = Some(check);
        self
    }
    pub const fn step_up(mut self) -> Self {
        self.step_up = true;
        self
    }
    pub const fn while_sealed(mut self) -> Self {
        self.while_sealed = true;
        self
    }
    pub const fn in_setup(mut self) -> Self {
        self.in_setup = true;
        self
    }
    pub const fn slow(mut self) -> Self {
        self.slow = true;
        self
    }
    pub const fn background(mut self) -> Self {
        self.background = true;
        self
    }
    pub const fn record(mut self, action: &'static str) -> Self {
        self.audit = Audit::Record(action);
        self
    }
    pub const fn no_record(mut self, why: &'static str) -> Self {
        self.audit = Audit::Read(why);
        self
    }

    /// Served on the listener that asks for client certificates.
    #[must_use]
    pub fn for_applications(&self) -> bool {
        matches!(self.access, Access::Machine(_) | Access::Signed(_))
            || matches!(self.path, "/api/v1/auth/machine" | "/api/v1/health")
    }
}

/// All tables. A new resource adds one line.
fn tables() -> [&'static [Route]; 37] {
    [
        system::ROUTES,
        setup::ROUTES,
        recovery::ROUTES,
        auth::ROUTES,
        secrets::ROUTES,
        secret_labels::ROUTES,
        secret_rules::ROUTES,
        use_in_code::ROUTES,
        uses::ROUTES,
        app::ROUTES,
        access_requests::ROUTES,
        config_changes::ROUTES,
        approvals::ROUTES,
        grants::ROUTES,
        machines::ROUTES,
        accounts::ROUTES,
        persons::ROUTES,
        reviews::ROUTES,
        audit::ROUTES,
        backup::ROUTES,
        brand::ROUTES,
        controls::ROUTES,
        evidence::ROUTES,
        dashboard::ROUTES,
        notices::ROUTES,
        metrics::ROUTES,
        settings::ROUTES,
        network::ROUTES,
        sign_in::ROUTES,
        microsoft::ROUTES,
        tls::ROUTES,
        services::ROUTES,
        rotation::ROUTES,
        crate::aws::ROUTES,
        outside::ROUTES,
        directory_check::ROUTES,
        readiness::ROUTES,
    ]
}

pub fn all() -> impl Iterator<Item = &'static Route> {
    tables().into_iter().flatten()
}
