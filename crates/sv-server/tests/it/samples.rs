//! A server in use, with people in every role that the tests need.
use crate::idp::Idp;
use crate::people::{Directory, Person};
use crate::support::{OPEN_LONG_ENOUGH_MS, OWNER, PASSWORD, Server, clock, config, hooks};
use redb::backends::InMemoryBackend;
use serde_json::{Value, json};
use std::sync::Arc;
use sv_auth::clock::ManualClock;
use sv_core::{AuditEvent, Context, Options, Vault};
use sv_server::config::Config;
use sv_server::state::App;
use sv_server::state::Hooks;
use sv_types::{Capability, Outcome, SystemRole};

/// A server in use: people with their roles. Everything is made up.
pub struct World {
    pub s: Server,
    pub idp: Idp,
    pub owner: Person,
    pub admin: Person,
    /// Has "reveal" on erp, and no role.
    pub bob: Person,
    /// The shares of this vault.
    pub shares: Vec<String>,
}

/// Password of the account that looks people up in the directory.
pub const BIND_PASSWORD: &str = "planted-bind-password";
pub fn ldap() -> Value {
    let ca = rcgen::generate_simple_self_signed(vec!["dc1.corp.example".into()]).unwrap();
    json!({ "mode": "always", "urls": ["ldaps://127.0.0.1:1"], "start_tls": false, "ca_pem": ca.cert.pem(),
        "bind_dn": "CN=svc,DC=corp,DC=example", "bind_password": BIND_PASSWORD, "base_dn": "DC=corp,DC=example",
        "user_filter": "(sAMAccountName={user})", "group_base_dn": "" })
}

/// The server of these tests with other settings and another time.
pub async fn start_as(change: impl FnOnce(&mut Config), clock: Arc<ManualClock>) -> Server {
    start(change, |_| {}, clock).await
}

async fn start(
    change: impl FnOnce(&mut Config),
    set: impl FnOnce(&mut Hooks),
    clock: Arc<ManualClock>,
) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config(&dir);
    change(&mut config);
    let mut hooks = hooks(&clock);
    hooks.directory = Some(Arc::new(Directory));
    hooks.rotate = Some(Arc::new(|_, _, _| Ok(())));
    hooks.machine = Some(Arc::new(crate::setting_up::TestMachine::of(clock.clone())));
    set(&mut hooks);
    let options = Options {
        clock: {
            let clock = clock.clone();
            Arc::new(move || sv_auth::Clock::now_ms(&*clock))
        },
        lasting: sv_server::state::lasting(),
        ..Options::default()
    };
    let db = redb::Database::builder()
        .create_with_backend(InMemoryBackend::new())
        .unwrap();
    sv_server::tls::private_dir(&config.data_dir).unwrap();
    let vault = Vault::from_database(db, options).unwrap();
    sv_server::setup::prepare_code(&config.data_dir, &vault)
        .1
        .unwrap();
    let app = App::with_vault(config, hooks, vault).unwrap();
    Server::from_app(app, clock, dir).await
}

impl World {
    pub async fn new() -> Self {
        Self::with(|_| {}).await
    }
    pub async fn with(change: impl FnOnce(&mut Config)) -> Self {
        Self::on(start_as(change, clock()).await).await
    }
    pub async fn hooked(set: impl FnOnce(&mut Hooks)) -> Self {
        Self::on(start(|_| {}, set, clock()).await).await
    }
    /// Fills a new server. It needs the directory of these tests.
    pub async fn on(s: Server) -> Self {
        let code = s.setup_code();
        let shares = s.set_up().await;
        let idp = Idp::new();
        let app = s.app();
        let ctx = Context::system("test");
        let event = AuditEvent::new("settings.saml", Outcome::Success);
        sv_server::settings::put(&app.vault, &ctx, "saml", &idp.settings(), event).unwrap();
        app.reload_auth().unwrap();

        let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
        let (admin, bob) = (s.person("admin").await, s.person("bob").await);
        s.give_role(&admin, SystemRole::Admin);
        use Capability::{List, Manage, Reveal, Rotate, Write};
        s.give(&owner, "/", &[List, Reveal, Write, Rotate, Manage]);
        s.give(&admin, "erp", &[List, Manage]);
        s.give(&bob, "erp", &[List, Reveal]);
        s.clock.advance(OPEN_LONG_ENOUGH_MS);
        Self {
            s,
            idp,
            owner,
            admin,
            bob,
            shares,
        }
    }
}
