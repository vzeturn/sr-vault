//! One call for every route of the table, with everything it needs. The walks in table.rs use them: a new route
//! without a sample here fails there.
use crate::auth::to_idp;
use crate::aws::{self, Key};
use crate::idp::Idp;
use crate::people::{DIRECTORY_PASSWORD, Directory, Person, cookie, ldap_id};
use crate::support::{
    Client, OPEN_LONG_ENOUGH_MS, OWNER, PASSWORD, Reply, Server, clock, config, hooks,
};
use hyper::Method;
use hyper::body::Bytes;
use redb::{BackendError, StorageBackend, backends::InMemoryBackend};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use sv_core::{AuditEvent, Context, Options, Vault};
use sv_server::state::App;
use sv_types::{Capability, Outcome, SubjectKind, SystemRole};

/// A disk in memory that can stop to accept changes.
#[derive(Debug, Default, Clone)]
pub struct Disk(Arc<InMemoryBackend>, Arc<AtomicBool>);
impl Disk {
    pub fn fail(&self) {
        self.1.store(true, SeqCst);
    }
    fn ok(&self) -> Result<(), BackendError> {
        if self.1.load(SeqCst) {
            return Err(BackendError::Io(std::io::Error::other("disk failure")));
        }
        Ok(())
    }
}
impl StorageBackend for Disk {
    fn len(&self) -> Result<u64, BackendError> {
        self.0.len()
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        self.0.read(offset, out)
    }
    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        self.ok()?;
        self.0.set_len(len)
    }
    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        self.ok()?;
        self.0.write(offset, data)
    }
    fn sync_data(&self) -> Result<(), BackendError> {
        self.ok()?;
        self.0.sync_data()
    }
}

/// A server in use: people with every role, a machine, secrets, a waiting request. Everything is made up.
pub struct World {
    pub s: Server,
    pub disk: Disk,
    pub idp: Idp,
    pub shares: Vec<String>,
    pub owner: Person,
    pub admin: Person,
    pub operator: Person,
    pub auditor: Person,
    /// Has "reveal" on erp, and no role.
    pub bob: Person,
    pub machine: Client,
    pub machine_id: String,
    /// For the AWS endpoint.
    pub key: Key,
    pub machine_sign_in: Value,
    pub secret: String,
    deleted: String,
    approval: String,
    grant: String,
    account: String,
    /// Must never be seen in a log.
    pub planted: Vec<String>,
}

/// The value in the secret erp/db.
pub const VALUE: &str = "planted-value-4711";

pub const LOGO: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 9 9"><path d="M0 0h9v9z" fill="#112233"/></svg>"##;
pub const LOGO_PATH: &str = "/api/v1/settings/brand/assets/logo-light";
pub fn brand(accent: &str) -> Value {
    json!({ "product_name": "Made Up", "organisation": "Made Up Ltd",
        "colours": { "accent": accent, "ink": "#152b39", "action": "#0082c4" } })
}

/// Password of the account that looks people up in the directory.
pub const BIND_PASSWORD: &str = "planted-bind-password";
pub fn ldap() -> Value {
    let ca = rcgen::generate_simple_self_signed(vec!["dc1.corp.example".into()]).unwrap();
    json!({ "mode": "always", "urls": ["ldaps://127.0.0.1:1"], "start_tls": false, "ca_pem": ca.cert.pem(),
        "bind_dn": "CN=svc,DC=corp,DC=example", "bind_password": BIND_PASSWORD, "base_dn": "DC=corp,DC=example",
        "user_filter": "(sAMAccountName={user})", "group_base_dn": "" })
}
pub fn syslog(port: u16, ca: &str) -> Value {
    json!({ "enabled": true, "host": "localhost", "port": port, "ca_pem": ca })
}

pub fn input(name: &str) -> Value {
    json!({ "name": name, "kind": "login", "sensitivity": "normal", "description": "", "tags": {},
        "expires_at": null, "require_reason": false, "require_approval": false,
        "values": { "username": "sql-app", "password": VALUE } })
}
pub fn machine_input(name: &str) -> Value {
    json!({ "name": name, "allowed_cidrs": ["127.0.0.0/8"], "cert_fingerprints": [], "token_ttl_secs": 3600,
        "enabled": true })
}
fn account(name: &str) -> Value {
    json!({ "username": name, "display": "Made Up", "roles": ["owner"], "password": "another made up password",
        "enabled": true })
}

pub async fn on_disk(disk: &Disk) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let (config, clock) = (config(&dir), clock());
    let mut hooks = hooks(&clock);
    hooks.directory = Some(Arc::new(Directory));
    hooks.rotate = Some(Arc::new(|_, _, _| Ok(())));
    let options = Options {
        clock: {
            let clock = clock.clone();
            Arc::new(move || sv_auth::Clock::now_ms(&*clock))
        },
        ..Options::default()
    };
    let db = redb::Database::builder()
        .create_with_backend(disk.clone())
        .unwrap();
    sv_server::tls::private_dir(&config.data_dir).unwrap();
    let vault = Vault::from_database(db, options).unwrap();
    sv_server::setup::prepare_code(&config.data_dir, &vault).unwrap();
    let app = App::with_vault(config, hooks, vault).unwrap();
    Server::from_app(app, clock, dir).await
}

impl World {
    pub async fn new() -> Self {
        let disk = Disk::default();
        Self::on(on_disk(&disk).await, disk).await
    }
    /// Fills a new server. It needs the directory of these tests.
    pub async fn on(s: Server, disk: Disk) -> Self {
        let code = s.setup_code();
        let shares = s.set_up().await;
        let idp = Idp::new();
        let app = s.app();
        let ctx = Context::system("test");
        let event = AuditEvent::new("settings.saml", Outcome::Success);
        sv_server::settings::put(&app.vault, &ctx, "saml", &idp.settings(), event).unwrap();
        app.reload_auth().unwrap();

        let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
        let (admin, operator) = (s.person("admin").await, s.person("operator").await);
        let (auditor, bob) = (s.person("auditor").await, s.person("bob").await);
        s.give_role(&admin, SystemRole::Admin);
        s.give_role(&operator, SystemRole::Operator);
        s.give_role(&auditor, SystemRole::Auditor);
        use Capability::{List, Manage, Reveal, Rotate, Use, Write};
        s.give(&owner, "/", &[List, Reveal, Write, Rotate, Manage]);
        s.give(&admin, "erp", &[List, Manage]);
        let grant = s.give(&bob, "erp", &[List, Reveal]).id;

        let id = |r: Reply| r.json()["id"].as_str().unwrap().to_owned();
        let secret = id(owner
            .post("/api/v1/secrets", &input("erp/db"))
            .await
            .is(200));
        let deleted = id(owner
            .post("/api/v1/secrets", &input("erp/old"))
            .await
            .is(200));
        let path = format!("/api/v1/secrets/{deleted}");
        owner.delete(&path).await.is(204);
        let ask = json!({ "secret_id": secret, "reason": "a test" });
        let approval = id(bob.post("/api/v1/approvals", &ask).await.is(200));

        owner.step_up(&s).await;
        let made = owner
            .post("/api/v1/machines", &machine_input("erp-app"))
            .await
            .is(200)
            .json();
        let machine_id = made["machine"]["id"].as_str().unwrap().to_owned();
        s.put_grant((SubjectKind::Machine, &machine_id), "erp", &[Use], None);
        let c = &made["credentials"];
        let key = Key::of(c);
        let machine_sign_in = json!({ "role_id": c["role_id"], "secret_id": c["secret_id"] });
        let token = s
            .client()
            .post("/api/v1/auth/machine", &machine_sign_in)
            .await
            .is(200)
            .json();
        let token = token["token"].as_str().unwrap();
        let machine = s.client().with("authorization", &format!("Bearer {token}"));
        let account = id(owner
            .post("/api/v1/local-accounts", &account("second.owner"))
            .await
            .is(200));

        let mut planted = vec![
            VALUE.to_owned(),
            PASSWORD.to_owned(),
            DIRECTORY_PASSWORD.to_owned(),
            BIND_PASSWORD.to_owned(),
            code.trim().to_owned(),
            token.to_owned(),
            c["secret_id"].as_str().unwrap().to_owned(),
            c["secret_access_key"].as_str().unwrap().to_owned(),
        ];
        planted.extend(shares.iter().cloned());
        for p in [&owner, &admin, &operator, &auditor, &bob] {
            planted.push(p.totp.clone());
            for name in ["cookie", "x-csrf-token"] {
                let text = p.client.header(name);
                planted.push(text.split('=').next_back().unwrap().to_owned());
            }
        }
        s.clock.advance(OPEN_LONG_ENOUGH_MS);
        Self {
            s,
            disk,
            idp,
            shares,
            owner,
            admin,
            operator,
            auditor,
            bob,
            machine,
            machine_id,
            key,
            machine_sign_in,
            secret,
            deleted,
            approval,
            grant,
            account,
            planted,
        }
    }

    /// Opens the vault again, up to the last share.
    pub async fn shares_but_one(&self) -> (Client, Value) {
        let mut c = self.s.client();
        for share in &self.shares[..2] {
            let r = c
                .post("/api/v1/unseal", &json!({ "share": share }))
                .await
                .is(200);
            c = self.s.client().with("cookie", &cookie(&r));
        }
        (c, json!({ "share": self.shares[2] }))
    }
    pub async fn unseal(&self) {
        let (c, last) = self.shares_but_one().await;
        let r = c.post("/api/v1/unseal", &last).await.is(200);
        assert_eq!(r.json()["sealed"], false);
        self.s.clock.advance(OPEN_LONG_ENOUGH_MS);
    }

    /// The path with the ids of this world.
    pub fn path(&self, route: &str) -> String {
        let id = match route.split('/').nth(3).unwrap_or_default() {
            "secrets" if route.ends_with("/restore") => &self.deleted,
            "secrets" => &self.secret,
            "approvals" | "changes" => &self.approval,
            "grants" => &self.grant,
            "machines" => &self.machine_id,
            "local-accounts" => &self.account,
            _ => "",
        };
        route
            .replace("{id}", id)
            .replace("{*name}", "erp/db")
            .replace("{*file}", "logo-light.svg")
            .replace("{slot}", "logo-light")
    }

    /// The call of a route that has to succeed. It does everything that has to happen before.
    pub async fn sample(&self, method: &Method, route: &str) -> Option<Call> {
        let s = &self.s;
        let nobody = || s.client();
        let (who, status, body): (Client, u16, Value) = match (method.as_str(), &route[1..]) {
            (
                "GET",
                "api/v1/health"
                | "api/v1/status"
                | "api/v1/init/confirm"
                | "api/v1/auth/methods"
                | "api/v1/brand"
                | "api/v1/restore",
            ) => (nobody(), 200, Value::Null),
            ("GET", "api/v1/backups/{id}/file") => {
                let path = self.backup().await.0;
                let c = self.owner.client.clone();
                return Some(Call::new(c, method, path, Bytes::new(), 200));
            }
            ("POST", "api/v1/restore") => {
                let file = self.backup().await.1;
                let c = self.owner.step_up(s).await.client.clone();
                return Some(Call::new(c, method, route.into(), file, 200));
            }
            ("DELETE", "api/v1/restore") => {
                self.waiting_backup().await;
                let c = self.owner.step_up(s).await.client.clone();
                return Some(Call::new(c, method, route.into(), Bytes::new(), 204));
            }
            ("POST", "api/v1/restore/shares") => {
                self.waiting_backup().await;
                (nobody(), 200, json!({ "share": self.shares[0] }))
            }
            ("POST", "api/v1/init" | "api/v1/init/confirm" | "api/v1/restore/new") => {
                // On a server of its own, see table.rs.
                return None;
            }
            ("GET", "brand/{*file}") => {
                self.owner.upload(LOGO_PATH, LOGO).await.is(200);
                (nobody(), 200, Value::Null)
            }
            ("PUT", "api/v1/settings/brand/assets/{slot}") => {
                let c = self.owner.client.clone();
                return Some(Call::new(c, method, self.path(route), LOGO.into(), 200));
            }
            ("POST", "api/v1/unseal") => {
                self.owner.post("/api/v1/seal", &json!({})).await.is(200);
                let (c, last) = self.shares_but_one().await;
                (c, 200, last)
            }
            ("GET", "api/v1/auth/saml/start") => (nobody(), 303, Value::Null),
            ("POST", "api/v1/auth/saml/acs") => {
                let (to, browser) = to_idp(&nobody(), "/api/v1/auth/saml/start").await;
                let form = self.idp.form(&to, "11111111-aaaa", &[], s.now());
                let c = nobody()
                    .with("cookie", &browser)
                    .with("content-type", "application/x-www-form-urlencoded");
                return Some(Call::new(c, method, route.into(), form.into(), 303));
            }
            ("POST", "api/v1/auth/saml/step-up") => {
                let body = json!({ "purpose": "critical" });
                (self.saml_session().await.client, 200, body)
            }
            ("POST", "api/v1/auth/ldap") => {
                let body = json!({ "username": "bob", "password": DIRECTORY_PASSWORD });
                (nobody(), 200, body)
            }
            ("POST", "api/v1/auth/local") => {
                let body = json!({ "username": OWNER, "password": PASSWORD });
                (nobody(), 200, body)
            }
            ("POST", "api/v1/auth/totp") => {
                let first = s.password("local", OWNER, PASSWORD).await.is(200).json();
                let body = json!({ "ticket": first["ticket"], "code": self.owner.code(s) });
                (nobody(), 200, body)
            }
            ("POST", "api/v1/auth/totp/enrol") => {
                let auth = s.app().auth().unwrap();
                let code = auth.sign_in.issue_enrol_code(&ldap_id("new")).unwrap();
                let first = s.password("ldap", "new", DIRECTORY_PASSWORD).await;
                let ticket = first.is(200).json()["ticket"].clone();
                let body = json!({ "ticket": ticket, "enrol_code": code.expose() });
                (nobody(), 200, body)
            }
            ("POST", "api/v1/auth/machine") => (nobody(), 200, self.machine_sign_in.clone()),
            ("GET", "api/v1/app/secrets/{*name}") => (self.machine.clone(), 200, Value::Null),
            ("POST", "") => {
                let body = r#"{"SecretId":"erp/db"}"#;
                let target = "secretsmanager.GetSecretValue";
                let c = aws::sign(&nobody(), &self.key, s.now(), target, body);
                return Some(Call::new(c, method, route.into(), body.into(), 200));
            }
            ("POST", "api/v1/approvals") => {
                let body = json!({ "secret_id": self.secret, "reason": "a test" });
                (self.auditor_with_reveal(), 200, body)
            }
            ("POST", "api/v1/approvals/{id}/decide") => {
                self.admin.step_up(s).await;
                let body = json!({ "approve": true, "minutes": 10, "note": null });
                (self.admin.client.clone(), 200, body)
            }
            ("POST", "api/v1/changes") => (
                self.operator.client.clone(),
                200,
                self.less_protection().await,
            ),
            ("POST", "api/v1/changes/{id}/decide") => {
                let ask = self.less_protection().await;
                let asked = self.operator.post("/api/v1/changes", &ask).await.is(200);
                let id = asked.json()["id"].as_str().unwrap().to_owned();
                self.admin.step_up(s).await;
                let c = self.admin.client.with("content-type", "application/json");
                let body = r#"{"approve":true,"note":null}"#;
                let path = route.replace("{id}", &id);
                return Some(Call::new(c, method, path, body.into(), 200));
            }
            _ => {
                let (status, body) = self.for_owner(method, route).await?;
                (self.owner.client.clone(), status, body)
            }
        };
        let who = who.with("content-type", "application/json");
        let body = match body {
            Value::Null => String::new(),
            b => b.to_string(),
        };
        Some(Call::new(
            who,
            method,
            self.path(route),
            body.into(),
            status,
        ))
    }

    /// The request of the operator to give a new secret of the owner less protection.
    pub async fn less_protection(&self) -> Value {
        self.s.give(
            &self.operator,
            "erp",
            &[Capability::Write, Capability::Manage],
        );
        let mut now = input("erp/guarded");
        now["require_reason"] = json!(true);
        let made = self.owner.post("/api/v1/secrets", &now).await.is(200);
        now["values"] = Value::Null;
        now["require_reason"] = json!(false);
        self.operator.step_up(&self.s).await;
        json!({ "secret_id": made.json()["id"], "reason": "a test", "change": now })
    }

    /// Bob has a request that waits, so somebody else has to ask.
    fn auditor_with_reveal(&self) -> Client {
        self.s.give(&self.auditor, "erp", &[Capability::Reveal]);
        self.auditor.client.clone()
    }

    async fn for_owner(&self, method: &Method, route: &str) -> Option<(u16, Value)> {
        let s = &self.s;
        let owner = &self.owner;
        // The clock moves with every code, so the last step-up may be over.
        if route != "/api/v1/auth/step-up" {
            owner.step_up(s).await;
        }
        let bob = json!({ "subject_kind": "user", "subject": "bob", "subject_display": "", "folder": "crm",
            "capabilities": ["list"], "system_role": null, "expires_at": null });
        Some(match (method.as_str(), &route["/api/v1/".len()..]) {
            ("POST", "seal") => (200, json!({})),
            (
                "GET",
                "auth/saml/metadata"
                | "auth/me"
                | "dashboard"
                | "backups"
                | "settings/saml"
                | "settings/sso"
                | "settings/ldap"
                | "settings/session"
                | "settings/syslog"
                | "settings/backup"
                | "tls"
                | "tls/ca"
                | "secrets"
                | "secrets/{id}"
                | "secrets/{id}/versions"
                | "folders"
                | "approvals"
                | "changes"
                | "grants"
                | "machines"
                | "local-accounts"
                | "people"
                | "audit"
                | "audit/verify",
            ) => (200, Value::Null),
            ("POST", "auth/step-up") => (200, json!({ "code": owner.code(s) })),
            ("POST", "auth/logout") => (204, json!({})),
            ("POST", "auth/enrol-codes") => (200, json!({ "username": "bob" })),
            ("POST", "secrets") => (200, input("erp/new")),
            ("PUT", "secrets/{id}") => {
                let mut new = input("erp/db");
                new["description"] = json!("changed");
                (200, new)
            }
            (
                "DELETE",
                "secrets/{id}" | "grants/{id}" | "machines/{id}" | "local-accounts/{id}",
            ) => (204, Value::Null),
            ("POST", "secrets/{id}/restore") => (200, json!({})),
            ("POST", "secrets/{id}/versions") => (200, json!({ "values": { "password": VALUE } })),
            ("POST", "secrets/{id}/reveal") => (
                200,
                json!({ "fields": [], "reason": null, "version": null }),
            ),
            ("POST", "grants") => (200, bob),
            ("PUT", "grants/{id}") => (200, bob),
            ("POST", "machines") => (200, machine_input("crm-app")),
            ("PUT", "machines/{id}") => (200, machine_input("erp-app-2")),
            ("POST", "machines/{id}/credentials") => (200, json!({})),
            ("POST", "local-accounts") => (200, account("third.owner")),
            ("PUT", "local-accounts/{id}") => {
                let mut a = account("second.owner");
                a["enabled"] = json!(false);
                (200, a)
            }
            ("POST", "people/link") => (200, self.two_ways_in().await),
            ("POST", "people/unlink") => {
                let both = self.two_ways_in().await;
                owner.post("/api/v1/people/link", &both).await.is(200);
                (204, json!({ "identity": both["saml"] }))
            }
            ("POST", "audit/export" | "backup") => (200, json!({})),
            ("PUT", "settings/backup") => (
                200,
                json!({ "enabled": true, "hour": 4, "minute": 5, "keep": 3 }),
            ),
            ("POST", "tls/csr") => (
                200,
                json!({ "common_name": "", "names": ["vault.corp.example"] }),
            ),
            ("POST", "tls/import") => {
                // Its own one, which the clients of the test know. It holds the key too.
                let file = s.app().config.data_dir.join("tls/server.pem");
                let pem = std::fs::read_to_string(file).unwrap();
                (
                    200,
                    json!({ "certificate_pem": pem, "private_key_pem": null,
                        "pfx_base64": null, "pfx_password": null }),
                )
            }
            ("PUT", "settings/brand") => (200, brand("#112233")),
            ("PUT", "settings/saml") | ("POST", "settings/saml/test") => {
                (200, json!(self.idp.settings()))
            }
            ("PUT", "settings/sso") => (200, json!({ "auto_sign_in": false })),
            ("PUT", "settings/ldap") | ("POST", "settings/ldap/test") => (200, ldap()),
            ("PUT", "settings/session") => (
                200,
                json!({ "idle_minutes": 10, "absolute_hours": 8, "step_up_minutes": 5 }),
            ),
            ("PUT", "settings/syslog") | ("POST", "settings/syslog/test") => {
                let ca = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
                (200, syslog(1, &ca.cert.pem()))
            }
            ("DELETE", "settings/brand" | "settings/brand/assets/{slot}") => (200, Value::Null),
            _ => return None,
        })
    }

    /// The person of the identity provider, who is Bob as well.
    pub async fn saml_session(&self) -> Person {
        let call = self.sample(&Method::POST, "/api/v1/auth/saml/acs");
        let r = Box::pin(call).await.unwrap().send().await.is(303);
        let c = self.s.client().with("cookie", &cookie(&r));
        let me = c.get("/api/v1/auth/me").await.is(200).json();
        Person {
            client: c.with("x-csrf-token", me["csrf"].as_str().unwrap()),
            id: me["id"].as_str().unwrap().to_owned(),
            totp: String::new(),
        }
    }
    /// Path and content of a new backup.
    async fn backup(&self) -> (String, Bytes) {
        self.owner.step_up(&self.s).await;
        let r = self.owner.post("/api/v1/backup", &json!({})).await.is(200);
        let id = r.json()["id"].as_str().unwrap().to_owned();
        let path = format!("/api/v1/backups/{id}/file");
        let file = self.owner.get(&path).await.is(200).body;
        (path, file)
    }
    async fn waiting_backup(&self) {
        let file = self.backup().await.1;
        let c = &self.owner.step_up(&self.s).await.client;
        let r = c.send(Method::POST, "/api/v1/restore", file).await;
        r.is(200);
    }
    async fn two_ways_in(&self) -> Value {
        json!({ "saml": self.saml_session().await.id, "ldap": self.bob.id })
    }
}

pub struct Call {
    pub client: Client,
    pub method: Method,
    pub path: String,
    pub body: Bytes,
    pub status: u16,
}
impl Call {
    fn new(client: Client, method: &Method, path: String, body: Bytes, status: u16) -> Self {
        Self {
            client,
            method: method.clone(),
            path,
            body,
            status,
        }
    }
    pub async fn send(&self) -> Reply {
        self.client
            .send(self.method.clone(), &self.path, self.body.clone())
            .await
    }
}
