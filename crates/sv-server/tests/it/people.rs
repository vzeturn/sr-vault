//! People for the tests: the owner of the first setup and accounts of a made-up directory.
#![allow(dead_code)]
use crate::support::{Client, OWNER, PASSWORD, Reply, Server};
use hyper::Method;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use sv_auth::ldap::{AccountGate, PasswordDirectory};
use sv_auth::totp::code_for_tests;
use sv_auth::{AuthError, Principal, Refusal, Secret};
use sv_core::{AuditFilter, Context};
use sv_types::{AuditRecord, AuthMethod, Capability, Grant, SubjectKind, SystemRole};

pub const DIRECTORY: &str = "corp.example";
pub const DIRECTORY_PASSWORD: &str = "made up directory password";

/// Every name has an account, its id made from the name. Names that begin with "no-" are unknown.
pub struct Directory;
/// Identity and login of everybody who was asked for with [`PasswordDirectory::check`].
static SEEN: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());
/// What the directory answers from now on when it is asked for an account, by identity: other groups, or nothing.
static NOW: Mutex<BTreeMap<String, Option<Vec<String>>>> = Mutex::new(BTreeMap::new());
/// All tests of a run share the directory: use a name that no other test has.
pub fn directory_says(login: &str, groups: Option<&[&str]>) {
    let groups = groups.map(|all| all.iter().map(|g| (*g).to_owned()).collect());
    NOW.lock().unwrap().insert(ldap_id(login), groups);
}

fn principal(login: &str) -> Principal {
    Principal::new(
        ldap_id(login),
        AuthMethod::Ldap,
        login.to_lowercase(),
        format!("Person {login}"),
        vec![format!("cn={login}-group,dc=corp,dc=example")],
    )
}
pub fn guid(login: &str) -> String {
    let h = sv_auth::crypto::sha256_hex(login.as_bytes());
    uuid::Uuid::parse_str(&h[..32]).unwrap().to_string()
}
pub fn ldap_id(login: &str) -> String {
    format!("ldap:{DIRECTORY}|{}", guid(login))
}
impl PasswordDirectory for Directory {
    fn directory_id(&self) -> &str {
        DIRECTORY
    }
    fn check<'a>(
        &'a self,
        username: &'a str,
        password: &'a Secret,
        gate: &'a dyn AccountGate,
    ) -> Pin<Box<dyn Future<Output = Result<Principal, AuthError>> + Send + 'a>> {
        Box::pin(async move {
            if username.starts_with("no-") || !gate.admit(&ldap_id(username)) {
                return Err(Refusal::UnknownAccount.into());
            }
            if password.expose() != DIRECTORY_PASSWORD {
                return Err(Refusal::BadCredentials.into());
            }
            let mut seen = SEEN.lock().unwrap();
            seen.insert(ldap_id(username), username.to_owned());
            Ok(principal(username))
        })
    }
    fn look_up<'a>(
        &'a self,
        identity: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Principal, AuthError>> + Send + 'a>> {
        Box::pin(async move {
            let login = SEEN.lock().unwrap().get(identity).cloned();
            let mut found = principal(&login.ok_or(Refusal::UnknownAccount)?);
            match NOW.lock().unwrap().get(identity) {
                Some(Some(groups)) => found.groups.clone_from(groups),
                Some(None) => return Err(AuthError::Unavailable("directory")),
                None => {}
            }
            Ok(found)
        })
    }
}

/// A person with an open session.
#[derive(Clone)]
pub struct Person {
    pub client: Client,
    pub id: String,
    /// Base32 secret of the second factor.
    pub totp: String,
}

/// "name=value" of the cookie in the answer.
pub fn cookie(r: &Reply) -> String {
    let text = r.header("set-cookie");
    text.split(';').next().unwrap().to_owned()
}

impl Person {
    pub fn from(client: &Client, r: &Reply, totp: String) -> Self {
        let me = r.json();
        Self {
            client: client
                .with("cookie", &cookie(r))
                .with("x-csrf-token", me["csrf"].as_str().unwrap()),
            id: me["id"].as_str().unwrap().to_owned(),
            totp,
        }
    }
    /// A code that was not used before: codes change every 30 s.
    pub fn code(&self, s: &Server) -> String {
        s.clock.advance(30_000);
        code_for_tests(&self.totp, s.now()).unwrap()
    }
    pub async fn get(&self, path: &str) -> Reply {
        self.client.get(path).await
    }
    pub async fn post(&self, path: &str, body: &Value) -> Reply {
        self.client.post(path, body).await
    }
    pub async fn put(&self, path: &str, body: &Value) -> Reply {
        self.client.json(Method::PUT, path, body).await
    }
    pub async fn upload(&self, path: &str, data: impl Into<hyper::body::Bytes>) -> Reply {
        self.client.send(Method::PUT, path, data).await
    }
    pub async fn delete(&self, path: &str) -> Reply {
        self.client.send(Method::DELETE, path, "").await
    }
    pub async fn step_up(&self, s: &Server) -> &Self {
        let body = json!({ "code": self.code(s) });
        self.post("/api/v1/auth/step-up", &body).await.is(200);
        self
    }
}

impl Server {
    pub async fn with_directory() -> Self {
        Self::with_hooks(|_| {}, |h| h.directory = Some(Arc::new(Directory))).await
    }
    pub async fn password(&self, way: &str, name: &str, password: &str) -> Reply {
        let body = json!({ "username": name, "password": password });
        self.client()
            .post(&format!("/api/v1/auth/{way}"), &body)
            .await
    }
    /// Password, enrolment with `enrol_code` and first code.
    pub async fn enrol(&self, way: &str, name: &str, password: &str, enrol_code: &str) -> Person {
        let c = self.client();
        let first = self.password(way, name, password).await.is(200).json();
        assert_eq!(first["enrolled"], false);
        let enrol_code = match way {
            "local" => self.code_for(name, enrol_code),
            _ => enrol_code.to_owned(),
        };
        let body = json!({ "ticket": first["ticket"], "enrol_code": enrol_code });
        let begun = c
            .post("/api/v1/auth/totp/enrol", &body)
            .await
            .is(200)
            .json();
        let secret = begun["secret_base32"].as_str().unwrap().to_owned();
        let code = code_for_tests(&secret, self.now()).unwrap();
        let body = json!({ "ticket": begun["ticket"], "code": code });
        let r = c.post("/api/v1/auth/totp", &body).await.is(200);
        Person::from(&c, &r, secret)
    }
    /// A new server with its owner signed in.
    pub async fn owner(&self) -> Person {
        let code = self.setup_code();
        self.set_up().await;
        self.enrol("local", OWNER, PASSWORD, &code).await
    }
    /// A signed-in account of the directory. The administrator's part goes past the HTTP layer.
    pub async fn person(&self, login: &str) -> Person {
        let auth = self.app().auth().unwrap();
        let code = auth.sign_in.issue_enrol_code(&ldap_id(login)).unwrap();
        self.enrol("ldap", login, DIRECTORY_PASSWORD, code.expose())
            .await
    }
    /// Signs an enrolled person in again.
    pub async fn sign_in(&self, way: &str, name: &str, password: &str, p: &Person) -> Reply {
        let first = self.password(way, name, password).await.is(200).json();
        assert_eq!(first["enrolled"], true);
        let body = json!({ "ticket": first["ticket"], "code": p.code(self) });
        self.client().post("/api/v1/auth/totp", &body).await
    }
    /// A new session of an enrolled person of the directory.
    pub async fn new_session(&self, login: &str, p: &Person) -> Person {
        let r = self.sign_in("ldap", login, DIRECTORY_PASSWORD, p).await;
        Person::from(&self.client(), &r.is(200), p.totp.clone())
    }

    pub fn put_grant(
        &self,
        (kind, subject): (SubjectKind, &str),
        folder: &str,
        capabilities: &[Capability],
        role: Option<SystemRole>,
    ) -> Grant {
        let grant = Grant {
            id: String::new(),
            subject_kind: kind,
            subject: subject.into(),
            subject_display: subject.into(),
            folder: folder.into(),
            capabilities: capabilities.to_vec(),
            system_role: role,
            expires_at: None,
        };
        let vault = &self.app().vault;
        vault.put_grant(&Context::system("test"), grant).unwrap()
    }
    pub fn give(&self, p: &Person, folder: &str, capabilities: &[Capability]) -> Grant {
        self.put_grant((SubjectKind::User, &p.id), folder, capabilities, None)
    }
    pub fn give_role(&self, p: &Person, role: SystemRole) -> Grant {
        self.put_grant((SubjectKind::User, &p.id), "", &[], Some(role))
    }
    pub fn audit(&self, action: &str) -> Vec<AuditRecord> {
        let filter = AuditFilter {
            action: Some(action.into()),
            ..AuditFilter::default()
        };
        let vault = &self.app().vault;
        vault
            .audit_query(&Context::system("test"), &filter, None, 1000)
            .unwrap()
            .items
    }
}
