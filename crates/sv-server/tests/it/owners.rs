//! An administrator does not touch the second factor of an owner, whichever way the owner has the role.
use crate::people::{Person, directory_says, ldap_id};
use crate::samples::World;
use crate::support::Reply;
use serde_json::{Value, json};
use sv_core::{Context, KvOp, SecretBytes};
use sv_types::{Grant, SubjectKind, SystemRole};

/// An administrator with a fresh second factor, somebody in the directory and the same person at the identity provider.
struct Two {
    w: World,
    ldap: Person,
    saml: Person,
}

impl Two {
    /// The person has the name `login` in the directory. With `directory_says` it has to be a name of its own.
    async fn of(login: &str) -> Self {
        let w = World::new().await;
        let saml = w.saml_session().await;
        let ldap = w.s.person(login).await;
        w.admin.step_up(&w.s).await;
        Self { w, ldap, saml }
    }
    fn owner_by(&self, (kind, group): (SubjectKind, &str)) -> Grant {
        let role = Some(SystemRole::Owner);
        self.w.s.put_grant((kind, group), "", &[], role)
    }
    fn take_back(&self, grant: &Grant) {
        let vault = &self.w.s.app().vault;
        vault
            .delete_grant(&Context::system("test"), &grant.id)
            .unwrap();
    }
    async fn code(&self, of: &Person) -> Reply {
        let body = json!({ "username": of.id });
        self.w.admin.post("/api/v1/auth/enrol-codes", &body).await
    }
    async fn link(&self) -> Reply {
        let body = json!({ "saml": self.saml.id, "ldap": self.ldap.id });
        self.w.admin.post("/api/v1/people/link", &body).await
    }
    async fn unlink(&self, id: &str) -> Reply {
        let body = json!({ "identity": id });
        self.w.admin.post("/api/v1/people/unlink", &body).await
    }
    /// As a version before this one stored it.
    fn forget_groups(&self, of: &Person) {
        self.change_row(&of.id, |row| {
            assert!(row.as_object_mut().unwrap().remove("groups").is_some());
        });
    }
    fn change_row(&self, id: &str, change: impl FnOnce(&mut Value)) {
        let (vault, ctx) = (&self.w.s.app().vault, Context::system("test"));
        let key = sv_auth::crypto::sha256_hex(id.as_bytes());
        let old = vault.kv_get("people", &key).unwrap();
        let mut row = old.map_or_else(
            || json!({}),
            |o| serde_json::from_slice(o.value.expose()).unwrap(),
        );
        change(&mut row);
        let op = KvOp::Put {
            collection: "people".into(),
            key,
            value: SecretBytes::new(serde_json::to_vec(&row).unwrap()),
            expires_at: None,
            expected: None,
        };
        vault.kv_write(&ctx, vec![op], Vec::new()).unwrap();
    }
}

const OWNERS: &str = "cn=the-owners,dc=corp,dc=example";
const BY_LDAP: (SubjectKind, &str) = (
    SubjectKind::LdapGroup,
    "cn=by-group-group,dc=corp,dc=example",
);
const BY_SAML: (SubjectKind, &str) = (SubjectKind::SamlGroup, "vault-admins");

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_by_group_is_an_owner_for_codes_and_links() {
    let t = Two::of("by-group").await;
    for (by, person) in [(BY_LDAP, &t.ldap), (BY_SAML, &t.saml)] {
        let role = t.owner_by(by);
        let me = person.get("/api/v1/auth/me").await.is(200).json();
        assert_eq!(me["roles"], json!(["owner"]));
        t.code(person).await.fails(403, "forbidden");
        t.link().await.fails(403, "forbidden");
        t.take_back(&role);
    }
    // Linked accounts share the second factor, so the role of one protects both.
    t.link().await.is(200);
    for by in [BY_LDAP, BY_SAML] {
        let role = t.owner_by(by);
        for person in [&t.ldap, &t.saml] {
            t.code(person).await.fails(403, "forbidden");
            t.unlink(&person.id).await.fails(403, "forbidden");
        }
        t.take_back(&role);
    }
    t.unlink(&t.saml.id).await.is(204);
    t.code(&t.ldap).await.is(200);
}

/// W4. The person joined the group of the owners after the last sign-in, so no stored list has it.
#[tokio::test(flavor = "multi_thread")]
async fn a_group_joined_after_the_last_sign_in_counts() {
    let t = Two::of("joins-later").await;
    let role = t.owner_by((SubjectKind::LdapGroup, OWNERS));
    // Not in the group: the administrator may.
    t.code(&t.ldap).await.is(200);
    directory_says("joins-later", Some(&[OWNERS]));
    t.code(&t.ldap).await.fails(403, "forbidden");
    t.link().await.fails(403, "forbidden");
    directory_says("joins-later", Some(&[]));
    t.link().await.is(200);
    directory_says("joins-later", Some(&[OWNERS]));
    for id in [&t.ldap.id, &t.saml.id] {
        t.unlink(id).await.fails(403, "forbidden");
    }
    t.code(&t.saml).await.fails(403, "forbidden");
    t.take_back(&role);
    // Left the group since the last sign-in: a session that is still open has the role until it ends.
    directory_says("joins-later", Some(&[]));
    t.owner_by((
        SubjectKind::LdapGroup,
        "cn=joins-later-group,dc=corp,dc=example",
    ));
    t.code(&t.ldap).await.fails(403, "forbidden");
}

/// W5. The directory gives no answer, or has never been asked, or no longer knows the account.
#[tokio::test(flavor = "multi_thread")]
async fn a_directory_without_an_answer_could_hide_an_owner() {
    let t = Two::of("silent").await;
    directory_says("silent", None);
    let role = t.owner_by((SubjectKind::LdapGroup, OWNERS));
    t.code(&t.ldap).await.fails(403, "forbidden");
    t.link().await.fails(403, "forbidden");
    // An account that was seen once, by a version that did not store the groups.
    t.forget_groups(&t.ldap);
    t.code(&t.ldap).await.fails(403, "forbidden");
    let gone = ldap_id("nobody-asked-for-this-one");
    t.change_row(&gone, |row| {
        *row = json!({ "id": gone, "login": "gone", "display": "Gone", "method": "ldap", "last_seen": null });
    });
    let body = json!({ "username": gone });
    let r = t.w.admin.post("/api/v1/auth/enrol-codes", &body).await;
    r.fails(403, "forbidden");
    // An owner decides about owners, also when the directory is silent.
    t.w.owner.step_up(&t.w.s).await;
    let body = json!({ "username": t.ldap.id });
    let r = t.w.owner.post("/api/v1/auth/enrol-codes", &body).await;
    r.is(200);
    t.take_back(&role);
    // Without an owner by group there is nothing to protect.
    t.code(&t.ldap).await.is(200);
}

/// W5. Nobody can ask an identity provider about somebody who is not there.
#[tokio::test(flavor = "multi_thread")]
async fn groups_of_an_identity_provider_are_never_known() {
    let t = Two::of("at-the-provider").await;
    let role = t.owner_by((SubjectKind::SamlGroup, "joined-this-morning"));
    t.code(&t.saml).await.fails(403, "forbidden");
    t.link().await.fails(403, "forbidden");
    // An account of the directory alone has no such group.
    t.code(&t.ldap).await.is(200);
    t.take_back(&role);
    t.link().await.is(200);
    t.owner_by((SubjectKind::SamlGroup, "joined-this-morning"));
    for id in [&t.ldap.id, &t.saml.id] {
        t.unlink(id).await.fails(403, "forbidden");
    }
}

/// W6. A Microsoft account has the groups of its account in the directory, and an unknown list is every group.
#[tokio::test(flavor = "multi_thread")]
async fn a_microsoft_account_of_an_owner_is_protected() {
    let t = Two::of("microsoft").await;
    let id = "oidc:made-up-tenant|made-up-person";
    let row = |groups: Value| {
        t.change_row(id, |row| {
            *row = json!({ "id": id, "login": "m@corp.example", "display": "M", "method": "ldap",
                "last_seen": null, "groups": groups });
        });
    };
    let code = async || {
        let body = json!({ "username": id });
        t.w.admin.post("/api/v1/auth/enrol-codes", &body).await
    };
    t.owner_by((SubjectKind::LdapGroup, OWNERS));
    row(json!([OWNERS]));
    code().await.fails(403, "forbidden");
    row(Value::Null);
    code().await.fails(403, "forbidden");
    row(json!([]));
    assert_ne!(code().await.status, 403);
}
