//! An administrator does not touch the second factor of an owner, whichever way the owner has the role.
use crate::people::Person;
use crate::samples::World;
use crate::support::Reply;
use serde_json::{Value, json};
use sv_core::{Context, KvOp, SecretBytes};
use sv_types::{Grant, SubjectKind, SystemRole};

/// An administrator with a fresh second factor, Bob in the directory and the same Bob at the identity provider.
struct Two {
    w: World,
    ldap: Person,
    saml: Person,
}

impl Two {
    async fn new() -> Self {
        let w = World::new().await;
        let saml = w.saml_session().await;
        w.admin.step_up(&w.s).await;
        Self {
            ldap: w.bob.clone(),
            saml,
            w,
        }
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
        let (vault, ctx) = (&self.w.s.app().vault, Context::system("test"));
        let key = sv_auth::crypto::sha256_hex(of.id.as_bytes());
        let old = vault.kv_get("people", &key).unwrap().unwrap();
        let mut row: Value = serde_json::from_slice(old.value.expose()).unwrap();
        assert!(row.as_object_mut().unwrap().remove("groups").is_some());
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

const BY_LDAP: (SubjectKind, &str) = (SubjectKind::LdapGroup, "cn=bob-group,dc=corp,dc=example");
const BY_SAML: (SubjectKind, &str) = (SubjectKind::SamlGroup, "vault-admins");

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_by_group_is_an_owner_for_codes_and_links() {
    let t = Two::new().await;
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

#[tokio::test(flavor = "multi_thread")]
async fn groups_that_are_not_known_could_be_those_of_an_owner() {
    let t = Two::new().await;
    for (by, person) in [(BY_LDAP, &t.ldap), (BY_SAML, &t.saml)] {
        t.forget_groups(person);
        let other = (by.0, "cn=somebody-else,dc=corp,dc=example");
        let role = t.owner_by(other);
        t.code(person).await.fails(403, "forbidden");
        t.link().await.fails(403, "forbidden");
        t.take_back(&role);
        // Without an owner by group there is nothing to protect.
        t.code(person).await.is(200);
    }
    t.link().await.is(200);
    t.owner_by(BY_SAML);
    t.unlink(&t.ldap.id).await.fails(403, "forbidden");
}
