//! The regular check of the directory (docs/tests/outside.md, G). The directory is made up.
use crate::people::{DIRECTORY, DIRECTORY_PASSWORD, Person, ldap_id};
use crate::support::Server;
use hyper::Method;
use serde_json::json;
use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sv_auth::ldap::{AccountGate, PasswordDirectory};
use sv_auth::{AuthError, Principal, Refusal, Secret};
use sv_core::{AuditFilter, Context};
use sv_server::config_changes::{Change, Step, Write};
use sv_server::directory_check::{check, due, save};
use sv_types::outside::{GroupSettings, GroupStatus};
use sv_types::{AuthMethod, Capability, SubjectKind, SystemRole};

#[derive(Clone)]
enum Say {
    Groups(Vec<String>),
    Refuse(Refusal),
    Down,
    /// An answer with the identity of another person.
    Other,
    Slow(Duration),
}

#[derive(Default)]
struct Fake {
    seen: Mutex<BTreeMap<String, String>>,
    says: Mutex<BTreeMap<String, Say>>,
}

fn group(login: &str) -> String {
    format!("cn={login}-group,dc=corp,dc=example")
}

fn principal(id: String, login: &str, groups: Vec<String>) -> Principal {
    Principal::new(
        id,
        AuthMethod::Ldap,
        login.to_lowercase(),
        format!("Person {login}"),
        groups,
    )
}

struct Directory(Arc<Fake>);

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
            if !gate.admit(&ldap_id(username)) {
                return Err(Refusal::UnknownAccount.into());
            }
            if password.expose() != DIRECTORY_PASSWORD {
                return Err(Refusal::BadCredentials.into());
            }
            let mut seen = self.0.seen.lock().unwrap();
            seen.insert(ldap_id(username), username.to_owned());
            Ok(principal(
                ldap_id(username),
                username,
                vec![group(username)],
            ))
        })
    }
    fn look_up<'a>(
        &'a self,
        identity: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Principal, AuthError>> + Send + 'a>> {
        Box::pin(async move {
            let login = self.0.seen.lock().unwrap().get(identity).cloned();
            let login = login.ok_or(Refusal::UnknownAccount)?;
            let say = self.0.says.lock().unwrap().get(identity).cloned();
            let own = principal(identity.to_owned(), &login, vec![group(&login)]);
            match say {
                None => Ok(own),
                Some(Say::Groups(g)) => Ok(principal(identity.to_owned(), &login, g)),
                Some(Say::Refuse(r)) => Err(r.into()),
                Some(Say::Down) => Err(AuthError::Unavailable("directory")),
                Some(Say::Other) => Ok(principal(ldap_id("somebody-else"), &login, Vec::new())),
                Some(Say::Slow(wait)) => {
                    tokio::time::sleep(wait).await;
                    Ok(own)
                }
            }
        })
    }
}

struct World {
    server: Server,
    fake: Arc<Fake>,
    owner: Person,
}

impl World {
    async fn new() -> Self {
        let fake = Arc::new(Fake::default());
        let directory = Arc::new(Directory(fake.clone()));
        let server = Server::with_hooks(|_| {}, |h| h.directory = Some(directory)).await;
        let owner = server.owner().await;
        Self {
            server,
            fake,
            owner,
        }
    }
    /// A signed-in person whose group holds a grant.
    async fn member(&self, login: &str) -> Person {
        let g = group(login);
        let can = [Capability::List, Capability::Reveal];
        self.server
            .put_grant((SubjectKind::LdapGroup, &g), "team", &can, None);
        self.server.person(login).await
    }
    fn says(&self, login: &str, say: Say) {
        self.fake.says.lock().unwrap().insert(ldap_id(login), say);
    }
    async fn check(&self) -> GroupStatus {
        check(self.server.app()).await.unwrap()
    }
    fn records(&self, action: &str) -> usize {
        let filter = AuditFilter {
            action: Some(action.to_owned()),
            ..AuditFilter::default()
        };
        let vault = &self.server.app().vault;
        let page = vault.audit_query(&Context::system("test"), &filter, None, 100);
        page.unwrap().items.len()
    }
}

async fn signed_in(p: &Person) -> bool {
    p.get("/api/v1/auth/me").await.status == 200
}

#[tokio::test(flavor = "multi_thread")]
async fn gone_or_disabled_ends_the_sessions_and_marks_the_account() {
    let w = World::new().await;
    let ann = w.member("ann").await;
    let bob = w.member("bob").await;
    let cid = w.member("cid").await;
    let dee = w.member("dee").await;
    w.says("ann", Say::Refuse(Refusal::UnknownAccount));
    w.says("bob", Say::Refuse(Refusal::AccountDisabled));
    let done = w.check().await;
    assert_eq!((done.blocked, done.gone), (None, 2));
    assert!(!signed_in(&ann).await && !signed_in(&bob).await);
    assert!(signed_in(&cid).await && signed_in(&dee).await);
    let app = w.server.app();
    let known = sv_server::people::get(&app.vault, &ann.id)
        .unwrap()
        .unwrap();
    assert!(known.gone.is_some());
    assert_eq!(w.records("directory.account_gone"), 2);
    // A second check has nothing more to do.
    assert_eq!(w.check().await.gone, 0);
    // The next sign-in clears the mark.
    w.says("ann", Say::Groups(vec![group("ann")]));
    w.server.new_session("ann", &ann).await;
    let known = sv_server::people::get(&app.vault, &ann.id)
        .unwrap()
        .unwrap();
    assert_eq!(known.gone, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn fewer_groups_count_at_once_and_case_is_no_change() {
    let w = World::new().await;
    let ann = w.member("ann").await;
    let bob = w.member("bob").await;
    let cid = w.member("cid").await;
    let upper = "CN=Bob-Group,DC=Corp,DC=Example".to_owned();
    w.says(
        "ann",
        Say::Groups(vec!["cn=other,dc=corp,dc=example".into()]),
    );
    w.says("bob", Say::Groups(vec![upper]));
    w.says("cid", Say::Refuse(Refusal::AccountLocked));
    let done = w.check().await;
    assert_eq!((done.blocked, done.gone, done.changed), (None, 0, 1));
    assert!(!signed_in(&ann).await);
    assert!(signed_in(&bob).await && signed_in(&cid).await);
    let vault = &w.server.app().vault;
    let known = sv_server::people::get(vault, &ann.id).unwrap().unwrap();
    assert_eq!(
        known.groups,
        Some(vec!["cn=other,dc=corp,dc=example".to_owned()])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_doubtful_answer_changes_nothing() {
    let w = World::new().await;
    let ann = w.member("ann").await;
    let bob = w.member("bob").await;
    let cid = w.member("cid").await;
    let gone = Say::Refuse(Refusal::UnknownAccount);
    for (a, b) in [
        (gone.clone(), Say::Down),
        (gone.clone(), Say::Other),
        (gone.clone(), gone.clone()),
        (Say::Groups(Vec::new()), Say::Groups(Vec::new())),
    ] {
        w.says("ann", a.clone());
        w.says("bob", b);
        // For the last pair nobody at all has a group.
        if matches!(a, Say::Groups(_)) {
            w.says("cid", Say::Groups(Vec::new()));
        }
        let done = w.check().await;
        assert!(done.blocked.is_some());
        assert_eq!((done.gone, done.changed), (0, 0));
        assert!(signed_in(&ann).await && signed_in(&bob).await && signed_in(&cid).await);
    }
    assert_eq!(w.records("directory.account_gone"), 0);
    assert_eq!(w.records("directory.check"), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_last_owner_is_never_marked() {
    let w = World::new().await;
    let g = group("ann");
    let role = Some(SystemRole::Owner);
    w.server
        .put_grant((SubjectKind::LdapGroup, &g), "", &[], role);
    let ann = w.server.person("ann").await;
    // The local owner loses the role; only the one of the directory is left.
    let vault = &w.server.app().vault;
    let ctx = Context::system("test");
    let local = vault.list_grants(&ctx).unwrap().into_iter().find(|g| {
        g.system_role == Some(SystemRole::Owner) && g.subject_kind != SubjectKind::LdapGroup
    });
    vault.delete_grant(&ctx, &local.unwrap().id).unwrap();
    w.says("ann", Say::Refuse(Refusal::AccountDisabled));
    let done = w.check().await;
    assert_eq!(done.gone, 0);
    assert!(signed_in(&ann).await);
    assert_eq!(w.records("directory.last_owner_kept"), 1);
    assert!(signed_in(&w.owner).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_directory_holds_nothing_up_and_one_check_runs_at_a_time() {
    let w = World::new().await;
    let ann = w.member("ann").await;
    w.says("ann", Say::Slow(Duration::from_millis(1500)));
    let app = w.server.app().clone();
    let first = tokio::spawn(async move { check(&app).await.map(|s| s.blocked) });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(check(w.server.app()).await.is_err());
    assert!(signed_in(&ann).await);
    assert!(!first.is_finished());
    assert_eq!(first.await.unwrap().unwrap(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_hours_are_checked_and_set_by_the_owner_with_step_up() {
    let w = World::new().await;
    let app = w.server.app();
    let ctx = Context::system("test");
    let asked = |_: Change<'_, GroupSettings>| Ok(Step::Write(Write::default()));
    assert!(save(app, &ctx, GroupSettings { hours: 25 }, asked).is_err());
    let off = json!({ "hours": 0 });
    let ann = w.member("ann").await;
    let refused = ann
        .client
        .json(Method::PUT, "/api/v1/directory-check", &off);
    assert_eq!(refused.await.status, 403);
    w.owner.step_up(&w.server).await;
    let set = w.owner.put("/api/v1/directory-check", &off).await.is(200);
    assert_eq!(set.json()["settings"]["hours"], 0);
    w.owner.step_up(&w.server).await;
    let now = w.owner.post("/api/v1/directory-check", &json!({})).await;
    assert_eq!(now.is(200).json()["asked"], 1);
}

/// G9
#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_check_is_tried_again_soon_and_keeps_the_time_of_the_good_one() {
    const MINUTE: i64 = 60_000;
    let w = World::new().await;
    w.member("ann").await;
    let app = w.server.app();
    let good = w.check().await.last_at;
    assert!(good.is_some() && !due(app).unwrap());
    w.says("ann", Say::Down);
    w.server.clock.advance(240 * MINUTE);
    assert!(due(app).unwrap());
    let mut wait = 5 * MINUTE;
    for _ in 0..8 {
        let done = w.check().await;
        assert!(done.blocked.is_some());
        assert_eq!(done.last_at, good);
        w.server.clock.advance(wait - 1);
        assert!(!due(app).unwrap(), "{wait}");
        w.server.clock.advance(1);
        assert!(due(app).unwrap(), "{wait}");
        wait = (wait * 2).min(240 * MINUTE);
    }
    w.says("ann", Say::Groups(vec![group("ann")]));
    let done = w.check().await;
    assert_eq!(done.blocked, None);
    assert!(done.last_at > good && !due(app).unwrap());
}

/// G10
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_taken_away_while_the_accounts_are_being_changed() {
    let w = World::new().await;
    w.member("ann").await;
    w.says("ann", Say::Refuse(Refusal::AccountDisabled));
    let turn = w.server.app().accounts();
    let app = w.server.app().clone();
    let job = tokio::spawn(async move { check(&app).await.map(|s| s.gone) });
    std::thread::sleep(Duration::from_millis(500));
    assert!(!job.is_finished());
    drop(turn);
    assert_eq!(job.await.unwrap().unwrap(), 1);
}
