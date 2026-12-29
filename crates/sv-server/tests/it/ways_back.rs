//! What the server says to the console about the ways back is what the two steps then do, in every state
//! (docs/tests/sv-server.md, WB1 to WB7).
use crate::lost_auth::{damage, place, place_of};
use crate::recovery::{NEW, NEW_PASSWORD, console, lose_the_head, recover, start};
use crate::samples::{Disk, World, on_disk};
use crate::setting_up::{AGAIN, HOUR_MS, OTHER_PASSWORD};
use crate::support::*;
use serde_json::{Value, json};
use sv_auth::{Secret, Table};
use sv_core::Context;
use sv_types::{SubjectKind, SystemRole};

const SECOND: &str = "the.second.one";

fn system() -> Context {
    Context::system("test")
}

/// `recover` and `reset_owner`, as the menu of the console gets them. Nothing but the state is asked for.
pub async fn ways(s: &Server) -> (bool, bool) {
    let r = console(s, json!({})).await;
    let way = |name: &str| r["ways"][name].as_bool().unwrap();
    (way("recover"), way("reset_owner"))
}
async fn reset(s: &Server, shares: &[String], name: &str) -> Value {
    let ask = json!({ "shares": shares, "owner_username": name, "owner_password": OTHER_PASSWORD });
    console(s, json!({ "reset_owner": ask })).await
}

struct Case {
    s: Server,
    shares: Vec<String>,
    /// The account that the people with the shares name in the owner step.
    name: &'static str,
}

/// A vault in use whose only owner has an emergency account.
async fn in_use(disk: &Disk) -> (Case, String) {
    let s = on_disk(disk).await;
    let code = s.setup_code();
    let shares = s.set_up().await;
    let id = s.enrol("local", OWNER, PASSWORD, &code).await.id;
    let name = OWNER;
    (Case { s, shares, name }, id)
}
impl Case {
    async fn damaged(self, disk: &Disk, places: &[Vec<u8>]) -> Self {
        let s = damage(self.s, disk, &self.shares, places).await;
        Self { s, ..self }
    }
    /// The core keeps one owner without an end date. Here that is a group of a way of signing in that is not set up.
    fn end_the_role(&self, id: &str) {
        let group = (SubjectKind::SamlGroup, "vault-admins");
        self.s.put_grant(group, "", &[], Some(SystemRole::Owner));
        let vault = &self.s.app().vault;
        for mut g in vault.list_grants(&system()).unwrap() {
            if g.subject == id && g.system_role == Some(SystemRole::Owner) {
                g.expires_at = Some(self.s.now() + HOUR_MS);
                vault.put_grant(&system(), g).unwrap();
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum State {
    NothingWrong,
    FactorNeverSetUp,
    AccountDamaged,
    FactorDamaged,
    BothDamaged,
    PersonDamaged,
    SomebodyElseDamaged,
    SomebodyElseAndPersonDamaged,
    FirstOfTwoOwnersDamaged,
    AccountSwitchedOff,
    RoleEnds,
    OnlyFromElsewhere,
    VaultAsksForIt,
    /// The disk fails at this write of the recovery, and the server starts again.
    StoppedAtWrite(usize),
}
use State::*;

async fn second(s: &Server, role: SystemRole) -> String {
    let auth = s.app().auth().unwrap();
    let password = Secret::new(PASSWORD.to_owned());
    let account = auth.local.create(SECOND, password).await.unwrap();
    let id = sv_server::identity::local_id(&account.id);
    s.put_grant((SubjectKind::User, &id), "", &[], Some(role));
    let code = auth.sign_in.issue_enrol_code(&id).unwrap();
    s.enrol("local", SECOND, PASSWORD, code.expose()).await;
    id
}

/// None: the recovery came to its end before that write.
async fn vault_in(state: State) -> Option<Case> {
    if let OnlyFromElsewhere = state {
        return Some(only_from_elsewhere().await);
    }
    let disk = Disk::default();
    let (case, id) = in_use(&disk).await;
    let account = |c: &Case| place(&c.s, &disk, Table::LocalAccount, OWNER);
    let factor = |c: &Case| place(&c.s, &disk, Table::Totp, &id);
    let person = |c: &Case| {
        let has = |v: &[u8]| v.windows(id.len()).any(|w| w == id.as_bytes());
        place_of(&c.s, &disk, "people", |i| has(i.value.expose()))
    };
    let other = |c: &Case| place(&c.s, &disk, Table::LocalAccount, SECOND);
    let auth = || case.s.app().auth().unwrap();
    let places = match state {
        NothingWrong | OnlyFromElsewhere => return Some(case),
        FactorNeverSetUp => {
            auth().sign_in.reset_factor(&id).unwrap();
            return Some(case);
        }
        AccountSwitchedOff => {
            auth().sign_in.set_local_enabled(OWNER, false).unwrap();
            return Some(case);
        }
        RoleEnds => {
            case.end_the_role(&id);
            return Some(case);
        }
        VaultAsksForIt => {
            let s = lose_the_head(case.s, &disk, &case.shares).await;
            return Some(Case { s, ..case });
        }
        StoppedAtWrite(n) => {
            let s = lose_the_head(case.s, &disk, &case.shares).await;
            disk.fail_at(n);
            let first = recover(&s, &case.shares[..3], NEW, NEW_PASSWORD).await;
            if first["recovered"].is_object() {
                return None;
            }
            let now = s.now();
            s.running.stop().await;
            disk.repair();
            let s = start(&disk, now, &case.shares).await;
            return Some(Case {
                s,
                shares: case.shares,
                name: NEW,
            });
        }
        AccountDamaged => vec![account(&case)],
        FactorDamaged => vec![factor(&case)],
        BothDamaged => vec![account(&case), factor(&case)],
        PersonDamaged => vec![person(&case)],
        SomebodyElseDamaged => {
            second(&case.s, SystemRole::Admin).await;
            vec![other(&case)]
        }
        SomebodyElseAndPersonDamaged => {
            second(&case.s, SystemRole::Admin).await;
            vec![other(&case), person(&case)]
        }
        FirstOfTwoOwnersDamaged => {
            second(&case.s, SystemRole::Owner).await;
            let place = account(&case);
            let case = case.damaged(&disk, &[place]).await;
            // WB7: the damaged one is refused like a name that nobody has.
            for name in [OWNER, "nobody.at.all"] {
                let r = reset(&case.s, &case.shares[..3], name).await;
                assert_eq!(r["code"], "owner_not_proven", "{name}");
            }
            return Some(Case {
                name: SECOND,
                ..case
            });
        }
    };
    Some(case.damaged(&disk, &places).await)
}

/// The owner who comes through SAML can sign in, and the record of the only emergency owner is damaged.
async fn only_from_elsewhere() -> Case {
    let w = World::new().await;
    let vault = &w.s.app().vault;
    for g in vault.list_grants(&system()).unwrap() {
        if g.system_role == Some(SystemRole::Owner) && g.subject != w.owner.id {
            vault.delete_grant(&system(), &g.id).unwrap();
        }
    }
    let by = (SubjectKind::SamlGroup, "vault-admins");
    w.s.put_grant(by, "", &[], Some(SystemRole::Owner));
    let place = place(&w.s, &w.disk, Table::LocalAccount, OWNER);
    let (s, shares, name) = (w.s, w.shares, OWNER);
    let case = Case { s, shares, name };
    case.damaged(&w.disk, &[place]).await
}

/// WB1 and WB7: both steps are tried with enough shares and do what was said. A step that is refused changes nothing, so
/// it is tried first; for a second step that is accepted the vault is made anew.
async fn as_said(state: State) -> Option<(bool, bool)> {
    let mut case = vault_in(state).await?;
    let said = ways(&case.s).await;
    let head = case.s.app().vault.audit_head().unwrap().seq;
    assert_eq!(ways(&case.s).await, said, "{state:?}: asking changes it");
    assert_eq!(case.s.app().vault.audit_head().unwrap().seq, head);
    let mut used = false;
    for (step, open) in [("reset_owner", said.1), ("recover", said.0)]
        .into_iter()
        .filter(|(_, open)| !open)
        .chain(
            [("reset_owner", said.1), ("recover", said.0)]
                .into_iter()
                .filter(|(_, open)| *open),
        )
    {
        if used {
            case = vault_in(state).await.unwrap();
        }
        let (s, shares) = (&case.s, &case.shares[..3]);
        let (r, name, password) = match step {
            "recover" => (
                recover(s, shares, NEW, NEW_PASSWORD).await,
                NEW,
                NEW_PASSWORD,
            ),
            _ => (reset(s, shares, case.name).await, case.name, OTHER_PASSWORD),
        };
        let code = r["code"].as_str().unwrap_or_default();
        println!("{state:?}: {step} said {open}, code {code:?}");
        assert_eq!(r["recovered"].is_object(), open, "{state:?}: {step} {code}");
        if open {
            // The way ends inside: password and code open the vault to an owner.
            let code = r["recovered"]["enrol_code"].as_str().unwrap();
            let p = s.enrol("local", name, password, code).await;
            let me = p.get("/api/v1/auth/me").await.is(200).json();
            assert_eq!(me["roles"], json!(["owner"]), "{state:?}: {step}");
            // The answer of the step had the ways of after it, and now an owner is there again.
            assert_eq!(ways(s).await, (false, true), "{state:?}: {step}");
            used = true;
        } else if step == "reset_owner" {
            let why = match state {
                VaultAsksForIt => "recovery",
                _ => "owner_not_proven",
            };
            if !matches!(state, StoppedAtWrite(_)) {
                assert_eq!(code, why, "{state:?}");
            }
        } else {
            assert_eq!(code, "conflict", "{state:?}");
        }
    }
    assert!(used, "{state:?}: the people with the shares are shut out");
    Some(said)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_console_hears_which_step_is_accepted() {
    // (recover, reset_owner)
    for (state, said) in [
        (NothingWrong, (false, true)),
        (FactorNeverSetUp, (true, true)),
        (AccountDamaged, (true, false)),
        (FactorDamaged, (true, false)),
        (BothDamaged, (true, false)),
        (PersonDamaged, (false, true)),
        (SomebodyElseDamaged, (false, true)),
        (SomebodyElseAndPersonDamaged, (false, true)),
    ] {
        assert_eq!(as_said(state).await, Some(said), "{state:?}");
    }
}
#[tokio::test(flavor = "multi_thread")]
async fn the_console_hears_it_for_owners_of_another_kind() {
    for (state, said) in [
        (FirstOfTwoOwnersDamaged, (false, true)),
        (AccountSwitchedOff, (true, false)),
        (RoleEnds, (true, false)),
        (OnlyFromElsewhere, (true, false)),
        (VaultAsksForIt, (true, false)),
    ] {
        assert_eq!(as_said(state).await, Some(said), "{state:?}");
    }
}
/// The recovery stopped at each of its writes.
#[tokio::test(flavor = "multi_thread")]
async fn the_console_hears_it_after_each_stop_of_a_recovery() {
    let mut seen = Vec::new();
    for n in 1..60 {
        let Some(said) = as_said(StoppedAtWrite(n)).await else {
            break;
        };
        assert!(
            said.0,
            "write {n}: nobody can sign in, so the recovery is open"
        );
        seen.push(said);
    }
    println!("{seen:?}");
    assert!(seen.len() > 4, "the step needs several writes");
    assert!(seen.contains(&(true, false)) && seen.contains(&(true, true)));
}

/// WB2: what the console heard before is no permission.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_asks_again_itself() {
    let disk = Disk::default();
    let (c, id) = in_use(&disk).await;
    assert_eq!(ways(&c.s).await, (false, true));
    c.end_the_role(&id);
    let r = reset(&c.s, &c.shares[..3], OWNER).await;
    assert_eq!(r["code"], "owner_not_proven");
    assert_eq!(ways(&c.s).await, (true, false));
}

/// WB3 and WB4.
#[tokio::test(flavor = "multi_thread")]
async fn no_owner_step_before_the_vault_is_in_use() {
    let s = Server::start().await;
    assert_eq!(ways(&s).await, (false, false));
    let shares = s.set_up_open().await;
    let r = reset(&s, &shares[..3], OWNER).await;
    assert_eq!(r["code"], "setup_not_finished");
    assert!(!ways(&s).await.1, "the setup code is the way");

    // The vault is put aside, and the server waits for its new start.
    let ask = json!({ "setup_code": s.setup_code() });
    s.client().post(AGAIN, &ask).await.is(204);
    let r = console(&s, json!({})).await;
    assert_eq!(r["ways"], json!({ "recover": false, "reset_owner": false }));
    assert!(r["code"].is_null() && r["message"].is_null(), "{r}");

    let disk = Disk::default();
    let (c, _) = in_use(&disk).await;
    c.s.running.stop().await;
    let s = on_disk(&disk).await;
    let r = console(&s, json!({})).await;
    assert_eq!(r["status"]["sealed"], true);
    assert_eq!(r["ways"], json!({ "recover": false, "reset_owner": false }));
}

/// WB5: who has no access to the socket learns nothing new.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_socket_says_which_way_is_open() {
    let disk = Disk::default();
    let (c, _) = in_use(&disk).await;
    let status = c.s.client().get("/api/v1/status").await.is(200).json();
    let mut names: Vec<_> = status.as_object().unwrap().keys().cloned().collect();
    names.sort();
    assert_eq!(
        names,
        [
            "auto_unseal",
            "initialised",
            "recovery",
            "sealed",
            "setup_open",
            "shares_given",
            "shares_needed",
            "time",
            "version"
        ]
    );
    let health = c.s.client().get("/api/v1/health").await.is(200).text();
    for word in ["ways", "recover", "reset", "owner"] {
        assert!(!health.contains(word), "{health}");
    }
}
