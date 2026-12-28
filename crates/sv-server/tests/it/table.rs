//! Walks through the route table: the same questions to every route (docs/tests/sv-server.md, T1 to T9).
use crate::people::Person;
use crate::samples::{Disk, VALUE, World, on_disk};
use crate::setting_up;
use crate::support::{OWNER, PASSWORD, Reply};
use hyper::Method;
use serde_json::{Value, json};
use std::io::Write;
use std::sync::{Arc, Mutex};
use sv_core::{AuditFilter, Context};
use sv_server::routes::{self, Access, Audit, Route};
use sv_types::{AuditRecord, Outcome, SystemRole};
use tokio::task::JoinSet;

/// The steps of the setup need a vault that is not set up yet.
fn setup(r: &Route) -> bool {
    r.method == Method::POST
        && (r.path.starts_with("/api/v1/init")
            || r.path.starts_with("/api/v1/setup/")
            || r.path == "/api/v1/restore/new")
}
fn name(r: &Route) -> String {
    format!("{} {}", r.method, r.path)
}
fn needs_session(r: &Route) -> bool {
    !matches!(r.access, Access::Open(_) | Access::Signed(_))
}
fn by_person(r: &Route) -> bool {
    matches!(r.access, Access::Person(_) | Access::Roles(_))
}
fn is_change(r: &Route) -> bool {
    r.method != Method::GET
}

async fn plain(w: &World, p: &Person, r: &Route) -> Reply {
    let c = p.client.with("content-type", "application/json");
    c.send(r.method.clone(), &w.path(r.path), "{}").await
}

/// The code of a refusal. The AWS endpoint has one name for all that is wrong with the server, and says more in the text.
pub fn code(r: &Route, reply: &Reply) -> String {
    if !matches!(r.access, Access::Signed(_)) {
        return reply.code();
    }
    let json = reply.json();
    match (json["__type"].as_str(), json["Message"].as_str()) {
        (Some("InternalServiceError"), Some("The vault is sealed.")) => "sealed".into(),
        (Some("InternalServiceError"), Some("The vault is not set up yet.")) => {
            "not_initialised".into()
        }
        (
            Some("InvalidRequestException"),
            Some("The vault is being set up. The owner has to finish that first."),
        ) => "setup_not_finished".into(),
        other => format!("{other:?}"),
    }
}

/// The records of one request.
fn records(w: &World, reply: &Reply) -> Vec<AuditRecord> {
    let id = reply.header("x-request-id");
    let ctx = Context::system("test");
    let vault = &w.s.app().vault;
    let page = vault
        .audit_query(&ctx, &AuditFilter::default(), None, 1000)
        .unwrap();
    page.items
        .into_iter()
        .filter(|a| a.request_id == id)
        .collect()
}
fn denied(w: &World, reply: &Reply, why: Option<&str>) -> bool {
    records(w, reply).iter().any(|a| {
        a.outcome == Outcome::Denied
            && why.is_none_or(|w| a.details.get("why").is_some_and(|d| d == w))
    })
}

#[test]
fn the_table_is_sound() {
    let mut seen = std::collections::HashSet::new();
    for r in routes::all() {
        assert!(seen.insert(name(r)), "{} is there twice", name(r));
        // Every change is recorded; what is not recorded says why.
        match r.audit {
            Audit::Record(action) => assert!(action.contains('.'), "{}", name(r)),
            Audit::Read(why) => {
                assert!(!is_change(r) && !why.is_empty(), "{}", name(r));
            }
        }
        // Without an identity there is a reason.
        match r.access {
            Access::Open(why)
            | Access::Person(why)
            | Access::Machine(why)
            | Access::Signed(why) => {
                assert!(why.len() > 10, "{}", name(r));
            }
            Access::Roles(roles) => assert!(!roles.is_empty(), "{}", name(r)),
        }
        // Nobody without an identity sends a file unasked.
        let file = matches!(r.body, routes::Body::Upload(_) | routes::Body::Restore(_));
        assert!(
            !file || needs_session(r) || r.before.is_some(),
            "{}",
            name(r)
        );
        // Nobody would call it.
        assert!(r.before.is_none() || !needs_session(r), "{}", name(r));
        // A second factor belongs to people.
        assert!(!r.step_up || by_person(r), "{}", name(r));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_route_opens_without_the_right_session() {
    let w = World::new().await;
    let json = |c: &crate::support::Client| c.with("content-type", "application/json");
    for r in routes::all().filter(|r| needs_session(r)) {
        let path = w.path(r.path);
        let nobody = json(&w.s.client());
        let send = |c: crate::support::Client| {
            let (m, path) = (r.method.clone(), path.clone());
            async move { c.send(m, &path, "{}").await }
        };
        for c in [
            nobody.clone(),
            nobody.with(
                "cookie",
                "__Host-sv=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ),
            nobody.with("authorization", "Bearer rubbish"),
        ] {
            let reply = send(c).await;
            assert_eq!(reply.status, 401, "{}", name(r));
            assert_eq!(reply.code(), "unauthenticated", "{}", name(r));
        }
        // The token of the other kind.
        let other = if by_person(r) {
            let token = w.machine.header("authorization");
            let token = token.trim_start_matches("Bearer ");
            json(&w.machine).with("cookie", &format!("__Host-sv={token}"))
        } else {
            let cookie = w.owner.client.header("cookie");
            let token = cookie.trim_start_matches("__Host-sv=");
            json(&w.owner.client).with("authorization", &format!("Bearer {token}"))
        };
        assert_eq!(send(other).await.status, 401, "{}", name(r));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_change_without_the_csrf_token() {
    let all: Vec<_> = routes::all()
        .filter(|r| by_person(r) && is_change(r))
        .collect();
    // Refusals of one person are joined into one record after 20 in a minute, so each gets a few routes.
    let mut w = World::new().await;
    for (n, r) in all.into_iter().enumerate() {
        if n % 24 == 23 {
            w = World::new().await;
        }
        let p = [&w.owner, &w.admin, &w.operator, &w.auditor][n % 4];
        let c = p.client.with("content-type", "application/json");
        for c in [
            c.without("x-csrf-token"),
            c.with("x-csrf-token", ""),
            c.with("x-csrf-token", w.bob.client.header("x-csrf-token")),
        ] {
            let reply = c.send(r.method.clone(), &w.path(r.path), "{}").await;
            assert_eq!(
                (reply.status.as_u16(), reply.code().as_str()),
                (403, "csrf"),
                "{}",
                name(r)
            );
            assert!(denied(&w, &reply, Some("csrf")), "{}", name(r));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_route_opens_for_a_wrong_role() {
    let named: Vec<_> = routes::all()
        .filter_map(|r| match r.access {
            Access::Roles(roles) => Some((r, roles)),
            _ => None,
        })
        .collect();
    let mut refused = 0;
    // sv-core joins the refusals of one person into one record after 20 in a minute, so this goes in parts.
    for part in named.chunks(15) {
        let w = World::new().await;
        let all = [
            (Some(SystemRole::Owner), &w.owner),
            (Some(SystemRole::Admin), &w.admin),
            (Some(SystemRole::Operator), &w.operator),
            (Some(SystemRole::Auditor), &w.auditor),
            (None, &w.bob),
        ];
        for (r, roles) in part {
            for (_, p) in all
                .iter()
                .filter(|(x, _)| x.is_none_or(|x| !roles.contains(&x)))
            {
                let reply = plain(&w, p, r).await;
                assert_eq!(
                    (reply.status.as_u16(), reply.code().as_str()),
                    (403, "forbidden"),
                    "{}",
                    name(r)
                );
                assert!(denied(&w, &reply, None), "{}", name(r));
                refused += 1;
            }
        }
    }
    assert!(refused > 40);
}

#[tokio::test(flavor = "multi_thread")]
async fn administration_asks_for_a_fresh_second_factor() {
    let mut w = World::new().await;
    w.s.clock.advance(6 * 60_000);
    let mut asked = 0;
    for r in routes::all().filter(|r| r.step_up) {
        // Refusals of one person are joined into one record after 20 in a minute.
        if asked % 15 == 14 {
            w = World::new().await;
            w.s.clock.advance(6 * 60_000);
        }
        let reply = plain(&w, &w.owner, r).await;
        assert_eq!(
            (reply.status.as_u16(), reply.code().as_str()),
            (403, "step_up_required"),
            "{}",
            name(r)
        );
        assert!(denied(&w, &reply, Some("step_up")), "{}", name(r));
        asked += 1;
    }
    assert!(asked > 10);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sealed_or_new_vault_answers_nothing() {
    let w = World::new().await;
    w.owner.post("/api/v1/seal", &json!({})).await.is(200);
    let new = on_disk(&Disk::default()).await;
    for r in routes::all().filter(|r| !r.while_sealed) {
        let reply = plain(&w, &w.owner, r).await;
        assert_eq!(
            (reply.status.as_u16(), code(r, &reply).as_str()),
            (503, "sealed"),
            "{}",
            name(r)
        );
        let c = new.client().with("content-type", "application/json");
        let reply = c.send(r.method.clone(), &w.path(r.path), "{}").await;
        assert_eq!(
            (reply.status.as_u16(), code(r, &reply).as_str()),
            (503, "not_initialised"),
            "{}",
            name(r)
        );
    }
}

/// Runs one check for every route, each on a server of its own, some at the same time.
async fn each<F: Future<Output = ()> + Send + 'static>(check: impl Fn(&'static Route) -> F) {
    let mut running = JoinSet::new();
    for r in routes::all() {
        if running.len() >= 6 {
            running.join_next().await.unwrap().unwrap();
        }
        running.spawn(check(r));
    }
    while let Some(done) = running.join_next().await {
        done.unwrap();
    }
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);
impl Write for Log {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Every success is in the audit under the id of the request, and no planted value is in the log or in an answer that
/// is not made to show it.
#[tokio::test(flavor = "multi_thread")]
async fn every_success_is_recorded_and_nothing_secret_is_logged() {
    let log = Log::default();
    let to = log.clone();
    let subscriber = sv_server::logging::subscriber("trace", move || to.clone());
    tracing::subscriber::set_global_default(subscriber).unwrap();
    let planted = Arc::new(Mutex::new(Vec::new()));
    let all = planted.clone();
    each(move |r| {
        let all = all.clone();
        async move {
            if setup(r) {
                // On a server of its own, see foundation.rs and backup.rs.
                return;
            }
            let w = World::new().await;
            let call = w.sample(&r.method, r.path).await;
            let call = call.unwrap_or_else(|| panic!("{} has no sample", name(r)));
            let reply = call.send().await;
            assert_eq!(
                reply.status.as_u16(),
                call.status,
                "{}: {}",
                name(r),
                reply.text()
            );
            if w.s.app().vault.status().sealed {
                w.unseal().await;
            }
            if let Audit::Record(action) = r.audit {
                let found = records(&w, &reply);
                assert!(
                    found
                        .iter()
                        .any(|a| a.action == action && a.outcome == Outcome::Success),
                    "{} left no record {action}: {found:?}",
                    name(r)
                );
                if needs_session(r) {
                    let who = found.iter().find(|a| a.action == action).unwrap();
                    assert!(
                        !who.actor_id.is_empty() && who.source_ip.is_some(),
                        "{}",
                        name(r)
                    );
                }
            }
            let shows = matches!(
                r.path,
                "/" | "/api/v1/secrets/{id}/reveal" | "/api/v1/app/secrets/{*name}"
            );
            assert_eq!(reply.text().contains(VALUE), shows, "{}", name(r));
            all.lock().unwrap().extend(w.planted.iter().cloned());
            let later = w.planted_later.lock().unwrap();
            all.lock().unwrap().extend(later.iter().cloned());
        }
    })
    .await;
    let of_a_setup = crate::owner_attacks::a_whole_setup().await;
    planted.lock().unwrap().extend(of_a_setup);
    let log = log.0.lock().unwrap();
    let text = String::from_utf8_lossy(&log);
    // The capture works, also at the most talkative level.
    assert!(text.contains("DEBUG") && text.contains("sv_server"));
    for p in planted.lock().unwrap().iter() {
        assert!(
            p.len() > 7 && !text.contains(p.as_str()),
            "a secret is in the log"
        );
    }
}

/// The audit record cannot be written: no value leaves, no change is reported as done, nobody is signed in.
#[tokio::test(flavor = "multi_thread")]
async fn without_the_audit_nothing_leaves() {
    each(|r| async move {
        let Audit::Record(_) = r.audit else { return };
        if r.path == "/api/v1/restore/new" {
            // There is no chain yet. The restored vault writes the restore into its own, see backup.rs.
            return;
        }
        let reply = if setup(r) {
            let disk = Disk::default();
            if r.path == setting_up::FINISH {
                let (_s, owner, _) = setting_up::ready_on(&disk).await;
                disk.fail();
                owner.post(r.path, &Value::Null).await
            } else {
                let s = on_disk(&disk).await;
                let body = match r.path {
                    "/api/v1/init" => json!({ "setup_code": s.setup_code(), "shares": 5,
                        "threshold": 3, "auto_unseal": false, "owner_username": OWNER,
                        "owner_password": PASSWORD }),
                    "/api/v1/init/confirm" => json!({ "share": s.init().await[0] }),
                    _ => {
                        s.set_up_open().await;
                        setting_up::body_of(r.path, &s.setup_code(), s.now())
                    }
                };
                disk.fail();
                s.client().post(r.path, &body).await
            }
        } else {
            let w = World::new().await;
            let call = w.sample(&r.method, r.path).await.unwrap();
            w.disk.fail();
            call.send().await
        };
        let text = reply.text();
        assert!(
            !text.contains(VALUE) && !text.contains("SRV1-"),
            "{}",
            name(r)
        );
        assert!(
            !reply.header("set-cookie").contains("__Host-sv="),
            "{}",
            name(r)
        );
        assert!(!text.contains("token"), "{}", name(r));
        if r.path == "/api/v1/auth/saml/acs" {
            // Back to the page, without a session.
            return;
        }
        assert!(
            reply.status.is_server_error(),
            "{}: {} {text}",
            name(r),
            reply.status
        );
    })
    .await;
}
