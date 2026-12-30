//! Walks through the route table: the same questions to every route (docs/tests/sv-server.md, T1 to T9).
use hyper::Method;
use sv_server::routes::{self, Access, Audit, Route};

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
