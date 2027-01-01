use super::*;
use crate::secret::Secret;

fn server(version: i32, createrole: bool) -> Server {
    Server {
        version,
        hash: "scram-sha-256".into(),
        read_only: false,
        superuser: false,
        createrole,
        me: "vault".into(),
    }
}
fn role(name: &str) -> Role {
    Role {
        name: name.into(),
        can_login: true,
        admin_option: true,
        ..Role::default()
    }
}
fn login(name: &str) -> Login {
    Login {
        username: name.into(),
        password: Secret::new("made-up"),
    }
}
fn code(r: Result<Role, DriverError>) -> &'static str {
    r.map_or_else(|e| e.code, |_| "allowed")
}

#[test]
fn attack_accounts_that_are_never_changed() {
    let driver = PostgresDriver::new(DenyList::new(["smile"]));
    let admin = login("vault");
    let may = |s: &Server, r: Role| {
        let name = r.name.clone();
        code(driver.allow(Access::Admin(&admin), s, Some(r), &name))
    };
    let mut boss = server(170_000, true);
    for name in ["smile", "SMILE", "sa", "pg_monitor", "PG_x"] {
        assert_eq!(may(&boss, role(name)), "denied_account", "{name}");
        boss.superuser = !boss.superuser; // the same for any rotation account
    }
    assert_eq!(may(&boss, role("vault")), "denied_account");
    for changed in [
        |r: &mut Role| r.superuser = true,
        |r: &mut Role| r.super_member = true,
    ] {
        let mut r = role("app");
        changed(&mut r);
        boss.superuser = true;
        assert_eq!(may(&boss, r), "privileged_account");
    }
    // A sign-in of its own changes only itself, also when it is the rotation account.
    let own = |who: &Login, name: &str| {
        code(driver.allow(Access::Own(who), &boss, Some(role(name)), name))
    };
    assert_eq!(own(&login("app"), "other"), "denied_account");
    assert_eq!(own(&login("vault"), "vault"), "allowed");
    assert_eq!(own(&login("smile"), "smile"), "denied_account");
}

#[test]
fn who_may_change() {
    let driver = PostgresDriver::new(DenyList::default());
    let admin = login("vault");
    let may = |s: &Server, r: Option<Role>| code(driver.allow(Access::Admin(&admin), s, r, "app"));
    let with = |change: fn(&mut Role)| {
        let mut r = role("app");
        change(&mut r);
        Some(r)
    };
    let new = server(160_000, true);
    let old = server(150_004, true);
    assert_eq!(may(&new, Some(role("app"))), "allowed");
    assert_eq!(
        may(&server(170_000, false), Some(role("app"))),
        "missing_right"
    );
    assert_eq!(may(&new, None), "account_not_found");
    assert_eq!(may(&new, with(|r| r.admin_option = false)), "missing_right");
    assert_eq!(may(&old, with(|r| r.admin_option = false)), "allowed");
    assert_eq!(may(&old, with(|r| r.replication = true)), "missing_right");
    assert_eq!(may(&new, with(|r| r.replication = true)), "allowed");
    assert_eq!(may(&new, with(|r| r.can_login = false)), "account_disabled");
    assert_eq!(may(&new, with(|r| r.expired = true)), "account_disabled");
    let mut standby = server(170_000, true);
    standby.read_only = true;
    assert_eq!(may(&standby, Some(role("app"))), "read_only");
    assert_eq!(new.version_text(), "16.0");
    assert_eq!(old.version_text(), "15.4");
}
