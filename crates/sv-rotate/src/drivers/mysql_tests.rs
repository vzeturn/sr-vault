use super::*;
use crate::drivers::mysql_sql::{Form, Grant, built_in, form, grant, is_high, is_the_account};
use crate::drivers::mysql_sql::{may_change, no_change, quote, rules, variables};
use crate::secret::Secret;
use std::collections::BTreeMap;

fn account(user: &str, host: Option<&str>) -> Account {
    Account {
        user: user.into(),
        host: host.map(str::to_owned),
    }
}

fn server(mariadb: bool) -> Server {
    Server {
        mariadb,
        version: String::new(),
        me: "sv-rotator@%".into(),
        read_only: false,
        backslash_escapes: true,
    }
}

fn found(user: &str) -> Found {
    Found {
        user: user.into(),
        host: "%".into(),
        plugin: CACHING_SHA2.into(),
        locked: false,
        expired: false,
        several_ways: false,
        second_password: false,
        high: false,
    }
}

fn line(text: &str) -> Grant {
    grant(text).unwrap()
}

#[test]
fn attack_a_value_cannot_leave_its_quotes() {
    let q = |text, escapes| quote(text, escapes).unwrap().to_string();
    assert_eq!(q("a'; DROP USER b; -- ", true), "'a''; DROP USER b; -- '");
    assert_eq!(q("a\\' OR 1", true), "'a\\\\'' OR 1'");
    assert_eq!(q("a\\' OR 1", false), "'a\\'' OR 1'");
    assert_eq!(q("end\\", true), "'end\\\\'");
    assert_eq!(
        q("Nguyễn \u{2019}\u{ff07}", true),
        "'Nguyễn \u{2019}\u{ff07}'"
    );
    assert!(quote("a\0b", true).is_err() && quote("a\0b", false).is_err());
    let new = Secret::new("x'y\\z");
    let statement = server(false)
        .alter("o'brien", "%", CACHING_SHA2, Form::Clear, &new)
        .unwrap();
    assert_eq!(
        statement.as_str(),
        "ALTER USER 'o''brien'@'%' IDENTIFIED WITH caching_sha2_password BY 'x''y\\\\z'"
    );
    assert!(!statement.contains("RETAIN"));
    // MariaDB gets the hash, so its logs never hold the password.
    let hashed = server(true)
        .alter("app", "%", NATIVE, Form::Hash, &Secret::new("password"))
        .unwrap();
    assert_eq!(
        hashed.as_str(),
        "ALTER USER 'app'@'%' IDENTIFIED BY PASSWORD '*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19'"
    );
    // A plugin name of the server is not pasted into a statement.
    assert!(
        server(false)
            .alter("app", "%", "x BY 'y'", Form::Clear, &new)
            .is_err()
    );
    for bad in ["", "a\0"] {
        let bad = Secret::new(bad);
        assert!(
            server(false)
                .alter("app", "%", NATIVE, Form::Clear, &bad)
                .is_err()
        );
    }
}

#[test]
fn an_account_is_user_and_host() {
    let read = |t| sql::account(t).unwrap();
    assert_eq!(read("app"), account("app", None));
    assert_eq!(read("app@%"), account("app", Some("%")));
    assert_eq!(read("a@b@192.0.2.%"), account("a@b", Some("192.0.2.%")));
    assert_eq!(read("'a@b'@'%'"), account("a@b", Some("%")));
    assert_eq!(
        read("`o``brien`@localhost"),
        account("o`brien", Some("localhost"))
    );
    assert_eq!(read("'a@b'"), account("a@b", None));
    for bad in [
        "",
        "@%",
        "app@",
        "''@'%'",
        "'app",
        "'app'x",
        "'app'@'%' --",
        "a\nb",
        "app@a\0",
    ] {
        assert!(sql::account(bad).is_err(), "{bad:?}");
    }
    let driver = MysqlDriver::new(DenyList::default());
    let target = Target::one("db.example.test", 3306, &BTreeMap::new()).unwrap();
    let key = |a| driver.account_key(&target, a);
    assert_eq!(key("app"), key("'app'@'%'"));
    assert_eq!(key("app@192.0.2.1"), key("app@%"));
    assert_ne!(key("app"), key("App"));
    assert!(driver.check_target(&target).is_ok());
}

#[test]
fn another_account_of_the_same_name_does_not_count() {
    assert!(is_the_account("app@%", &account("app", None)));
    assert!(is_the_account(
        "app@LocalHost",
        &account("app", Some("localhost"))
    ));
    for (current, meant) in [
        ("@localhost", account("app", None)),
        ("App@%", account("app", None)),
        ("app@localhost", account("app", Some("%"))),
        ("skip-grants user@skip-grants host", account("app", None)),
        ("app", account("app", None)),
    ] {
        assert!(!is_the_account(current, &meant), "{current}");
    }
}

#[test]
fn attack_protected_accounts_are_never_changed() {
    let driver = MysqlDriver::new(DenyList::new(["payroll", "pms@%"]));
    for name in [
        "root",
        "Root@localhost",
        "'root'@'192.0.2.7'",
        "mysql",
        "mysql.sys@localhost",
        "mysql.session",
        "mysql.infoschema@localhost",
        "mariadb.sys",
        "sa",
        "smile",
        "payroll@%",
        "'payroll'@'192.0.2.1'",
        "pms@%",
        "@localhost",
    ] {
        assert!(driver.never_changed(name).is_err(), "{name}");
    }
    assert!(driver.never_changed("app@%").is_ok());
    assert!(built_in("PUBLIC") && !built_in("app"));

    for high in [
        "GRANT SUPER ON *.* TO `a`@`%`",
        // The line as MySQL sends it: no blank between dynamic rights.
        "GRANT CONNECTION_ADMIN,SYSTEM_USER ON *.* TO `a`@`%`",
        "GRANT ROLE_ADMIN ON *.* TO `a`@`%`",
        // To act as any other account, root included.
        "GRANT SET USER ON *.* TO `a`@`%`",
        "GRANT SET_USER_ID ON *.* TO `a`@`%`",
        "GRANT SELECT, SET_ANY_DEFINER ON *.* TO `a`@`%`",
        "GRANT SELECT, CREATE USER ON *.* TO `a`@`%`",
        "GRANT SELECT, INSERT, UPDATE ON *.* TO `a`@`%`",
        "GRANT UPDATE ON `mysql`.* TO `a`@`%`",
        "GRANT INSERT ON `mysql`.`global_priv` TO `a`@`%`",
        // A right on one column is enough to write a password.
        "GRANT SELECT (`User`, `Host`), UPDATE (`Host`, `authentication_string`) ON `mysql`.`user` TO `a`@`%`",
        // The name of a schema in a grant is a pattern.
        "GRANT UPDATE ON `%`.* TO `a`@`%`",
        "GRANT UPDATE ON `%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%l`.* TO `a`@`%`",
        "GRANT SELECT, INSERT ON `my%`.* TO `a`@`%`",
        "GRANT DELETE ON `mysq_`.* TO `a`@`%`",
        "GRANT ALL PRIVILEGES ON *.* TO `a`@`%` WITH GRANT OPTION",
        "GRANT SELECT ON *.* TO `a`@`%` WITH GRANT OPTION",
        "GRANT PROXY ON ''@'' TO `a`@`%` WITH GRANT OPTION",
    ] {
        assert!(is_high(&line(high)), "{high}");
    }
    for low in [
        "GRANT USAGE ON *.* TO `a`@`%` IDENTIFIED BY PASSWORD '*0000'",
        "GRANT SELECT, PROCESS ON *.* TO `a`@`%`",
        "GRANT SELECT ON `mysql`.* TO `a`@`%`",
        "GRANT CONNECTION_ADMIN,BACKUP_ADMIN ON *.* TO `a`@`%`",
        "GRANT ALL PRIVILEGES ON `shop`.* TO `a`@`%` WITH GRANT OPTION",
        "GRANT SELECT (`User`) ON `mysql`.`user` TO `a`@`%`",
        "GRANT ALL PRIVILEGES ON `my_shop%`.* TO `a`@`%`",
        "GRANT ALL PRIVILEGES ON `mysq\\_`.* TO `a`@`%`",
        // Only the name of a whole schema is a pattern, not the one before a table.
        "GRANT UPDATE ON `mysq_`.`t` TO `a`@`%`",
        "SET DEFAULT ROLE `r` FOR `a`@`%`",
    ] {
        assert!(!is_high(&line(low)), "{low}");
    }
    assert_eq!(
        line("GRANT `r`@`%`,`o``k`@`%` TO `a`@`%` WITH ADMIN OPTION"),
        Grant::Roles(vec![
            ("r".into(), Some("%".into())),
            ("o`k".into(), Some("%".into()))
        ])
    );
    assert_eq!(
        line("GRANT `dba` TO `a`@`%`"),
        Grant::Roles(vec![("dba".into(), None)])
    );
    for right in [
        "GRANT CREATE USER ON *.* TO `r`@`%`",
        "GRANT UPDATE ON `mysql`.* TO `r`@`%`",
        "GRANT ALL PRIVILEGES ON *.* TO `r`@`%`",
    ] {
        assert!(may_change(&line(right)), "{right}");
    }
    for not in [
        "GRANT SELECT ON `mysql`.* TO `r`@`%`",
        "GRANT UPDATE ON `shop`.* TO `r`@`%`",
        "GRANT CREATE USER ON `shop`.* TO `r`@`%`",
        "GRANT CREATE ON *.* TO `r`@`%`",
    ] {
        assert!(!may_change(&line(not)), "{not}");
    }

    let refused = |server: &Server, right, replica, found| {
        driver
            .allow(server, right, replica, found)
            .map(drop)
            .err()
            .map(|e| e.code)
    };
    let s = server(false);
    assert_eq!(refused(&s, true, false, Some(found("app"))), None);
    assert_eq!(refused(&s, true, false, None), Some("account_not_found"));
    assert_eq!(
        refused(&s, true, false, Some(found("sv-rotator"))),
        Some("denied_account")
    );
    let with = |change: fn(&mut Found)| {
        let mut f = found("app");
        change(&mut f);
        Some(f)
    };
    for (f, code) in [
        (with(|f| f.plugin = "auth_socket".into()), "denied_account"),
        (with(|f| f.plugin = "ed25519".into()), "denied_account"),
        (with(|f| f.plugin = String::new()), "denied_account"),
        (with(|f| f.several_ways = true), "denied_account"),
        (with(|f| f.second_password = true), "denied_account"),
        (with(|f| f.high = true), "privileged_account"),
        (with(|f| f.locked = true), "account_disabled"),
    ] {
        assert_eq!(refused(&s, true, false, f), Some(code));
    }
    assert_eq!(
        refused(&s, false, false, Some(found("app"))),
        Some("missing_right")
    );
    assert_eq!(
        refused(&s, true, true, Some(found("app"))),
        Some("read_only")
    );
    let mut read_only = server(true);
    // The change would move this account to another plugin there.
    assert_eq!(
        refused(&read_only, true, false, Some(found("app"))),
        Some("denied_account")
    );
    read_only.read_only = true;
    assert_eq!(
        refused(&read_only, true, false, with(|f| f.plugin = NATIVE.into())),
        Some("read_only")
    );
}

#[test]
fn what_cannot_be_read_is_refused() {
    for bad in [
        "",
        "DENY x",
        "GRANT",
        "GRANT SELECT",
        "GRANT `r",
        "GRANT `r` FROM x",
        "GRANT `r`@x TO y",
    ] {
        assert!(grant(bad).is_err(), "{bad:?}");
    }
    let row = |values: &[&str]| values.iter().map(|v| Some((*v).to_owned())).collect();
    let read = |v: &str, read_only: &str| {
        Server::read(&row(&[v, "r@%", read_only, ""])).map_err(|e| e.code)
    };
    assert!(read("8.0.40", "0").is_ok_and(|s| !s.mariadb && !s.read_only));
    assert!(read("11.4.4-MariaDB-ubu2404", "1").is_ok_and(|s| s.mariadb && s.read_only));
    // Anything but a plain "no" counts as read only.
    assert!(read("8.4.3", "").is_ok_and(|s| s.read_only));
    assert_eq!(read("5.7.44", "0").err(), Some("version"));
    assert_eq!(read("10.3.1-MariaDB", "0").err(), Some("version"));
    assert_eq!(read("latest", "0").err(), Some("unreadable"));
    assert!(Server::read(&vec![None, None, None, None]).is_err());
    assert!(cell(&Vec::new(), 0).is_err());
}

#[test]
fn only_some_errors_prove_no_change() {
    for code in [1045, 1142, 1227, 1133, 1290, 1819, 1205, 1396, 1064] {
        assert!(no_change(code).is_some(), "{code}");
    }
    // Interrupted, shutting down, time limits, lost connection, no number.
    for code in [0, 1053, 1317, 1927, 1969, 2013, 3024, 4031, u16::MAX] {
        assert!(no_change(code).is_none(), "{code}");
    }
}

#[test]
fn password_rules_are_told() {
    let set = |pairs: &[(&str, &str)]| {
        let rows: Vec<Row> = pairs
            .iter()
            .map(|(k, v)| vec![Some((*k).to_owned()), Some((*v).to_owned())])
            .collect();
        variables(&rows).unwrap()
    };
    assert_eq!(rules(&set(&[("general_log", "ON")])), (false, vec![]));
    let (checked, problems) = rules(&set(&[
        ("validate_password.length", "20"),
        ("validate_password.number_count", "2"),
        ("validate_password.dictionary_file", "/x"),
    ]));
    let codes: Vec<_> = problems.iter().map(|p| p.code.as_str()).collect();
    assert!(checked);
    assert_eq!(
        codes,
        [
            "password_length",
            "password_characters",
            "password_dictionary"
        ]
    );
    assert!(problems.iter().all(|p| !p.blocking));
    assert_eq!(
        form(false, &set(&[("general_log", "ON")])).unwrap(),
        Form::Clear
    );
    assert!(form(false, &set(&[("general_log", "ON"), ("log_raw", "ON")])).is_err());
    assert_eq!(
        form(true, &set(&[("general_log", "ON")])).unwrap(),
        Form::Hash
    );
    let strict = [
        ("simple_password_check_minimal_length", "8"),
        ("strict_password_validation", "ON"),
    ];
    assert_eq!(form(true, &set(&strict)).unwrap(), Form::Clear);
    for log in ["general_log", "slow_query_log", "log_bin"] {
        let mut logged = strict.to_vec();
        logged.push((log, "ON"));
        assert!(form(true, &set(&logged)).is_err(), "{log}");
    }
}
