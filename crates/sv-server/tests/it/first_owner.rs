//! An owner of a vault in use without a second factor: every way on. During the setup see setting_up.rs.
use crate::auth::ENROL;
use crate::recovery::{NEW, NEW_PASSWORD, recover};
use crate::support::*;
use serde_json::{Value, json};

/// F2, F3: after the setup its code is refused, also for an owner who has no second factor. The step on the console, with
/// the shares, opens the way: under the same name or another one.
#[tokio::test(flavor = "multi_thread")]
async fn after_the_setup_only_the_console_opens_the_way() {
    for (name, password) in [(OWNER, NEW_PASSWORD), (NEW, NEW_PASSWORD)] {
        let s = Server::start().await;
        let code = s.setup_code();
        let shares = s.set_up().await;
        let t = s.password("local", OWNER, PASSWORD).await.is(200).json();
        let body = json!({ "ticket": t["ticket"], "enrol_code": code });
        s.client().post(ENROL, &body).await.fails(401, "bad_code");

        // Without the right shares nothing changes.
        let wrong: Vec<String> = shares[..3]
            .iter()
            .map(|x| x.chars().rev().collect())
            .collect();
        let no = recover(&s, &wrong, name, password).await;
        assert_eq!(no["recovered"], Value::Null, "{}", no["code"]);

        let done = recover(&s, &shares[..3], name, password).await;
        let new = done["recovered"]["enrol_code"].as_str();
        let new = new.unwrap_or_else(|| panic!("{}: {}", done["code"], done["message"]));
        s.enrol("local", name, password, new).await;
        // Closed for good.
        let again = recover(&s, &shares[..3], "third", password).await;
        assert_eq!(again["code"], "conflict");
    }
}
