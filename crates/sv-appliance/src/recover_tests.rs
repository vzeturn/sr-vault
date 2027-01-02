//! The ways back as the menu of the console shows them.
use super::*;
use crate::client::ClientError;
use crate::console::console_tests::{Fake, fake};
use crate::console::{self, Backend};
use crate::proto::{DataState, Request, Response};
use crate::secret::SecretText;
use crate::ui::testing::Script;
use serde_json::{Value, json};
use std::os::unix::net::UnixListener;
use std::time::Duration;

/// A machine with an open vault that says which ways back it has.
struct Vault {
    machine: Fake,
    state: Value,
    /// `recover` and `reset_owner`.
    ways: (bool, bool),
}

impl Backend for Vault {
    fn call(&mut self, r: Request) -> Result<Response, ClientError> {
        self.machine.call(r)
    }
    fn vault(&mut self) -> io::Result<(sv_types::Status, String)> {
        Ok((serde_json::from_value(self.state.clone())?, "AA:BB".into()))
    }
    fn unseal(&mut self, s: &SecretText) -> io::Result<bool> {
        self.machine.unseal(s)
    }
    fn recovery(&mut self, _: &ConsoleRequest) -> io::Result<ConsoleAnswer> {
        let ways = json!({ "recover": self.ways.0, "reset_owner": self.ways.1 });
        Ok(serde_json::from_value(
            json!({ "status": self.state, "ways": ways }),
        )?)
    }
}

const FIRST: &str = "|Show the state again";

/// The entries of the menu, in their order.
fn entries(ways: (bool, bool)) -> Vec<String> {
    let mut b = Vault {
        machine: fake(DataState::Open),
        state: json!({ "initialised": true, "sealed": false, "version": "1.0.0", "shares_needed": 3,
            "shares_given": 0, "auto_unseal": false, "time": 0, "recovery": null }),
        ways,
    };
    let mut ui = Script::new(&["0"]);
    console::round(&mut ui, &mut b).unwrap();
    let shown = ui.seen.remove(0);
    let from = shown.rfind(FIRST).unwrap();
    shown[from + 1..].split('|').map(str::to_owned).collect()
}

/// Who knows that "Restart" is number 9 must not hit another step because the vault offers one more.
#[test]
fn a_way_back_that_appears_changes_no_number_of_the_menu() {
    let plain = entries((false, false));
    for ways in [(true, false), (false, true), (true, true)] {
        let more = entries(ways);
        assert!(more.len() > plain.len(), "{ways:?}");
        assert_eq!(more[..plain.len()], plain[..], "{ways:?}");
    }
}

/// The vault takes the call and says nothing: the question that the menu asks gives up.
#[test]
fn a_vault_that_hangs_is_not_waited_for_by_the_menu() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("recover.sock");
    let hangs = UnixListener::bind(&path).unwrap();
    let since = Instant::now();
    assert!(call(&path, &ConsoleRequest::default()).is_err());
    assert!(since.elapsed() < Duration::from_secs(5));
    drop(hangs);
}
