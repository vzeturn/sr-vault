//! What the menu tells the root service about the person at the keys.
use super::*;
use crate::proto::{Change, Interface};
use crate::secret::code;
use crate::slots::Slot;
use crate::ui::testing::Script;

/// A machine that answers the questions of the menu and counts the keys it hears of.
pub(crate) struct Fake {
    status: Status,
    /// How often the screen said that somebody is at the keys.
    keys: u32,
}

pub(crate) fn fake(data: DataState) -> Fake {
    let status = Status {
        version: "1.0.0".into(),
        hostname: "vault".into(),
        language: "en".into(),
        slot: Slot::A,
        other_slot_usable: false,
        data,
        data_key: "tpm".into(),
        interfaces: vec![Interface {
            name: "eth0".into(),
            mac: "02".into(),
            up: true,
            addresses: vec!["10.0.0.20/24".into()],
        }],
        pending: None::<Change>,
        settings_applied: true,
        update: UpdateState::None,
        vault_running: true,
        failed_units: vec![],
        setup_open: false,
    };
    Fake { status, keys: 0 }
}

impl Backend for Fake {
    fn call(&mut self, r: Request) -> Result<Response, ClientError> {
        let refused = || {
            Err(ClientError::Refused {
                code: ErrorCode::LoginNeeded,
                message: "no".into(),
            })
        };
        match r {
            Request::Status => Ok(Response::Status(Box::new(self.status.clone()))),
            Request::SetupCode => Ok(Response::SetupCode(
                self.status.setup_open.then(|| code(4).unwrap()),
            )),
            // Nobody has given the password.
            Request::Present => {
                self.keys += 1;
                refused()
            }
            _ => refused(),
        }
    }
    fn vault(&mut self) -> io::Result<(sv_types::Status, String)> {
        Err(io::ErrorKind::ConnectionRefused.into())
    }
    fn unseal(&mut self, _: &SecretText) -> io::Result<bool> {
        Err(io::ErrorKind::ConnectionRefused.into())
    }
    fn recovery(&mut self, _: &ConsoleRequest) -> io::Result<ConsoleAnswer> {
        Err(io::ErrorKind::ConnectionRefused.into())
    }
}

/// The menu asks for the state again and again; only a key says that somebody is there.
#[test]
fn the_menu_reports_keys_and_not_its_own_questions() {
    let mut b = fake(DataState::Open);
    round(&mut Script::new(&["<wait>"; 40]), &mut b).unwrap_err();
    assert_eq!(b.keys, 0, "nobody was there");
    round(&mut Script::new(&["<wait>", "<key>", "<wait>"]), &mut b).unwrap_err();
    assert_eq!(b.keys, 1);
    round(&mut Script::new(&["<wait>", "0"]), &mut b).unwrap();
    assert_eq!(b.keys, 2, "a choice is a key too");
}
