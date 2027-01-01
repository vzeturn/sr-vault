//! The root key of the vault, sealed by the TPM of this machine (docs/adr/0009).
//!
//! The vault asks, and it alone. The key goes to `systemd-creds` through a pipe, never as an argument, in a file or in a message.
use super::core::{After, Answer, Core, error};
use super::note;
use crate::cmd::Runner;
use crate::proto::{ErrorCode, Response};
use crate::secret::SecretText;

const PROGRAM: &str = "systemd-creds";
/// Bound into the sealed text: another credential of this machine does not open here.
const NAME: &str = "--name=sr-vault-root";
/// 32 bytes as hexadecimal digits.
const KEY_CHARS: usize = 64;
const MAX_SEALED: usize = 16 * 1024;

fn is_key(text: &str) -> bool {
    text.len() == KEY_CHARS && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
fn is_sealed(text: &str) -> bool {
    (1..=MAX_SEALED).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

impl<R: Runner> Core<R> {
    /// Only where the TPM also holds the key of the data partition. With a key file on the disk the whole machine could be copied, and the
    /// copy would open itself.
    fn needs_tpm(&self) -> Result<(), Response> {
        match self.data_key == "tpm" {
            true => Ok(()),
            false => Err(error(ErrorCode::Invalid, "this machine has no TPM")),
        }
    }

    fn creds(&self, args: &[&str], input: &str) -> Result<SecretText, Response> {
        self.runner
            .run(PROGRAM, args, Some(input.as_bytes()))
            .map(SecretText::new)
            .map_err(|e| {
                note(&format!("the TPM and the root key: {e}"));
                error(ErrorCode::Failed, "the TPM did not do it")
            })
    }

    pub(super) fn seal_root(&self, key: &SecretText) -> Answer {
        self.needs_tpm()?;
        if !is_key(key.expose()) {
            return Err(error(ErrorCode::Invalid, "not a key"));
        }
        let args = [
            "encrypt",
            NAME,
            "--with-key=tpm2",
            "--tpm2-device=auto",
            // Secure Boot. The other registers change with every version; they already guard the partition that holds the sealed text.
            "--tpm2-pcrs=7",
            "-",
            "-",
        ];
        let out = self.creds(&args, key.expose())?;
        // In lines of 79 characters.
        let sealed: String = out.expose().split_ascii_whitespace().collect();
        if !is_sealed(&sealed) {
            return Err(error(ErrorCode::Failed, "the TPM gave an unknown answer"));
        }
        Ok((Response::SealedRoot(sealed), After::Nothing))
    }

    /// Not after the recovery key: one person with that key would take the place of the holders of the shares.
    pub(super) fn open_root(&self, sealed: &str) -> Answer {
        self.needs_tpm()?;
        if self.by_recovery {
            return Err(error(
                ErrorCode::Failed,
                "the recovery key opened the data partition: the shares are needed once",
            ));
        }
        if !is_sealed(sealed) {
            return Err(error(ErrorCode::Invalid, "not a sealed key"));
        }
        let args = ["decrypt", NAME, "--newline=no", "-", "-"];
        let key = self.creds(&args, sealed)?;
        if !is_key(key.expose()) {
            return Err(error(ErrorCode::Failed, "the TPM gave an unknown answer"));
        }
        Ok((Response::Root(key), After::Nothing))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::CmdError;
    use crate::proto::{Request, Role, Verdict};
    use crate::slots::{Boot, DiskId, Slot};
    use std::cell::RefCell;

    const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    /// Notes the command line and gives a fixed answer.
    struct Fake {
        seen: RefCell<Vec<String>>,
        answer: Result<String, ()>,
    }
    impl Runner for Fake {
        fn run(
            &self,
            program: &'static str,
            args: &[&str],
            _: Option<&[u8]>,
        ) -> Result<String, CmdError> {
            let line = format!("{program} {}", args.join(" "));
            self.seen.borrow_mut().push(line);
            self.answer.clone().map_err(|()| CmdError {
                program,
                code: Some(1),
                message: "TPM".into(),
            })
        }
    }
    fn core(kind: &'static str, answer: Result<&str, ()>) -> Core<Fake> {
        let fake = Fake {
            seen: RefCell::default(),
            answer: answer.map(String::from),
        };
        let boot = Boot {
            id: DiskId::parse("01234567-89ab-4cde-8f01-23456789abcd").unwrap(),
            slot: Slot::A,
        };
        let mut c = Core::new(fake, super::super::host::Paths::system(), boot);
        c.data_key = kind;
        c
    }
    fn code(r: Answer) -> ErrorCode {
        match r {
            Err(Response::Error { code, .. }) => code,
            _ => panic!("no refusal"),
        }
    }

    #[test]
    fn the_key_never_stands_on_the_command_line() {
        let c = core("tpm", Ok("QUJD\nREVG\n"));
        let (r, _) = c.seal_root(&SecretText::new(KEY.into())).unwrap();
        assert!(matches!(r, Response::SealedRoot(s) if s == "QUJDREVG"));
        let seen = c.runner.seen.borrow();
        assert!(seen[0].contains("--with-key=tpm2") && !seen[0].contains(KEY));
    }

    #[test]
    fn attack_a_machine_without_tpm_seals_and_opens_nothing() {
        let c = core("key_file", Ok(KEY));
        assert_eq!(
            code(c.seal_root(&SecretText::new(KEY.into()))),
            ErrorCode::Invalid
        );
        assert_eq!(code(c.open_root("QUJD")), ErrorCode::Invalid);
        assert!(c.runner.seen.borrow().is_empty());
    }

    #[test]
    fn attack_the_recovery_key_does_not_take_the_place_of_the_shares() {
        let mut c = core("tpm", Ok(KEY));
        c.by_recovery = true;
        assert_eq!(code(c.open_root("QUJD")), ErrorCode::Failed);
        assert!(c.runner.seen.borrow().is_empty());
    }

    #[test]
    fn a_tpm_that_refuses_or_a_strange_answer_gives_no_key() {
        assert_eq!(
            code(core("tpm", Err(())).open_root("QUJD")),
            ErrorCode::Failed
        );
        assert_eq!(
            code(core("tpm", Ok("short")).open_root("QUJD")),
            ErrorCode::Failed
        );
        let c = core("tpm", Ok(KEY));
        for bad in ["", "--help", "a b", "a\nb"] {
            assert_eq!(code(c.open_root(bad)), ErrorCode::Invalid);
        }
        assert!(matches!(c.open_root("QUJD"), Ok((Response::Root(k), _)) if k.expose() == KEY));
    }

    #[test]
    fn attack_the_console_cannot_ask_for_the_root_key() {
        let open = Request::OpenRoot {
            sealed: "QUJD".into(),
        };
        let seal = Request::SealRoot {
            key: SecretText::new(KEY.into()),
        };
        for r in [&open, &seal] {
            assert_eq!(r.allowed(Role::Console, true), Verdict::No);
            assert_eq!(r.allowed(Role::Vault, false), Verdict::Yes);
            assert!(!r.works_locked() && !r.from_a_person());
        }
        assert!(!format!("{seal:?}").contains(KEY));
    }
}
