//! The groups of the VM test: what each one has to say, which state it needs, how many run at once and the one result.
use crate::{Res, say};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc;
use std::thread;

/// "At most four virtual machines at once": a group runs one machine at a time.
pub const MAX_JOBS: usize = 4;
/// A machine has 3 GB; QEMU, the TPM and the browser of the test beside it.
const KIB_PER_JOB: u64 = 4 * 1024 * 1024;

pub struct Group {
    pub name: &'static str,
    /// The group that makes the state of the machine this one starts from.
    pub after: Option<&'static str>,
    /// The start of the text of every check. One without a result is red.
    pub checks: &'static [&'static str],
}

/// What one group said.
#[derive(Default)]
pub struct Outcome {
    /// Text of a passed check and the seconds since the start of the run.
    pub ok: Vec<(String, u64)>,
    pub red: Vec<String>,
    /// Lines of the group, printed in one piece.
    pub log: Vec<String>,
}

pub const UEFI: Group = Group {
    name: "uefi",
    after: None,
    checks: &[
        "installation with a TPM and without a recovery key is refused",
        "the refused installation wrote nothing to the disk",
        "unattended installation from the ISO",
        "the same setup file does not install a second time",
        "first start from the disk, TPM opened the data partition",
        "no failed service, settings applied",
        "after the first start the TPM asks for the programs, Secure Boot and the files of the start",
        "HTTPS answers on the address of the machine",
        "the server gives the browser interface, not the placeholder",
        "the vault is set up in six steps with the setup code from the console: a wrong code is refused, no secret is shown before the finish, the server restarts the machine and the shares open it; the owner signs in with a second factor and changes settings, a program reads its secret",
        "the console shows the setup code until the finish, and none after it, and the old code is refused",
        "a good update starts in the other slot and stays",
        "HTTPS answers on the address of the machine",
        "after the update the same vault is there, closed",
        "nothing answers on ports 22, 80, 111 and 5355",
        "the bad update starts on trial",
        "a bad update goes back to the old version by itself",
        "after the way back the same vault is there, closed",
        "the vault, closed again by the owner, opens with its shares given one by one at the console",
    ],
};

pub const NETWORK: Group = Group {
    name: "network",
    after: Some("uefi"),
    checks: &[
        "the previous version starts and the TPM opens the data for it",
        "the previous version starts and the TPM opens the data for it",
        "an address that another machine uses is refused",
        "the old address still answers after the refusal",
        "the new address answers and the old one is gone",
        "without confirmation the old address returned by itself",
        "a confirmed address stays",
        "a client network without the own computer locks it out",
        "after a power cut before the confirmation the old settings are back",
    ],
};

pub const ATTACK: Group = Group {
    name: "attack",
    after: Some("uefi"),
    checks: &[
        "attack: with a changed command line the data partition stays locked",
        "attack: with a changed initramfs the data partition stays locked",
        "attack: a changed root file system does not start",
        "the disk as it was before opens again without a key",
        "with another TPM the data partition stays locked",
        "with another TPM the recovery key opens it",
        "from then on the other TPM opens it",
    ],
};

pub const BIOS: Group = Group {
    name: "bios",
    after: None,
    checks: &[
        "installation with the screens over the serial port; a gateway outside of the subnet is refused",
        "start from the disk with BIOS, key from the disk",
    ],
};

pub const VMWARE: Group = Group {
    name: "vmware",
    after: None,
    checks: &[
        "vmware-tpm: unattended installation from the ISO",
        "vmware-tpm: start from the disk, data open, no failed service, settings applied",
        "vmware-tpm: after the first start the TPM asks for the programs, Secure Boot and the files of the start",
        "vmware-tpm: the next start opens the data without anybody",
        "vmware-tpm: moved without its TPM the data partition stays locked",
        "vmware-tpm: moved without its TPM the recovery key opens it",
        "vmware-no-tpm: unattended installation from the ISO",
        "vmware-no-tpm: start from the disk, data open, no failed service, settings applied",
        "vmware-no-tpm: after a restart the key from the disk opens the data",
    ],
};

pub const SHORT: Group = Group {
    name: "short",
    after: None,
    checks: &[
        "short: unattended installation from the ISO",
        "short: start from the disk, data open, no failed service, settings applied",
        "HTTPS answers on the address of the machine",
        "the server gives the browser interface, not the placeholder",
        "the vault is set up in six steps with the setup code from the console: a wrong code is refused, no secret is shown before the finish, the server restarts the machine and the shares open it; the owner signs in with a second factor and changes settings, a program reads its secret",
        "the console shows the setup code until the finish, and none after it, and the old code is refused",
        "the vault, closed again by the owner, opens with its shares given one by one at the console",
    ],
};

pub const RESET: Group = Group {
    name: "reset",
    after: None,
    checks: &[
        "reset: unattended installation from the ISO",
        "reset: start from the disk, data open, no failed service, settings applied",
        SHORT.checks[2],
        SHORT.checks[3],
        SHORT.checks[4],
        SHORT.checks[5],
        "the console offers no owner reset while the vault is sealed",
        "owner reset: a share given twice is refused at once and does not count",
        "owner reset with a mistyped name is refused and changes nothing",
        "owner reset left alone: after five minutes the typed shares are gone and nothing is changed",
        "owner reset with the shares kept and the right name ends the old password, the old phone and the old session",
        "after the owner reset: the new password and the code shown once set up a new second factor",
    ],
};

pub const CLOCK: Group = Group {
    name: "clock",
    after: None,
    checks: &[
        "clock: unattended installation from the ISO",
        "clock: start from the disk, data open, no failed service, settings applied",
        "a clock seven hours ahead is named at the first sign-in",
        "the setup code sets the clock, the clock stays over the restart and the setup finishes",
        "after the finish the setup code sets no clock",
        "a clock wrong again lets nobody in",
        "the time server given with Change network puts the clock right",
        "a test of the log server gets through the firewall of the machine",
    ],
};

/// From installations of the release before, so it needs the ISO of that release.
pub const UPGRADE: Group = Group {
    name: "upgrade",
    after: None,
    checks: &[
        "rc2: unattended installation from the ISO",
        "rc2: start from the disk, data open, no failed service, settings applied",
        "the stuck installation runs 0.1.0-rc.2",
        "upgraded one hour later: the setup is open again",
        "upgraded one hour later: the six steps go to the end",
        "upgraded a day later: the setup is open again",
        "upgraded a day later: the six steps go to the end",
        "rc2-used: unattended installation from the ISO",
        "rc2-used: start from the disk, data open, no failed service, settings applied",
        "a vault of 0.1.0-rc.2 in use stays strict after the upgrade",
        "the way back to 0.1.0-rc.2 opens the same vault",
    ],
};

/// A vault of the release before, set up and in use, so it needs the ISO of that release.
pub const NEXT: Group = Group {
    name: "next",
    after: None,
    checks: &[
        "next: unattended installation from the ISO",
        "next: start from the disk, data open, no failed service, settings applied",
        "the first installation runs another version than the update",
        "HTTPS answers on the address of the machine",
        "the server gives the browser interface, not the placeholder",
        "the vault is set up in six steps with the setup code from the console: a wrong code is refused, no secret is shown before the finish, the server restarts the machine and the shares open it; the owner signs in with a second factor and changes settings, a program reads its secret",
        "the console shows the setup code until the finish, and none after it, and the old code is refused",
        "after the update from the release before",
        "the servers saved with the old version can be contacted after the update, and the audit names them",
        "a person of the directory signs in over LDAPS with a second factor",
        "a wrong password of the directory is refused, and the audit says why",
        "a wrong second factor after the right password of the directory is refused, and the audit says why",
        "an account that the directory has locked is refused with the right password, with the answer of a wrong one",
        "an account that is switched off in the directory is refused with the answer of a wrong password",
        "the same person signs in again when the directory has unlocked the account",
        "the audit records arrive at the log server",
        "the test of settings/ldap says that the server works",
        "the test of settings/syslog says that the server works",
        "web Environment: the directory and the log server",
        "a test of the log server gets through the firewall of the machine",
        "a server that is open for another port only stays blocked for the port of the directory",
        "a name that means another address is looked up again, and the machine opens the new address",
        "after a restart the directory and the log server work again without anybody doing something",
        "a log server that is switched off is closed, and the audit says so",
        "without the directory the owner signs in, and the settings page names the server, the port and what to check",
        "the way back to the release before opens the same vault",
    ],
};

/// The groups of one run. A group comes after the one whose state it needs. `old`: the ISO of the release before is there.
/// Every command of the console, the plug pulled during writes, a restore into a new machine. It needs an older update.
pub const CONSOLE: Group = Group {
    name: "console",
    after: None,
    checks: &[
        "console: unattended installation from the ISO",
        "console: start from the disk, data open, no failed service, settings applied",
        "HTTPS answers on the address of the machine",
        "the server gives the browser interface, not the placeholder",
        "the vault is set up in six steps with the setup code from the console",
        "the console shows the setup code until the finish, and none after it, and the old code is refused",
        "console Refresh:",
        "console Unseal:",
        "console Network, taken back:",
        "console Network, kept:",
        "console Clients:",
        "web Network, not confirmed:",
        "web Network, confirmed on the new address:",
        "web Network, kept: the allowed networks",
        "web Environment: the TPM",
        "web Environment: what was not checked",
        "console Restart:",
        "console Password:",
        "console Update:",
        "power cut while the other version is written:",
        "console Downgrade:",
        "console Previous:",
        "console PowerOff:",
        "the plug is pulled 5 times while three writers keep secrets: every acknowledged one is there",
        "the owner makes a backup and downloads it",
        "console Unlock: with another TPM the data partition stays locked",
        "console Unlock: with another TPM the recovery key opens it",
        "console ResetOwner:",
        "console Recover:",
        "restored: unattended installation from the ISO",
        "restored: start from the disk, data open, no failed service, settings applied",
        "a new machine with an empty disk and another TPM takes the backup with its shares",
        "the restored vault has every acknowledged secret with its value, and the audit chain is whole",
        "the console of the restored machine shows the open vault and no setup code",
    ],
};

pub fn wanted(only: Option<&str>, old: bool, old_update: bool) -> Res<Vec<&'static Group>> {
    Ok(match only {
        None => {
            let mut all = vec![&UEFI, &NETWORK, &ATTACK, &BIOS, &VMWARE, &RESET, &CLOCK];
            all.extend(old.then_some(&UPGRADE));
            all.extend(old_update.then_some(&CONSOLE));
            all
        }
        Some("upgrade") if old => vec![&UPGRADE],
        Some("next") if old => vec![&NEXT],
        Some("upgrade" | "next") => {
            return Err("--only upgrade and --only next need --old-iso PATH".into());
        }
        Some("uefi") => vec![&UEFI, &NETWORK, &ATTACK],
        Some("bios") => vec![&BIOS],
        Some("vmware") => vec![&VMWARE],
        Some("short") => vec![&SHORT],
        Some("reset") => vec![&RESET],
        Some("clock") => vec![&CLOCK],
        Some("console") if old_update => vec![&CONSOLE],
        Some("console") => return Err("--only console needs --old-update PATH".into()),
        Some(_) => {
            return Err(
                "--only needs uefi, vmware, bios, short, reset, clock, console, upgrade or next"
                    .into(),
            );
        }
    })
}

pub fn jobs_argument(args: &[String]) -> Res<Option<usize>> {
    let Some(at) = args.iter().position(|a| a == "--jobs") else {
        return Ok(None);
    };
    args.get(at + 1)
        .and_then(|v| v.parse().ok())
        .filter(|n| (1..=MAX_JOBS).contains(n))
        .map(Some)
        .ok_or_else(|| format!("--jobs needs a number from 1 to {MAX_JOBS}").into())
}

/// From the cores and the free memory of the docker host; a machine of the test has two processors.
pub fn default_jobs(cores: usize, free_kib: u64) -> usize {
    let by_memory = usize::try_from(free_kib / KIB_PER_JOB).unwrap_or(MAX_JOBS);
    (cores / 2).min(by_memory).clamp(1, MAX_JOBS)
}

enum Message {
    /// The state that other groups start from is written.
    State(&'static str),
    Done(usize, Box<Outcome>),
}

/// Runs the groups side by side, never more than `jobs` at once. A group with `after` starts when that group has said
/// that its state is there; when it ends without saying so, the group never starts and its place in the result stays empty.
/// The lines of the groups are printed in the order of the list.
pub fn run<F>(groups: &[&'static Group], jobs: usize, body: F) -> Vec<Option<Outcome>>
where
    F: Fn(&'static Group, &dyn Fn()) -> Outcome + Sync,
{
    let (tx, rx) = mpsc::channel();
    let mut results: Vec<Option<Outcome>> = groups.iter().map(|_| None).collect();
    let mut printed = 0;
    thread::scope(|scope| {
        let mut waiting: Vec<(usize, &'static Group)> =
            groups.iter().copied().enumerate().collect();
        let mut states = Vec::new();
        let mut running = 0;
        loop {
            while running < jobs {
                let startable =
                    |(_, g): &(usize, &Group)| g.after.is_none_or(|a| states.contains(&a));
                let Some(at) = waiting.iter().position(startable) else {
                    break;
                };
                let (i, group) = waiting.remove(at);
                running += 1;
                let (tx, body) = (tx.clone(), &body);
                say(&format!("group {} started", group.name));
                scope.spawn(move || {
                    let state = || {
                        let _ = tx.send(Message::State(group.name));
                    };
                    let outcome = catch_unwind(AssertUnwindSafe(|| body(group, &state)))
                        .unwrap_or_else(|_| Outcome {
                            red: vec!["stopped by a program error".into()],
                            ..Outcome::default()
                        });
                    let _ = tx.send(Message::Done(i, Box::new(outcome)));
                });
            }
            if running == 0 {
                break;
            }
            match rx.recv() {
                Ok(Message::State(name)) => states.push(name),
                Ok(Message::Done(i, outcome)) => {
                    running -= 1;
                    say(&format!("group {} ended", groups[i].name));
                    results[i] = Some(*outcome);
                    while let Some(Some(o)) = results.get(printed) {
                        print(groups[printed].name, o);
                        printed += 1;
                    }
                }
                Err(_) => break,
            }
        }
    });
    // What stands behind a group that never started.
    for (group, outcome) in groups.iter().zip(&results).skip(printed) {
        if let Some(o) = outcome {
            print(group.name, o);
        }
    }
    results
}

fn print(name: &str, outcome: &Outcome) {
    say(&format!("lines of group {name}:"));
    for line in &outcome.log {
        println!("{line}");
    }
}

/// The passed checks and everything that is red, over all groups.
pub fn verdict(groups: &[&Group], results: &[Option<Outcome>]) -> (Vec<String>, Vec<String>) {
    let (mut ok, mut red) = (Vec::new(), Vec::new());
    for (i, group) in groups.iter().enumerate() {
        let name = group.name;
        let mut open: Vec<&str> = group.checks.to_vec();
        let mut take = |text: &str| {
            let at = open.iter().position(|c| text.starts_with(c));
            at.map(|at| open.remove(at)).is_some()
        };
        match results.get(i).and_then(Option::as_ref) {
            None => red.push(format!("{name}: the group never started")),
            Some(o) => {
                for (text, seconds) in &o.ok {
                    if take(text) {
                        ok.push(format!("{text} ({seconds} s)"));
                    } else {
                        red.push(format!("{name}: a check that is not in the list: {text}"));
                    }
                }
                for text in &o.red {
                    take(text);
                    red.push(format!("{name}: {text}"));
                }
            }
        }
        red.extend(open.iter().map(|c| format!("{name}: no result: {c}")));
    }
    (ok, red)
}
