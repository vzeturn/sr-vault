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
        "the audit records arrive at the log server",
        "the test of settings/ldap says that the server works",
        "the test of settings/syslog says that the server works",
        "a test of the log server gets through the firewall of the machine",
        "a server that is open for another port only stays blocked for the port of the directory",
        "a name that means another address is looked up again, and the machine opens the new address",
        "after a restart the directory and the log server work again without anybody doing something",
        "a log server that is switched off is closed, and the audit says so",
        "without the directory the owner signs in, and the settings page names the server, the port and what to check",
        "the way back to the release before opens the same vault",
    ],
};

/// Not in the whole run, so it is run by its name before a release: only here a vault in use is restored over, and a restore is cancelled.
pub const CLICKS: Group = Group {
    name: "clicks",
    after: None,
    checks: &[
        "clicked: unattended installation from the ISO",
        "clicked: start from the disk, data open, no failed service, settings applied",
        "HTTPS answers on the address of the machine",
        "the server gives the browser interface, not the placeholder",
        "the vault is set up in six steps with the setup code from the console: a wrong code is refused, no secret is shown before the finish, the server restarts the machine and the shares open it; the owner signs in with a second factor and changes settings, a program reads its secret",
        "the console shows the setup code until the finish, and none after it, and the old code is refused",
        "the button makes a backup, the button downloads it",
        "clicked-new: unattended installation from the ISO",
        "clicked-new: start from the disk, data open, no failed service, settings applied",
        "on a new machine: file, setup code and shares in the pages",
        "a person is added after the backup",
        "a restore over the vault in use is cancelled by its button",
        "a restore over the vault in use by the buttons",
        "the pages asked no other host",
    ],
};

/// The way of an owner who has the release before, so it needs the ISO of that release.
pub const MOVED: Group = Group {
    name: "moved",
    after: None,
    checks: &[
        "moved: unattended installation from the ISO",
        "moved: start from the disk, data open, no failed service, settings applied",
        "HTTPS answers on the address of the machine",
        "the server gives the browser interface, not the placeholder",
        "the vault is set up in six steps with the setup code from the console: a wrong code is refused, no secret is shown before the finish, the server restarts the machine and the shares open it; the owner signs in with a second factor and changes settings, a program reads its secret",
        "the console shows the setup code until the finish, and none after it, and the old code is refused",
        "the owner makes a backup and downloads it",
        "after the update from a CD",
        "beside: unattended installation from the ISO",
        "beside: start from the disk, data open, no failed service, settings applied",
        "the backup of the release before opens on a new machine of the version under test",
        "the second person and the audit of the release before are on the new machine",
    ],
};

pub const RESTORE: Group = Group {
    name: "restore",
    after: None,
    checks: &[
        "backup: unattended installation from the ISO",
        "backup: start from the disk, data open, no failed service, settings applied",
        "HTTPS answers on the address of the machine",
        "the server gives the browser interface, not the placeholder",
        "the vault is set up in six steps with the setup code from the console: a wrong code is refused, no secret is shown before the finish, the server restarts the machine and the shares open it; the owner signs in with a second factor and changes settings, a program reads its secret",
        "the console shows the setup code until the finish, and none after it, and the old code is refused",
        "the owner makes a backup and downloads it",
        "restored: unattended installation from the ISO",
        "restored: start from the disk, data open, no failed service, settings applied",
        "the new machine has no vault and takes no backup without the setup code",
        "a backup that is cut off is refused",
        "a mistyped share changes nothing; with enough shares the server starts again",
        "the same shares open the restored vault",
        "a second person signs in to the restored vault with the same password, second factor and role",
        "after the restore the console shows no setup code",
        "the dashboard tells of the restore until the owner has looked it through",
        "the restored vault makes a backup of its own",
        "after another start the restored vault is there",
    ],
};

/// The groups of one run. A group comes after the one whose state it needs. `old`: the ISO of the release before is there.
pub fn wanted(only: Option<&str>, old: bool) -> Res<Vec<&'static Group>> {
    Ok(match only {
        None => {
            let mut all = vec![
                &UEFI, &NETWORK, &ATTACK, &BIOS, &VMWARE, &RESET, &CLOCK, &RESTORE,
            ];
            all.extend(old.then_some(&UPGRADE));
            all
        }
        Some("upgrade") if old => vec![&UPGRADE],
        Some("next") if old => vec![&NEXT],
        Some("moved") if old => vec![&MOVED],
        Some("upgrade" | "next" | "moved") => {
            return Err("--only upgrade, next and moved need --old-iso PATH".into());
        }
        Some("uefi") => vec![&UEFI, &NETWORK, &ATTACK],
        Some("bios") => vec![&BIOS],
        Some("vmware") => vec![&VMWARE],
        Some("short") => vec![&SHORT],
        Some("reset") => vec![&RESET],
        Some("clock") => vec![&CLOCK],
        Some("clicks") => vec![&CLICKS],
        Some("restore") => vec![&RESTORE],
        Some(_) => {
            return Err(
                "--only needs uefi, vmware, bios, short, reset, clock, restore, clicks, upgrade, next or moved"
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

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, PoisonError};
    use std::time::Duration;

    const A: Group = Group {
        name: "a",
        after: None,
        checks: &["one", "two", "two"],
    };
    const B: Group = Group {
        name: "b",
        after: Some("a"),
        checks: &["three"],
    };
    const C: Group = Group {
        name: "c",
        after: None,
        checks: &["four"],
    };
    const ALL: [&Group; 3] = [&A, &B, &C];

    fn good(group: &Group) -> Outcome {
        Outcome {
            ok: group.checks.iter().map(|c| ((*c).to_string(), 1)).collect(),
            ..Outcome::default()
        }
    }

    fn red_of(results: &[Option<Outcome>]) -> Vec<String> {
        verdict(&ALL, results).1
    }

    #[test]
    fn a_run_is_green_only_when_every_check_of_every_group_passed() {
        let results = run(&ALL, 4, |g, state| {
            state();
            good(g)
        });
        let (ok, red) = verdict(&ALL, &results);
        assert_eq!((ok.len(), red), (5, Vec::<String>::new()));
    }

    #[test]
    fn one_red_group_makes_the_run_red() {
        let results = run(&ALL, 4, |g, state| {
            state();
            let mut o = good(g);
            if g.name == "c" {
                o.ok.clear();
                o.red.push("four".into());
            }
            o
        });
        assert_eq!(red_of(&results), ["c: four"]);
    }

    #[test]
    fn a_group_that_stops_early_leaves_red_checks() {
        let results = run(&ALL, 4, |g, state| {
            state();
            let mut o = good(g);
            if g.name == "a" {
                o.ok.truncate(2);
                o.red.push("time over".into());
            }
            o
        });
        assert_eq!(red_of(&results), ["a: time over", "a: no result: two"]);
    }

    #[test]
    fn a_missing_and_an_unknown_check_are_red() {
        let results = run(&ALL, 4, |g, state| {
            state();
            let mut o = good(g);
            if g.name == "c" {
                o.ok = vec![("five".into(), 1)];
            }
            o
        });
        assert_eq!(
            red_of(&results),
            [
                "c: a check that is not in the list: five",
                "c: no result: four"
            ]
        );
    }

    #[test]
    fn a_group_that_never_started_is_red() {
        let ran = Mutex::new(Vec::new());
        // "a" ends without saying that its state is there.
        let results = run(&ALL, 4, |g, _| {
            ran.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(g.name);
            good(g)
        });
        assert!(results[1].is_none());
        assert!(
            !ran.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(&"b")
        );
        assert_eq!(
            red_of(&results),
            ["b: the group never started", "b: no result: three"]
        );
        assert_eq!(verdict(&ALL, &[]).1.len(), 8, "no result at all is all red");
    }

    #[test]
    fn a_program_error_in_a_group_is_red() {
        let results = run(&ALL, 4, |g, state| {
            state();
            assert!(g.name != "c", "made red on purpose");
            good(g)
        });
        assert_eq!(
            red_of(&results),
            ["c: stopped by a program error", "c: no result: four"]
        );
    }

    #[test]
    fn never_more_groups_at_once_than_the_limit() {
        for jobs in 1..=3 {
            let (now, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
            let results = run(&ALL, jobs, |g, state| {
                most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                state();
                thread::sleep(Duration::from_millis(50));
                now.fetch_sub(1, Ordering::SeqCst);
                good(g)
            });
            assert!(red_of(&results).is_empty(), "jobs {jobs}");
            assert!(most.load(Ordering::SeqCst) <= jobs, "jobs {jobs}");
        }
    }

    #[test]
    fn a_group_that_needs_a_state_runs_while_its_maker_goes_on() {
        let (tx, rx) = mpsc::channel();
        let rx = Mutex::new(rx);
        let results = run(&ALL, 2, |g, state| {
            if g.name == "a" {
                state();
                // Ends only after "b" ran beside it.
                let rx = rx.lock().unwrap_or_else(PoisonError::into_inner);
                assert!(rx.recv_timeout(Duration::from_secs(20)).is_ok());
            } else if g.name == "b" {
                let _ = tx.send(());
            }
            good(g)
        });
        assert!(red_of(&results).is_empty());
    }

    #[test]
    fn the_whole_run_has_84_checks_and_every_group_comes_after_the_one_it_needs() {
        let all = wanted(None, false).unwrap_or_default();
        assert_eq!(all.iter().map(|g| g.checks.len()).sum::<usize>(), 84);
        for only in [
            None,
            Some("uefi"),
            Some("bios"),
            Some("vmware"),
            Some("short"),
            Some("reset"),
            Some("clock"),
        ] {
            let groups = wanted(only, false).unwrap_or_default();
            assert!(!groups.is_empty());
            for (i, g) in groups.iter().enumerate() {
                assert!(
                    g.after
                        .is_none_or(|a| groups[..i].iter().any(|m| m.name == a))
                );
            }
        }
        assert!(wanted(Some(""), false).is_err() && wanted(Some("all"), false).is_err());
    }

    #[test]
    fn the_upgrade_runs_only_with_the_iso_of_the_release_before() {
        let names = |only, old| {
            let groups = wanted(only, old).ok()?;
            Some(groups.iter().map(|g| g.name).collect::<Vec<_>>())
        };
        assert!(names(None, false).is_some_and(|n| !n.contains(&"upgrade")));
        assert!(names(None, true).is_some_and(|n| n.contains(&"upgrade")));
        assert_eq!(names(Some("upgrade"), true), Some(vec!["upgrade"]));
        assert!(names(Some("upgrade"), false).is_none());
        assert_eq!(names(Some("next"), true), Some(vec!["next"]));
        assert!(names(Some("next"), false).is_none());
        assert_eq!(names(Some("moved"), true), Some(vec!["moved"]));
        assert!(names(Some("moved"), false).is_none());
    }

    #[test]
    fn jobs_come_from_the_argument_or_from_the_docker_host() {
        let args = |a: &[&str]| a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert_eq!(jobs_argument(&args(&["--reuse"])).ok(), Some(None));
        assert_eq!(jobs_argument(&args(&["--jobs", "2"])).ok(), Some(Some(2)));
        for bad in [
            &["--jobs"][..],
            &["--jobs", "0"],
            &["--jobs", "5"],
            &["--jobs", "x"],
        ] {
            assert!(jobs_argument(&args(bad)).is_err(), "{bad:?}");
        }
        let gib = 1024 * 1024;
        assert_eq!(default_jobs(12, 46 * gib), 4);
        assert_eq!(default_jobs(64, 200 * gib), 4);
        assert_eq!(default_jobs(4, 46 * gib), 2);
        assert_eq!(default_jobs(12, 9 * gib), 2);
        assert_eq!(default_jobs(1, 0), 1, "unknown or small is one at a time");
    }
}
