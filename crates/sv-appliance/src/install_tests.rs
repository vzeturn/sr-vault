use super::*;
use crate::bundle::tests::key;
use crate::bundle::{ARCH, ORDER, entry_of, signed_bytes};
use crate::cmd::testing::Recorder;
use crate::disks::tests::disk;
use crate::setup::{Finish, parse, tests::sample};
use crate::ui::Lang;
use aws_lc_rs::signature::KeyPair;

fn plan() -> Plan {
    let f = parse(&sample()).unwrap();
    Plan {
        language: Lang::En,
        disk: disk("svtestdisk", "S1"),
        password_hash: f.password_hash().unwrap(),
        serial_console: true,
        config: f.system_config(&["eth0".into()]).unwrap(),
        recovery_key: None,
        finish: Finish::Reboot,
        source: Some("abc".into()),
    }
}

fn image(dir: &Path) {
    let files = ORDER
        .iter()
        .map(|p| {
            fs::write(dir.join(p.file_name()), p.file_name()).unwrap();
            entry_of(*p, &mut p.file_name().as_bytes()).unwrap()
        })
        .collect();
    let m = serde_json::to_vec(&Manifest {
        format: 1,
        version: semver::Version::new(1, 0, 0),
        arch: ARCH.into(),
        files,
    })
    .unwrap();
    fs::write(
        dir.join("manifest.sig"),
        key(1).sign(&signed_bytes(&m)).as_ref(),
    )
    .unwrap();
    fs::write(dir.join("manifest.json"), m).unwrap();
    fs::write(dir.join("key"), key(1).public_key().as_ref()).unwrap();
}

/// Runs the installation against recorded commands; gives the error and the command lines.
fn attempt(
    prepare: impl Fn(&Path, &mut Plan),
    answer: fn(&str) -> Option<Result<String, i32>>,
) -> (InstallError, Vec<String>) {
    let d = tempfile::tempdir().unwrap();
    image(d.path());
    let mut p = plan();
    prepare(d.path(), &mut p);
    let r = Recorder {
        answer: Some(Box::new(answer)),
        ..Default::default()
    };
    let mut i = Installer {
        runner: &r,
        payload: d.path().into(),
        update_key: d.path().join("key"),
        progress: &mut |_| {},
    };
    let e = i.install(&p).unwrap_err();
    (e, r.lines.into_inner())
}

fn touched_disk(lines: &[String]) -> bool {
    lines
        .iter()
        .any(|l| l.contains("/dev/svtestdisk") || l.contains("by-partuuid"))
}

#[test]
fn every_refusal_comes_before_the_disk_is_touched() {
    let (e, l) = attempt(|_, _| {}, |l| l.starts_with("arping").then_some(Err(1)));
    assert!(
        e.to_string().contains("already used") && !touched_disk(&l),
        "{l:?}"
    );
    let (_, l) = attempt(
        |d, _| fs::write(d.join("filesystem.squashfs"), "filesystem.squashfX").unwrap(),
        |_| None,
    );
    assert!(!touched_disk(&l), "{l:?}");
    let (e, l) = attempt(
        |d, _| fs::write(d.join("key"), key(2).public_key().as_ref()).unwrap(),
        |_| None,
    );
    assert!(matches!(e, InstallError::Image(_)) && !touched_disk(&l));
    let (_, l) = attempt(|_, p| p.disk.bytes = 1, |_| None);
    assert!(!touched_disk(&l));
    let (_, l) = attempt(|_, p| p.config.network.vlan = Some(0), |_| None);
    assert!(!touched_disk(&l));
}

#[test]
fn a_failing_first_step_stops_everything_and_cleans_up() {
    let (_, l) = attempt(|_, _| {}, |l| l.starts_with("sfdisk").then_some(Err(1)));
    assert!(
        l.iter()
            .any(|x| x == "wipefs --all --force /dev/svtestdisk")
    );
    assert!(
        !l.iter()
            .any(|x| x.starts_with("mkfs") || x.starts_with("grub-install"))
    );
    assert!(l.last().unwrap().starts_with("umount"));
}

#[test]
fn partition_table() {
    let id = DiskId::parse(&secret::uuid().unwrap()).unwrap();
    let t = table(&id);
    assert_eq!(t.lines().count(), 8);
    for n in 1..=6 {
        assert!(t.contains(&format!("uuid={}", id.partuuid(n))));
    }
}

#[test]
fn state_files() {
    let d = tempfile::tempdir().unwrap();
    let p = plan();
    write_state(&p, d.path(), false).unwrap();
    let c: crate::config::SystemConfig = store::read_json(&d.path().join("sysd/config.json"))
        .unwrap()
        .unwrap();
    assert_eq!(c, p.config);
    assert_eq!(
        fs::metadata(d.path().join("sysd"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}

#[test]
fn empty_disk_and_same_setup_file() {
    let mk = |f: fn(&str) -> Option<Result<String, i32>>| Recorder {
        answer: Some(Box::new(f)),
        ..Default::default()
    };
    let mut d = disk("sda", "S1");
    assert!(is_empty(&mk(|_| Some(Err(2))), &d));
    assert!(
        !is_empty(&mk(|_| Some(Err(4))), &d),
        "an unknown answer counts as not empty"
    );
    assert!(!is_empty(&mk(|_| None), &d));
    d.partitions = vec!["sda1".into()];
    assert!(!is_empty(&mk(|_| Some(Err(2))), &d));
    assert!(!installed_by(&mk(|_| Some(Err(1))), &d, "abc"));
}
