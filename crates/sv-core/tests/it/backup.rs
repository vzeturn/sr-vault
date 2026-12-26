use crate::common::*;
use std::path::PathBuf;
use sv_core::*;
use sv_types::Outcome;

fn target() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("vault.db");
    (dir, file)
}
fn empty(dir: &tempfile::TempDir) -> bool {
    std::fs::read_dir(dir.path()).unwrap().next().is_none()
}
fn made(rig: &Rig) -> (Vec<u8>, BackupInfo) {
    let mut out = Vec::new();
    let info = rig.v().backup(&user("owner"), &mut out).unwrap();
    assert_eq!(info.bytes, out.len() as u64);
    (out, info)
}

#[test]
fn restore_into_an_empty_directory() {
    let rig = Rig::with(|o| o.checkpoint_records = 5);
    // More than one 64 KiB chunk.
    let big = random().repeat(3000);
    let id = rig.secret("a/big", &big).meta.id;
    let gone = rig.secret("a/later", "x").meta.id;
    let put = KvOp::Put {
        collection: "settings".into(),
        key: "ldap".into(),
        value: SecretBytes::new(b"v".to_vec()),
        expires_at: None,
        expected: None,
    };
    rig.v().kv_write(&sys(), vec![put], vec![]).unwrap();
    let (data, info) = made(&rig);
    rig.v().delete_secret(&user("ann"), &gone, None).unwrap();

    let (_dir, file) = target();
    let s = texts(&rig.shares);
    let back = restore_backup(&mut data.as_slice(), &s[2..], &file).unwrap();
    assert_eq!(back, info);
    let v = Vault::open(&file, rig.options.clone()).unwrap();
    assert!(v.status().sealed);
    unseal(&v, &rig.shares);
    // The whole, authentic file needs no recovery, so nothing is switched off.
    assert_eq!(v.status().recovery, None);
    assert!(v.unproven(&user("owner")).unwrap().is_empty());
    assert!(v.unproven_collection(&user("owner")).unwrap().is_empty());
    let got = v.reveal(&user("ann"), &id, &ask(None)).unwrap();
    assert_eq!(password(&got), big);
    assert!(
        v.reveal(&user("ann"), &gone, &ask(None)).is_ok(),
        "state of the backup time"
    );
    assert_eq!(
        v.kv_get("settings", "ldap")
            .unwrap()
            .unwrap()
            .value
            .expose(),
        b"v"
    );
    let c = v.audit_verify(&sys(), None).unwrap();
    assert!(c.ok, "{}", c.message);
    assert_eq!(log_of(&v, "backup.restored").len(), 1);
    assert_eq!(rig.log("backup.finished")[0].details["sha256"], info.sha256);
    assert!(!data.windows(5).any(|w| w == b"a/big"));
}

#[test]
fn wrong_shares_leave_no_file() {
    let rig = Rig::new();
    let other = Rig::new();
    let (data, _) = made(&rig);
    let s = texts(&rig.shares);
    let o = texts(&other.shares);
    for (shares, error) in [
        (vec![], Error::TooFewShares),
        (vec![s[0], s[1]], Error::TooFewShares),
        (vec![s[0], s[1], s[0]], Error::RepeatedShare),
        (vec![o[0], o[1], o[2]], Error::WrongShareSet),
        (vec![s[0], s[1], "SRV1-nonsense"], Error::BadShare),
    ] {
        let (dir, file) = target();
        assert_eq!(
            restore_backup(&mut data.as_slice(), &shares, &file).err(),
            Some(error)
        );
        assert!(empty(&dir));
    }
}

#[test]
fn damaged_backups_leave_no_file() {
    let rig = Rig::new();
    rig.secret("a", &random().repeat(4000));
    let (data, _) = made(&rig);
    let s = texts(&rig.shares);
    let refused = |bad: &[u8], what: &str| {
        let (dir, file) = target();
        assert!(
            restore_backup(&mut &*bad, &s[..3], &file).is_err(),
            "{what}"
        );
        assert!(empty(&dir), "{what}");
    };
    let header = 12 + u32::from_be_bytes(data[8..12].try_into().unwrap()) as usize;
    // Where each chunk starts.
    let mut starts = Vec::new();
    let mut at = header;
    while at < data.len() {
        starts.push(at);
        at += 5 + u32::from_be_bytes(data[at + 1..at + 5].try_into().unwrap()) as usize;
    }
    assert!(starts.len() >= 3);
    for &at in &starts {
        refused(&data[..at], "cut between chunks");
        refused(&data[..at + 3], "cut inside a chunk");
        for part in [0, 2, 5, 40] {
            let mut bad = data.clone();
            bad[at + part] ^= 1;
            refused(&bad, "changed chunk");
        }
        // An earlier chunk marked as the last one.
        let mut bad = data.clone();
        bad[at] = 1;
        let end = at + 5 + u32::from_be_bytes(data[at + 1..at + 5].try_into().unwrap()) as usize;
        if end < data.len() {
            refused(&bad[..end], "shortened");
        }
    }
    let (a, b, c) = (starts[0], starts[1], starts[2]);
    refused(
        &[&data[..a], &data[b..c], &data[a..b], &data[c..]].concat(),
        "exchanged chunks",
    );
    refused(&[&data[..], b"x"].concat(), "something after the end");
    refused(&data[..data.len() - 1], "last byte missing");
    refused(b"", "empty");
    refused(
        &[b"SRVBAK1\n".as_slice(), &[0xff; 4]].concat(),
        "huge header",
    );
    let text = String::from_utf8(data[12..header].to_vec()).unwrap();
    let edited = text.replace("\"created_at\":1", "\"created_at\":2");
    assert_ne!(text, edited);
    refused(
        &[&data[..12], edited.as_bytes(), &data[header..]].concat(),
        "edited header",
    );
}

#[test]
fn an_existing_vault_is_never_overwritten() {
    let rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    let (data, _) = made(&rig);
    let s = texts(&rig.shares);
    let r = restore_backup(&mut data.as_slice(), &s[..3], &rig.path());
    assert!(matches!(r, Err(Error::Conflict(_))));
    assert_eq!(rig.read(&id).unwrap(), "x");
    // A part file of an interrupted restore is replaced.
    let (dir, file) = target();
    std::fs::write(dir.path().join("vault.db.restoring"), b"half").unwrap();
    restore_backup(&mut data.as_slice(), &s[..3], &file).unwrap();
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn a_backup_during_the_root_key_rotation() {
    let rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    let s = texts(&rig.shares);
    rig.v()
        .start_root_rotation(&user("owner"), &s[..3], None)
        .unwrap();
    rig.v().root_rotation_step(2).unwrap();
    let (data, _) = made(&rig);
    let (_dir, file) = target();
    restore_backup(&mut data.as_slice(), &s[..3], &file).unwrap();
    let v = Vault::open(&file, rig.options.clone()).unwrap();
    unseal(&v, &rig.shares);
    assert!(v.status().root_rotation);
    while !v.root_rotation_step(2).unwrap().finished {}
    assert_eq!(
        password(&v.reveal(&user("ann"), &id, &ask(None)).unwrap()),
        "x"
    );
    assert!(v.audit_verify(&sys(), None).unwrap().ok);
}

#[test]
fn the_machine_key_is_not_in_the_backup_and_rights_are_checked() {
    let rig = Rig::new();
    let tpm = crate::seal::FakeTpm::default();
    rig.v().enable_auto_unseal(&user("owner"), &tpm).unwrap();
    let (data, _) = made(&rig);
    let text = String::from_utf8_lossy(&data[12..2000]).into_owned();
    assert!(text.contains("\"by_auto\":null"));
    let (_dir, file) = target();
    restore_backup(&mut data.as_slice(), &texts(&rig.shares)[..3], &file).unwrap();
    let v = Vault::open(&file, rig.options.clone()).unwrap();
    assert!(!v.status().auto_unseal);
    let mut out = Vec::new();
    assert_eq!(
        rig.v().backup(&user("ann"), &mut out).err(),
        Some(Error::Denied)
    );
    assert!(out.is_empty());
    assert_eq!(rig.log("backup.create")[0].outcome, Outcome::Denied);
}

#[test]
fn a_failing_target_is_an_error() {
    struct Full(usize);
    impl std::io::Write for Full {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(b.len())
                .ok_or(std::io::ErrorKind::StorageFull)?;
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    assert_eq!(
        rig.v().backup(&sys(), &mut Full(900)).err(),
        Some(Error::Storage)
    );
    assert_eq!(rig.log("backup.finished").len(), 0);
    // The vault itself is not affected.
    assert_eq!(rig.read(&id).unwrap(), "x");
}
