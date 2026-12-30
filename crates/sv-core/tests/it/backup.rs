use crate::common::*;
use std::path::PathBuf;
use sv_core::*;

fn target() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("vault.db");
    (dir, file)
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
