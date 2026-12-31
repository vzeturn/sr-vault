//! What an older version may not open. Cases S1 to S6 in docs/tests/core.md.
use crate::common::*;
use redb::{ReadableDatabase, ReadableTable};
use std::collections::BTreeMap;
use sv_core::*;
use sv_types::*;

fn backup(v: &Vault) -> Vec<u8> {
    let mut data = Vec::new();
    v.backup(&user("owner"), &mut data).unwrap();
    data
}

/// The head of a backup says the schema of the file in clear.
fn schema(v: &Vault) -> u32 {
    let data = backup(v);
    let text = String::from_utf8_lossy(&data[..data.len().min(4096)]).into_owned();
    let after = text.split_once("\"schema\":").unwrap().1;
    let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap()
}

fn row(key: &str) -> Vec<KvOp> {
    vec![KvOp::Put {
        collection: "machine".into(),
        key: key.into(),
        value: SecretBytes::new(b"{}".to_vec()),
        expires_at: None,
        expected: None,
    }]
}

fn by_token() -> Context {
    ctx(Actor::machine("m", "ci", AuthMethod::MachineToken))
}
fn used(outcome: Outcome) -> AuditEvent {
    AuditEvent::new("auth.machine", outcome)
}

#[test]
fn s1_a_record_with_limits_or_trust_raises_the_schema_in_its_transaction() {
    let mut rig = Rig::new();
    let v = rig.v();
    v.kv_write(&sys(), row("old"), vec![]).unwrap();
    assert_eq!(schema(v), 1);
    v.kv_write_identity(&sys(), row("new"), vec![]).unwrap();
    assert_eq!(schema(v), 3);
    // Twice, and after a restart.
    v.kv_write_identity(&sys(), row("new"), vec![]).unwrap();
    rig.open();
    unseal(rig.v(), &rig.shares);
    assert_eq!(schema(rig.v()), 3);
}

#[test]
fn s2_a_write_that_fails_raises_nothing() {
    let rig = Rig::new();
    let mut ops = row("a");
    if let Some(KvOp::Put { expected, .. }) = ops.first_mut() {
        *expected = Some(7);
    }
    assert!(rig.v().kv_write_identity(&sys(), ops, vec![]).is_err());
    assert_eq!(schema(rig.v()), 1);
}

#[test]
fn s3_an_audit_record_of_a_signed_token_raises_the_schema() {
    let rig = Rig::new();
    let other = ctx(Actor::machine("m", "ci", AuthMethod::MachineSecret));
    rig.v().record(&other, used(Outcome::Success)).unwrap();
    assert_eq!(schema(rig.v()), 1);
    rig.v().record(&by_token(), used(Outcome::Denied)).unwrap();
    assert_eq!(schema(rig.v()), 3);
}

#[test]
fn s4_also_when_the_record_was_made_while_sealed() {
    let mut rig = Rig::new();
    rig.open();
    rig.v().record(&by_token(), used(Outcome::Denied)).unwrap();
    // Before the unseal: the row of the spool holds the method in clear.
    rig.close();
    {
        let meta: redb::TableDefinition<&[u8], &[u8]> = redb::TableDefinition::new("meta");
        let file = redb::Database::open(rig.path()).unwrap();
        let table = file.begin_read().unwrap().open_table(meta).unwrap();
        let row = table.get(b"schema".as_slice()).unwrap().unwrap();
        assert_eq!(row.value(), 3u32.to_be_bytes().as_slice());
    }
    rig.open();
    unseal(rig.v(), &rig.shares);
    assert_eq!(schema(rig.v()), 3);
}

#[test]
fn s5_a_policy_after_it_does_not_lower_the_schema() {
    let rig = Rig::new();
    let a = rig.secret("w/a", &random());
    rig.v().kv_write_identity(&sys(), row("m"), vec![]).unwrap();
    let deny = r#"{"Version":"2012-10-17","Statement":{"Effect":"Deny","Principal":"*","Action":"*","Resource":"*"}}"#;
    let id = &a.meta.id;
    rig.v()
        .set_resource_policy(&user("ann"), id, Some(deny.into()), BTreeMap::new())
        .unwrap();
    assert_eq!(schema(rig.v()), 3);
}

#[test]
fn s6_a_restored_backup_keeps_the_schema_of_its_file() {
    let rig = Rig::new();
    let old = backup(rig.v());
    rig.v().kv_write_identity(&sys(), row("m"), vec![]).unwrap();
    let new = backup(rig.v());
    for (data, wanted) in [(old, 1), (new, 3)] {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("vault.db");
        restore_backup(&mut data.as_slice(), &texts(&rig.shares)[2..], &file).unwrap();
        let v = Vault::open(&file, rig.options.clone()).unwrap();
        unseal(&v, &rig.shares);
        assert_eq!(schema(&v), wanted);
    }
}
