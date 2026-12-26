//! Finding R1: rows, records and the head of one old copy of the file fit each other and are all genuine. A
//! recovery must not take a right from them, whatever the chain says.
use crate::{common::*, review_recovery::*};
use sv_core::*;
use sv_types::*;

type Tables = Vec<(&'static str, Vec<Row>)>;
const ALL: [&str; 9] = [
    "meta",
    "secrets",
    "versions",
    "grants",
    "approvals",
    "kv",
    "audit",
    "checkpoints",
    "proofs",
];
/// Every row of the file, as somebody with a copy of it has them.
fn copy(rig: &mut Rig) -> Tables {
    rig.close();
    let all = ALL.iter().map(|t| (*t, rows(&rig.path(), t))).collect();
    rig.reopen();
    all
}
fn now(rig: &mut Rig) -> Tables {
    rig.close();
    ALL.iter().map(|t| (*t, rows(&rig.path(), t))).collect()
}
fn part<'a>(all: &'a Tables, table: &str) -> &'a [Row] {
    &all.iter().find(|(t, _)| *t == table).unwrap().1
}
/// Makes the table equal to the copy.
fn back(t: &redb::WriteTransaction, table: &'static str, old: &Tables, new: &Tables) {
    for (k, _) in part(new, table) {
        put_raw(t, table, k, None);
    }
    for (k, v) in part(old, table) {
        put_raw(t, table, k, Some(v));
    }
}
fn kv_put(rig: &Rig, collection: &str, key: &str, value: &str) {
    let op = KvOp::Put {
        collection: collection.into(),
        key: key.into(),
        value: SecretBytes::new(value.as_bytes().to_vec()),
        expires_at: None,
        expected: None,
    };
    rig.v().kv_write(&sys(), vec![op], vec![]).unwrap();
}
fn kv_delete(rig: &Rig, collection: &str, key: &str) {
    let op = KvOp::Delete {
        collection: collection.into(),
        key: key.into(),
        expected: None,
    };
    rig.v().kv_write(&sys(), vec![op], vec![]).unwrap();
}
fn eve_is_owner(rig: &Rig) -> bool {
    rig.v()
        .list_grants(&sys())
        .unwrap()
        .iter()
        .any(|g| g.subject == "eve" && g.system_role == Some(SystemRole::Owner))
}

/// Eve was an owner and has a copy of the file from that time. Her grant and her account are removed, a new
/// secret is made. Then she writes the file. Gives the copy, the present rows and the id of the new secret.
fn former_owner(rig: &mut Rig) -> (Tables, Tables, String) {
    rig.v()
        .put_grant(&sys(), role("eve", SystemRole::Owner))
        .unwrap();
    kv_put(rig, "accounts", "eve", "old hash");
    let old = copy(rig);
    let eve = rig.v().list_grants(&sys()).unwrap();
    let eve = eve.iter().find(|g| g.subject == "eve").unwrap();
    rig.v().delete_grant(&user("owner"), &eve.id).unwrap();
    kv_delete(rig, "accounts", "eve");
    let id = rig.secret("erp/new", "made after eve left").meta.id;
    let new = now(rig);
    (old, new, id)
}
/// Nobody named is refused, and afterwards only the named owner is one.
fn eve_gets_nothing(rig: &Rig, id: &str) {
    refused_without_owner(rig);
    let got = accept_owner(rig);
    assert!(!eve_is_owner(rig), "a removed owner is an owner again");
    assert_eq!(rig.v().list_grants(&sys()).unwrap().len(), 1);
    let named = |u: &Unproven| matches!(&u.item, UnprovenItem::Grant(g) if g.subject == "eve");
    assert!(got.unproven.iter().any(named), "the owner sees her");
    assert!(got.unproven.iter().any(|u| u.id == id));
    let account = rig.v().kv_get("accounts", "eve").unwrap();
    assert!(account.is_none(), "a removed account is on again");
    let listed = rig.v().unproven_collection(&user("owner")).unwrap();
    assert!(listed.iter().any(|r| r.item.key == "eve"));
    let eve = user("eve");
    assert_eq!(rig.v().unproven(&eve).err(), Some(Error::Denied));
    assert_eq!(rig.v().confirm_unproven(&eve, id), Err(Error::Denied));
    let own = grant(SubjectKind::User, "eve2", "erp", &[Capability::Reveal]);
    assert_eq!(rig.v().put_grant(&eve, own).err(), Some(Error::Denied));
    let value = rig.v().reveal(&eve, id, &ask(Some("why")));
    assert_eq!(value.err(), Some(Error::NotFound));
}

/// The old head is genuine, so nobody can say that the end of the chain is there.
#[test]
fn an_old_head_with_a_cut_end_proves_nothing() {
    let mut rig = Rig::new();
    let (old, new, id) = former_owner(&mut rig);
    raw(&mut rig, |t| {
        for table in ["audit", "checkpoints", "grants", "kv"] {
            back(t, table, &old, &new);
        }
        let head = of(part(&old, "meta"), b"audit_head");
        put_raw(t, "meta", b"audit_head", Some(&head));
    });
    unseal(rig.v(), &rig.shares);
    assert!(rig.v().status().recovery.is_some());
    eve_gets_nothing(&rig, &id);
}

/// The other way round: the whole old file, with the newer secrets put into it. It opens as the old file it
/// is (only the copy of the records outside shows that), but the newer secret is not a part of it. An accept
/// takes it in, and then the old rights are gone.
#[test]
fn newer_rows_in_an_old_file_are_not_taken_over_beside_old_rights() {
    let mut rig = Rig::new();
    let (old, new, id) = former_owner(&mut rig);
    raw(&mut rig, |t| {
        for table in ALL {
            back(t, table, &old, &new);
        }
        for table in ["secrets", "versions"] {
            for (k, v) in part(&new, table) {
                put_raw(t, table, k, Some(v));
            }
        }
    });
    unseal(rig.v(), &rig.shares);
    assert_eq!(rig.v().status().recovery, None);
    assert!(eve_is_owner(&rig));
    let eve = user("eve");
    let all = grant(SubjectKind::User, "eve", "*", &[Capability::Reveal]);
    let _ = rig.v().put_grant(&eve, all);
    let value = rig.v().reveal(&eve, &id, &ask(Some("why")));
    assert_eq!(value.err(), Some(Error::NotFound));
    assert_eq!(
        rig.v().confirm_unproven(&eve, &id).err(),
        Some(Error::NotFound)
    );
    eve_gets_nothing(&rig, &id);
}

/// A value from another branch of the same vault (an older file that went on) under the same number.
#[test]
fn a_version_of_another_branch_is_not_taken_over_silently() {
    let mut rig = Rig::new();
    let id = rig.secret("erp/sa", "one").meta.id;
    rig.close();
    let file = std::fs::read(rig.path()).unwrap();
    rig.reopen();
    let add = |rig: &Rig, value: &str| {
        let new = NewVersion {
            values: one("password", value),
            stages: Vec::new(),
            token: None,
        };
        rig.v().put_version(&user("ann"), &id, new, None).unwrap();
    };
    add(&rig, "of the first branch");
    let first = now(&mut rig);
    std::fs::write(rig.path(), file).unwrap();
    rig.reopen();
    add(&rig, "of the second branch");
    let second = now(&mut rig);
    rig.reopen();
    let foreign: Vec<_> = part(&first, "versions")
        .iter()
        .filter(|(k, v)| {
            part(&second, "versions")
                .iter()
                .any(|(k2, v2)| k == k2 && v != v2)
        })
        .cloned()
        .collect();
    assert_eq!(foreign.len(), 1);
    spoil(&mut rig, |t| {
        put_raw(t, "versions", &foreign[0].0, Some(&foreign[0].1));
    });
    in_recovery(&rig);
    let got = accept_owner(&rig);
    assert!(got.unproven.iter().any(|u| u.id == id), "it is named");
    assert_eq!(rig.read(&id).err(), Some(Error::NotFound));
}
