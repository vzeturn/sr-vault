use crate::common::*;
use std::{collections::BTreeSet, os::unix::fs::PermissionsExt, sync::Mutex};
use sv_core::*;
use sv_types::*;

#[test]
fn any_three_of_five_open_and_init_is_once() {
    let mut rig = Rig::new();
    let id = rig.secret("a/b", "x").meta.id;
    assert_eq!(rig.shares.len(), 5);
    assert_eq!(
        rig.v().init(&sys(), ShareOptions::default()).err(),
        Some(Error::AlreadyInitialised)
    );
    let shares = rig.shares.clone();
    for pick in [[0, 1, 2], [4, 2, 0], [2, 3, 4], [1, 3, 4]] {
        rig.open();
        assert_eq!(rig.read(&id), Err(Error::Sealed));
        for (n, i) in pick.into_iter().enumerate() {
            let s = rig.v().unseal_share(&sys(), shares[i].expose()).unwrap();
            assert_eq!(s.sealed, n < 2);
            assert_eq!(s.shares_given, if n < 2 { n as u8 + 1 } else { 0 });
        }
        assert_eq!(rig.read(&id).unwrap(), "x");
        assert_eq!(
            rig.v().unseal_share(&sys(), shares[0].expose()).err(),
            Some(Error::AlreadyUnsealed)
        );
    }
    rig.close();
    let mode = std::fs::metadata(rig.path()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_second_open_of_the_same_file_fails() {
    let rig = Rig::new();
    let second = Vault::open(&rig.path(), rig.options.clone());
    assert_eq!(second.err(), Some(Error::Storage));
}

#[test]
fn few_wrong_and_repeated_shares_do_not_open() {
    let mut rig = Rig::new();
    let other = Rig::new();
    rig.open();
    let v = rig.v();
    let give = |t: &str| v.unseal_share(&sys(), t).map(|s| s.shares_given);
    let s = texts(&rig.shares);
    assert_eq!(give(s[0]), Ok(1));
    assert_eq!(give(s[0]), Err(Error::RepeatedShare));
    assert_eq!(give(&s[0].to_lowercase()), Err(Error::RepeatedShare));
    assert_eq!(give(other.shares[1].expose()), Err(Error::WrongShareSet));
    for bad in [
        "",
        "SRV1-",
        "hello",
        &s[1][..s[1].len() - 1],
        &s[1][5..],
        "SRV1-0",
    ] {
        assert_eq!(give(bad), Err(Error::BadShare), "{} letters", bad.len());
    }
    assert_eq!(give(s[1]), Ok(2));
    let st = v.status();
    assert!(st.sealed);
    assert_eq!((st.shares_given, st.shares_needed), (2, 3));
    assert_eq!(v.stats().err(), Some(Error::Sealed));
    // After a quarter of an hour the two are forgotten.
    rig.pass(15 * MINUTE);
    assert_eq!(rig.v().status().shares_given, 0);
    let v = rig.v();
    assert_eq!(v.unseal_share(&sys(), s[2]).unwrap().shares_given, 1);
    v.unseal_share(&sys(), s[0]).unwrap();
    assert!(!v.unseal_share(&sys(), s[1]).unwrap().sealed);
    // Every refusal is in the chain with its cause.
    let why: Vec<_> = rig
        .log("vault.unseal_share")
        .into_iter()
        .filter_map(|r| r.details.get("why").cloned())
        .collect();
    assert_eq!(why.iter().filter(|w| *w == "bad_share").count(), 6);
    assert_eq!(why.iter().filter(|w| *w == "repeated_share").count(), 2);
    assert_eq!(why.iter().filter(|w| *w == "wrong_share_set").count(), 1);
}

#[test]
fn sealing_takes_everything_away() {
    let rig = Rig::new();
    let id = rig.secret("a/b", "x").meta.id;
    let v = rig.v();
    v.seal(&sys()).unwrap();
    assert!(v.status().sealed);
    let s = SecretRef::Id(id.clone());
    assert_eq!(rig.read(&id).err(), Some(Error::Sealed));
    assert_eq!(
        v.read_for_app(&sys(), &s, &VersionSelector::Current).err(),
        Some(Error::Sealed)
    );
    assert_eq!(v.get_secret(&sys(), &s).err(), Some(Error::Sealed));
    assert_eq!(v.list_grants(&sys()).err(), Some(Error::Sealed));
    assert_eq!(v.kv_get("a", "b").err(), Some(Error::Sealed));
    assert_eq!(v.session_key().err(), Some(Error::Sealed));
    assert_eq!(v.audit_head().err(), Some(Error::Sealed));
    assert_eq!(v.backup(&sys(), &mut Vec::new()).err(), Some(Error::Sealed));
    assert_eq!(v.root_rotation_step(1).err(), Some(Error::Sealed));
    assert_eq!(v.seal(&sys()).err(), Some(Error::Sealed));
    unseal(v, &rig.shares);
    assert_eq!(rig.read(&id).unwrap(), "x");
    assert_eq!(rig.log("vault.seal").len(), 1);
}

/// Stands in for a TPM: keeps the key itself and gives out a number.
#[derive(Default)]
pub struct FakeTpm {
    keys: Mutex<Vec<Vec<u8>>>,
    pub broken: std::sync::atomic::AtomicBool,
}
impl AutoUnseal for FakeTpm {
    fn seal(&self, root: &[u8]) -> Result<Vec<u8>, AutoUnsealError> {
        let mut k = self.keys.lock().unwrap();
        k.push(root.to_vec());
        Ok(vec![k.len() as u8 - 1])
    }
    fn unseal(&self, blob: &[u8]) -> Result<SecretBytes, AutoUnsealError> {
        if self.broken.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(AutoUnsealError);
        }
        let k = self.keys.lock().unwrap();
        Ok(SecretBytes::new(k[usize::from(blob[0])].clone()))
    }
}

#[test]
fn auto_unseal() {
    let mut rig = Rig::new();
    let tpm = FakeTpm::default();
    let id = rig.secret("a", "x").meta.id;
    assert_eq!(
        rig.v().enable_auto_unseal(&user("ann"), &tpm),
        Err(Error::Denied)
    );
    rig.v().enable_auto_unseal(&user("owner"), &tpm).unwrap();
    rig.open();
    assert!(rig.v().status().auto_unseal);
    // Broken or changed hardware: refused, recorded, and the shares still work.
    tpm.broken.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(rig.v().unseal_auto(&sys(), &tpm), Err(Error::AutoUnseal));
    let stranger = FakeTpm::default();
    stranger.seal(&[7; 32]).unwrap();
    assert_eq!(
        rig.v().unseal_auto(&sys(), &stranger),
        Err(Error::AutoUnseal)
    );
    assert!(rig.v().status().sealed);
    unseal(rig.v(), &rig.shares);
    assert_eq!(
        rig.log("vault.unseal")
            .iter()
            .filter(|r| r.outcome == Outcome::Failure)
            .count(),
        2
    );
    tpm.broken.store(false, std::sync::atomic::Ordering::SeqCst);
    rig.open();
    rig.v().unseal_auto(&sys(), &tpm).unwrap();
    assert_eq!(rig.read(&id).unwrap(), "x");
    rig.v().disable_auto_unseal(&user("owner")).unwrap();
    rig.open();
    assert!(!rig.v().status().auto_unseal);
    assert_eq!(rig.v().unseal_auto(&sys(), &tpm), Err(Error::AutoUnseal));
}

#[test]
fn new_shares_replace_the_old_ones() {
    let mut rig = Rig::new();
    let id = rig.secret("a", "x").meta.id;
    let four = ShareOptions {
        threshold: 2,
        shares: 4,
    };
    let old = rig.shares.clone();
    let t = texts(&old);
    let v = rig.v();
    let owner = user("owner");
    assert_eq!(
        v.rekey_shares(&user("ann"), &t[..3], four).err(),
        Some(Error::Denied)
    );
    assert_eq!(
        v.rekey_shares(&owner, &t[..2], four).err(),
        Some(Error::TooFewShares)
    );
    assert_eq!(
        v.rekey_shares(&owner, &[t[0], t[1], t[1]], four).err(),
        Some(Error::RepeatedShare)
    );
    let new = v.rekey_shares(&owner, &t[..3], four).unwrap();
    assert_eq!(new.len(), 4);
    v.confirm_share(&owner, new[0].expose(), None).unwrap();
    v.confirm_share(&owner, new[2].expose(), None).unwrap();
    rig.open();
    assert_eq!(
        rig.v().unseal_share(&sys(), t[0]).err(),
        Some(Error::WrongShareSet)
    );
    rig.v().unseal_share(&sys(), new[3].expose()).unwrap();
    assert!(
        !rig.v()
            .unseal_share(&sys(), new[1].expose())
            .unwrap()
            .sealed
    );
    assert_eq!(rig.read(&id).unwrap(), "x");
    let denied = rig.log("vault.rekey_shares");
    assert_eq!(
        denied
            .iter()
            .filter(|r| r.outcome == Outcome::Denied)
            .count(),
        3
    );
}

#[test]
fn bad_share_numbers_are_refused() {
    let rig = Rig::empty(|_| {});
    for (threshold, shares) in [(0, 0), (0, 5), (1, 5), (6, 5), (2, 17), (255, 255)] {
        let o = ShareOptions { threshold, shares };
        assert!(matches!(rig.v().init(&sys(), o), Err(Error::Invalid(_))));
    }
    assert_eq!(
        rig.v().unseal_share(&sys(), "x").err(),
        Some(Error::NotInitialised)
    );
    let o = ShareOptions {
        threshold: 16,
        shares: 16,
    };
    let s = rig.v().init(&sys(), o).unwrap();
    assert_eq!(texts(&s).into_iter().collect::<BTreeSet<_>>().len(), 16);
}

#[test]
fn nothing_secret_in_debug_output() {
    let rig = Rig::new();
    let v = random();
    let id = rig.secret("a", &v).meta.id;
    let opened = rig.v().reveal(&user("ann"), &id, &ask(None)).unwrap();
    let shown = format!(
        "{opened:?} {:?} {:?}",
        rig.shares,
        rig.v().session_key().unwrap()
    );
    assert!(!shown.contains(&v));
    assert!(!shown.contains(&rig.shares[0].expose()[5..12]));
}
