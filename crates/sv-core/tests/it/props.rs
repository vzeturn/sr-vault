use proptest::{collection::vec, prelude::*, sample::subsequence};
use sv_core::{
    Actor,
    crypto::{Key, Place, open_box, seal_box},
    policy::{ALL_CAPABILITIES, Rights, covers},
};
use sv_types::*;

fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    vec(any::<u8>(), 0..max)
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(400) })]

    #[test]
    fn a_box_opens_only_in_its_place(
        plain in bytes(300),
        table in "[a-c]{0,3}", other_table in "[a-c]{0,3}",
        id in bytes(6), other_id in bytes(6),
        version in 0u32..3, other_version in 0u32..3,
    ) {
        let key = Key::random().unwrap();
        let place = Place { table: &table, id: &id, version };
        let sealed = seal_box(&key, 1, place, &plain).unwrap();
        prop_assert_eq!(&*open_box(&key, place, &sealed).unwrap(), &plain);
        prop_assert!(open_box(&Key::random().unwrap(), place, &sealed).is_err());
        let other = Place { table: &other_table, id: &other_id, version: other_version };
        let same = table == other_table && id == other_id && version == other_version;
        prop_assert_eq!(open_box(&key, other, &sealed).is_ok(), same);
        // The same text never gives the same box.
        prop_assert_ne!(seal_box(&key, 1, place, &plain).unwrap(), sealed);
    }

    #[test]
    fn a_changed_or_cut_box_is_refused(plain in bytes(100), at in any::<prop::sample::Index>(), bit in 0u8..8) {
        let key = Key::random().unwrap();
        let place = Place { table: "t", id: b"1", version: 1 };
        let sealed = seal_box(&key, 1, place, &plain).unwrap();
        let at = at.index(sealed.len());
        prop_assert!(open_box(&key, place, &sealed[..at]).is_err());
        let mut bad = sealed.clone();
        bad[at] ^= 1 << bit;
        // The key number (bytes 1 to 4) only chooses the key; here the key is given.
        if !(1..5).contains(&at) {
            prop_assert!(open_box(&key, place, &bad).is_err());
        }
    }

    #[test]
    fn rights_equal_the_model(
        grants in vec((0usize..4, 0usize..3, path(), subsequence(ALL_CAPABILITIES.to_vec(), 0..=6), prop::option::of(0i64..20)), 0..12),
        who in 0usize..3,
        machine in any::<bool>(),
        name in path(),
        now in 0i64..20,
    ) {
        let kinds = [SubjectKind::User, SubjectKind::Machine, SubjectKind::SamlGroup, SubjectKind::LdapGroup];
        let id = |n: usize| format!("x{n}");
        let mut actor = Actor::user(&id(who), "", AuthMethod::Saml);
        actor.saml_groups = vec![id(1)];
        actor.ldap_groups = vec![id(2).to_uppercase()];
        if machine {
            actor.kind = ActorKind::Machine;
        }
        let grants: Vec<Grant> = grants.into_iter().map(|(kind, subject, folder, capabilities, expires_at)| Grant {
            id: String::new(),
            subject_kind: kinds[kind],
            subject: id(subject),
            subject_display: String::new(),
            folder: if folder.len() > 9 { "/".into() } else { folder },
            capabilities,
            system_role: Some(SystemRole::Owner),
            expires_at,
        }).collect();
        let got = Rights::new(&grants, &actor, now).on(&name);
        for cap in ALL_CAPABILITIES {
            // Written again from the rule, without the code under test.
            let expected = grants.iter().any(|g| {
                let subject = match g.subject_kind {
                    SubjectKind::User => !machine && g.subject == id(who),
                    SubjectKind::Machine => machine && g.subject == id(who),
                    SubjectKind::SamlGroup => !machine && g.subject == id(1),
                    SubjectKind::LdapGroup => !machine && g.subject == id(2),
                };
                let folder: Vec<&str> = g.folder.split('/').filter(|s| !s.is_empty()).collect();
                let segments: Vec<&str> = name.split('/').collect();
                let inside = segments.len() >= folder.len() && segments[..folder.len()] == folder[..];
                subject && inside && g.capabilities.contains(&cap) && g.expires_at.is_none_or(|e| e > now)
            });
            prop_assert_eq!(got.contains(&cap), expected, "{:?}", cap);
        }
    }

    #[test]
    fn a_folder_never_covers_its_neighbour(folder in path(), more in "[a-z0-9_.-]{1,4}", rest in path()) {
        let inside = format!("{folder}/{rest}");
        let neighbour = format!("{folder}{more}");
        let deeper = format!("{folder}{more}/{rest}");
        prop_assert!(covers(&folder, &folder));
        prop_assert!(covers(&folder, &inside));
        prop_assert!(!covers(&folder, &neighbour));
        prop_assert!(!covers(&folder, &deeper));
    }

    #[test]
    fn odd_text_never_matches(folder in ".{0,12}", name in ".{0,12}") {
        if covers(&folder, &name) {
            let clean = |s: &str| s.split('/').all(|p| !p.is_empty() && p != "." && p != "..");
            prop_assert!(clean(&name) && (folder == "/" || clean(&folder)));
        }
    }
}

fn path() -> impl Strategy<Value = String> {
    "(a|b|ab|abc)(/(a|b|ab)){0,3}"
}
