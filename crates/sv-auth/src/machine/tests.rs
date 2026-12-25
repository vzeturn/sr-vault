#![allow(clippy::unwrap_used)]
use super::*;
use crate::clock::ManualClock;
use crate::session::{SessionPolicy, Sessions};
use crate::store::MemoryStore;

const T0: i64 = 1_800_000_000_000;

fn setup() -> (Machines, Arc<ManualClock>, Arc<MemoryStore>) {
    let clock = Arc::new(ManualClock::new(T0));
    let store = Arc::new(MemoryStore::default());
    (Machines::new(store.clone(), clock.clone()), clock, store)
}

fn sessions(store: &Arc<MemoryStore>) -> Sessions {
    let clock = Arc::new(ManualClock::new(T0));
    Sessions::new(store.clone(), clock, SessionPolicy::default())
}

fn input(name: &str) -> MachineInput {
    MachineInput {
        name: name.into(),
        allowed_cidrs: vec!["10.1.0.0/16".into()],
        cert_fingerprints: vec![],
        token_ttl_secs: 900,
    }
}

fn at(ip: &str) -> IpAddr {
    ip.parse().unwrap()
}

fn why<T>(r: Result<T, AuthError>) -> Option<Refusal> {
    r.err().and_then(|e| e.refusal())
}

#[test]
fn secret_sign_in() {
    let (m, _, store) = setup();
    let (mach, c) = m.create(&input("ERP")).unwrap();
    let sid = Secret::from(c.secret_id.as_str());
    let who = m.check_secret(&c.role_id, &sid, at("10.1.2.3")).unwrap();
    assert_eq!(who.principal.id, format!("machine:{}", mach.id));
    assert_eq!(who.token_ttl_ms, 900_000);
    assert!(
        m.check_secret(&c.role_id, &sid, at("::ffff:10.1.2.3"))
            .is_ok()
    );
    let ip = at("10.1.2.3");
    assert_eq!(
        why(m.check_secret(&c.role_id, &"x".into(), ip)),
        Some(Refusal::BadCredentials)
    );
    assert_eq!(
        why(m.check_secret(&c.role_id, &"".into(), ip)),
        Some(Refusal::BadCredentials)
    );
    assert_eq!(
        why(m.check_secret("x", &sid, ip)),
        Some(Refusal::UnknownAccount)
    );
    assert_eq!(
        why(m.check_secret("x", &"".into(), ip)),
        Some(Refusal::UnknownAccount)
    );
    assert_eq!(
        why(m.check_secret(&c.role_id, &sid, at("10.2.0.1"))),
        Some(Refusal::AddressNotAllowed)
    );
    for t in [Table::Machine, Table::MachineIndex] {
        for (_, raw) in store.list(t, T0).unwrap() {
            assert!(!String::from_utf8_lossy(&raw).contains(&c.secret_id));
        }
    }
}

#[test]
fn disable_renew_and_delete_close_every_way_in() {
    let (m, _, store) = setup();
    let (mach, c) = m.create(&input("ERP")).unwrap();
    let sid = Secret::from(c.secret_id.as_str());
    let ip = at("10.1.2.3");
    let who = m.check_secret(&c.role_id, &sid, ip).unwrap();
    let open = sessions(&store).open_machine(&who).unwrap().session;
    assert!(m.check_session(&open, ip).is_ok());
    assert_eq!(
        why(m.check_session(&open, at("10.2.0.1"))),
        Some(Refusal::AddressNotAllowed)
    );
    m.update(&mach.id, &input("ERP"), false).unwrap();
    assert_eq!(
        why(m.check_secret(&c.role_id, &sid, ip)),
        Some(Refusal::MachineDisabled)
    );
    assert_eq!(
        why(m.check_session(&open, ip)),
        Some(Refusal::MachineDisabled)
    );
    assert!(m.issue_temporary(&who).is_err());
    m.update(&mach.id, &input("ERP"), true).unwrap();
    // R16: what was open before stays closed after the machine is switched on again.
    let replaced = Some(Refusal::CredentialsReplaced);
    assert_eq!(why(m.check_session(&open, ip)), replaced);
    assert_eq!(why(m.issue_temporary(&who)), replaced);
    let who = m.check_secret(&c.role_id, &sid, ip).unwrap();
    let open = sessions(&store).open_machine(&who).unwrap().session;
    let temp = m.issue_temporary(&who).unwrap();
    let temp_key = m.signing_key(&temp.access_key_id).unwrap().unwrap();
    let old_key = m.signing_key(&c.access_key_id).unwrap().unwrap();
    let c2 = m.renew_credentials(&mach.id).unwrap();
    assert_eq!(
        why(m.check_secret(&c.role_id, &sid, ip)),
        Some(Refusal::BadCredentials)
    );
    assert!(m.signing_key(&c.access_key_id).unwrap().is_none());
    assert!(m.signing_key(&c2.access_key_id).unwrap().is_some());
    assert!(m.signing_key(&temp.access_key_id).unwrap().is_none());
    // Also if the key was read a moment before the renewal.
    assert_eq!(why(m.admit_signed(&temp_key, ip)), replaced);
    assert_eq!(why(m.admit_signed(&old_key, ip)), replaced);
    assert_eq!(why(m.check_session(&open, ip)), replaced);
    assert_eq!(why(m.issue_temporary(&who)), replaced);
    assert!(m.delete(&mach.id).unwrap() && !m.delete(&mach.id).unwrap());
    assert!(m.signing_key(&c2.access_key_id).unwrap().is_none());
    assert!(m.signing_key(&temp.access_key_id).unwrap().is_none());
    assert!(m.check_session(&open, ip).is_err());
    for t in [Table::Machine, Table::MachineIndex, Table::AwsKey] {
        assert_eq!(store.count(t).unwrap(), 0);
    }
    m.create(&input("erp")).unwrap();
}

#[test]
fn client_certificate() {
    let (m, clock, _) = setup();
    let mut params = rcgen::CertificateParams::new(vec!["erp.test".into()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2026, 1, 1);
    params.not_after = rcgen::date_time_ymd(2028, 1, 1);
    let key = rcgen::KeyPair::generate().unwrap();
    let der = params.self_signed(&key).unwrap().der().to_vec();
    let print = sha256_hex(&der).to_uppercase();
    let (a, b) = print.split_at(2);
    let mut i = input("ERP");
    i.cert_fingerprints = vec![format!("{a}:{b}")];
    let (mach, _) = m.create(&i).unwrap();
    let ip = at("10.1.2.3");
    assert!(m.check_certificate(&der, ip).is_ok());
    assert_eq!(
        why(m.check_certificate(&der, at("9.9.9.9"))),
        Some(Refusal::AddressNotAllowed)
    );
    let mut other = der.clone();
    *other.last_mut().unwrap() ^= 1;
    assert_eq!(
        why(m.check_certificate(&other, ip)),
        Some(Refusal::CertificateUnknown)
    );
    assert_eq!(
        why(m.check_certificate(b"", ip)),
        Some(Refusal::CertificateUnknown)
    );
    let mut second = input("CRM");
    second.cert_fingerprints.clone_from(&i.cert_fingerprints);
    assert!(m.create(&second).is_err(), "one certificate, one machine");
    assert!(
        m.create(&input("CRM")).is_ok(),
        "the failed try left nothing behind"
    );
    clock.set(1_900_000_000_000);
    assert_eq!(
        why(m.check_certificate(&der, ip)),
        Some(Refusal::CertificateOutOfDate)
    );
    clock.set(T0);
    let who = m.check_certificate(&der, ip).unwrap();
    m.update(&mach.id, &i, true).unwrap();
    assert!(m.issue_temporary(&who).is_ok(), "nothing was taken away");
    m.update(&mach.id, &input("ERP"), true).unwrap();
    assert_eq!(
        why(m.issue_temporary(&who)),
        Some(Refusal::CredentialsReplaced),
        "R16: the certificate is gone"
    );
    assert_eq!(
        why(m.check_certificate(&der, ip)),
        Some(Refusal::CertificateUnknown)
    );
}

#[test]
fn input_rules() {
    let (m, _, _) = setup();
    m.create(&input("ERP")).unwrap();
    assert!(m.create(&input(" erp ")).is_err(), "name is taken");
    let bad = |f: &dyn Fn(&mut MachineInput)| {
        let mut i = input("X");
        f(&mut i);
        m.create(&i).is_err()
    };
    assert!(bad(&|i| i.allowed_cidrs.clear()));
    assert!(bad(&|i| i.allowed_cidrs.push("nonsense".into())));
    assert!(bad(&|i| i.cert_fingerprints.push("abcd".into())));
    assert!(bad(&|i| i.token_ttl_secs = 0));
    assert!(bad(&|i| i.token_ttl_secs = 1_000_000));
    assert!(bad(&|i| i.name = "  ".into()));
    // R5: the Kelvin sign and other letters that fold to, or look like, plain ones.
    assert!(bad(&|i| i.name = "\u{212a}ERP".into()));
    assert!(bad(&|i| i.name = "\u{415}RP".into()));
}

/// R17.
#[test]
fn short_lived_access_cannot_extend_itself() {
    let (m, clock, store) = setup();
    let (_, c) = m.create(&input("ERP")).unwrap();
    let ip = at("10.1.2.3");
    let sid = Secret::from(c.secret_id.as_str());
    let who = m.check_secret(&c.role_id, &sid, ip).unwrap();
    let open = sessions(&store).open_machine(&who).unwrap().session;
    clock.advance(600_000);
    // A token gives keys that end with it, and no new token.
    let by_token = m.check_session(&open, ip).unwrap();
    let temp = m.issue_temporary(&by_token).unwrap();
    assert_eq!(temp.expires_at, open.expires_at);
    let temporary = Some(Refusal::TemporaryCredentials);
    assert_eq!(why(sessions(&store).open_machine(&by_token)), temporary);
    // A temporary key gives nothing.
    let key = m.signing_key(&temp.access_key_id).unwrap().unwrap();
    let by_key = m.admit_signed(&key, ip).unwrap();
    assert_eq!(by_key.valid_until, Some(temp.expires_at));
    assert_eq!(why(m.issue_temporary(&by_key)), temporary);
    assert_eq!(why(sessions(&store).open_machine(&by_key)), temporary);
    clock.advance(300_000);
    assert_eq!(
        why(m.issue_temporary(&by_token)),
        Some(Refusal::SessionInvalid)
    );
}

#[test]
fn debug_output_of_a_temporary_key_hides_the_secret() {
    let (m, _, _) = setup();
    let (_, c) = m.create(&input("ERP")).unwrap();
    let sid = Secret::from(c.secret_id.as_str());
    let who = m.check_secret(&c.role_id, &sid, at("10.1.2.3")).unwrap();
    let t = m.issue_temporary(&who).unwrap();
    let text = format!("{t:?}");
    assert!(!text.contains(t.secret_access_key.expose()));
    assert!(!text.contains(t.session_token.expose()));
}
