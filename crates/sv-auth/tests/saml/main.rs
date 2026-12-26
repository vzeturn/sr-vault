//! Attack cases S1 to S27 of docs/tests/sv-auth.md.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod browser;
mod fixture;
mod flow;
mod identity;
mod wrapping;

use fixture::*;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use sv_auth::clock::ManualClock;
use sv_auth::error::{AuthError, Refusal};
use sv_auth::saml::{SamlPurpose, SamlService, SamlSignIn};
use sv_auth::store::{MemoryStore, Store, Table};
use sv_types::SamlSettings;

const DAY: i64 = 86_400_000;

/// Keys take time to make, so all tests share them.
static MAIN: LazyLock<Idp> = LazyLock::new(|| Idp::rsa(T0 - DAY, T0 + 400 * DAY));
static NEXT: LazyLock<Idp> = LazyLock::new(|| Idp::rsa(T0 - DAY, T0 + 800 * DAY));
static STRANGER: LazyLock<Idp> = LazyLock::new(|| Idp::rsa(T0 - DAY, T0 + 400 * DAY));

fn settings(metadata: String) -> SamlSettings {
    SamlSettings {
        enabled: true,
        label: "Sign in".into(),
        entity_id: ENTITY.into(),
        acs_url: ACS.into(),
        idp_metadata_xml: metadata,
        group_attribute: String::new(),
        object_guid_claim: GUID.into(),
        idp_cert_expiry: vec![],
        step_up_tolerance_seconds: 60,
    }
}

struct World {
    clock: Arc<ManualClock>,
    store: Arc<MemoryStore>,
    saml: SamlService,
}

/// An open request: what the browser and the identity provider know.
struct Open {
    browser: String,
    relay: String,
    id: String,
}

fn ip() -> IpAddr {
    "10.0.0.1".parse().unwrap()
}

/// The AuthnRequest inside a redirect address.
fn request_text(url: &str) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let url = url::Url::parse(url).unwrap();
    let value = url
        .query_pairs()
        .find(|(n, _)| n == "SAMLRequest")
        .unwrap()
        .1;
    let packed = STANDARD.decode(&*value).unwrap();
    let mut unpack = flate2::read::DeflateDecoder::new(packed.as_slice());
    let mut text = String::new();
    std::io::Read::read_to_string(&mut unpack, &mut text).unwrap();
    text
}

impl World {
    fn with(metadata: String) -> Result<Self, AuthError> {
        let clock = Arc::new(ManualClock::new(T0));
        let store = Arc::new(MemoryStore::default());
        let saml = SamlService::new(&settings(metadata), store.clone(), clock.clone())?;
        Ok(Self { clock, store, saml })
    }

    fn new() -> Self {
        Self::with(metadata(&[&MAIN], SSO)).unwrap()
    }

    fn open(&self) -> Open {
        self.open_for(SamlPurpose::SignIn)
    }

    fn open_for(&self, purpose: SamlPurpose) -> Open {
        let start = self.saml.start(purpose, ip(), None).unwrap();
        assert!(start.redirect_url.expose().starts_with(SSO));
        let url = url::Url::parse(start.redirect_url.expose()).unwrap();
        let get = |k: &str| {
            let v = url.query_pairs().find(|(n, _)| n == k).unwrap().1;
            v.into_owned()
        };
        let request = request_text(url.as_str());
        let id = request
            .split(" ID=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        assert!(request.contains(ACS) && request.contains(ENTITY));
        Open {
            browser: start.browser.expose().to_owned(),
            relay: get("RelayState"),
            id: id.to_owned(),
        }
    }

    fn finish(&self, xml: &str, open: &Open) -> Result<SamlSignIn, AuthError> {
        self.saml.finish(&post(xml), &open.relay, &open.browser)
    }
}

/// Runs one answer against a new server.
fn run(change: impl FnOnce(&mut Answer)) -> Result<SamlSignIn, AuthError> {
    let w = World::new();
    let open = w.open();
    let mut a = Answer::new(&open.id, T0);
    change(&mut a);
    w.finish(&a.xml(&MAIN), &open)
}

fn why(r: Result<SamlSignIn, AuthError>) -> Refusal {
    match r {
        Err(AuthError::Refused(r)) => r,
        Err(e) => panic!("not a refusal: {e}"),
        Ok(who) => panic!("signed in as {}", who.principal.login),
    }
}

/// Name, change to the answer before it is signed, expected refusal.
type Case = (&'static str, fn(&mut Answer), Refusal);

fn check(cases: Vec<Case>) {
    for (name, change, want) in cases {
        assert_eq!(why(run(change)), want, "{name}");
    }
}

#[test]
fn s1_good_answer() {
    let done = run(|_| {}).unwrap();
    let p = done.principal;
    assert_eq!(p.id, format!("saml:{IDP}|11111111-aaaa"));
    assert_eq!(p.login, "ann@example.test");
    assert_eq!(p.groups, ["ops", "vault-admins"]);
    assert_eq!(done.purpose, SamlPurpose::SignIn);
    assert_eq!(done.signer.len(), 64);
}

#[test]
fn s2_response_and_assertion_signed() {
    let w = World::new();
    let open = w.open();
    let a = Answer::new(&open.id, T0);
    let inner = a.signed(&MAIN);
    let outer = MAIN.signature(&a.envelope("_r1", "", &inner), "_r1", RSA_SHA256, SHA256);
    assert!(w.finish(&a.envelope("_r1", &outer, &inner), &open).is_ok());
    // A wrong outer signature is refused although the assertion is good.
    let open = w.open();
    let a = Answer::new(&open.id, T0);
    let inner = a.signed(&MAIN);
    let outer = STRANGER.signature(&a.envelope("_r1", "", &inner), "_r1", RSA_SHA256, SHA256);
    let r = w.finish(&a.envelope("_r1", &outer, &inner), &open);
    assert_eq!(why(r), Refusal::SamlSignature);
}

#[test]
fn s3_second_certificate_and_elliptic_curve() {
    let curve = Idp::elliptic(T0 - DAY, T0 + 400 * DAY);
    let w = World::with(metadata(&[&MAIN, &NEXT, &curve], SSO)).unwrap();
    for (idp, algorithm) in [
        (&*MAIN, RSA_SHA256),
        (&*NEXT, RSA_SHA256),
        (&curve, ECDSA_SHA256),
    ] {
        let open = w.open();
        let mut a = Answer::new(&open.id, T0);
        a.algorithm = algorithm;
        assert!(w.finish(&a.xml(idp), &open).is_ok());
    }
}

#[test]
fn s4_s5_unsigned() {
    let w = World::new();
    let open = w.open();
    let a = Answer::new(&open.id, T0);
    let plain = a.assertion("");
    let r = w.finish(&a.envelope("_r1", "", &plain), &open);
    assert_eq!(why(r), Refusal::SamlSignature);
    // Only the envelope is signed.
    let open = w.open();
    let a = Answer::new(&open.id, T0);
    let plain = a.assertion("");
    let outer = MAIN.signature(&a.envelope("_r1", "", &plain), "_r1", RSA_SHA256, SHA256);
    let r = w.finish(&a.envelope("_r1", &outer, &plain), &open);
    assert_eq!(why(r), Refusal::SamlSignature);
}

#[test]
fn s6_foreign_key() {
    let w = World::new();
    let open = w.open();
    let a = Answer::new(&open.id, T0);
    // KeyInfo carries the certificate of the attacker, which fits the signature.
    assert_eq!(
        why(w.finish(&a.xml(&STRANGER), &open)),
        Refusal::SamlSignature
    );
    // KeyInfo carries the right certificate, the signature does not fit it.
    let open = w.open();
    let a = Answer::new(&open.id, T0);
    let xml = a
        .xml(&STRANGER)
        .replace(&STRANGER.cert_base64(), &MAIN.cert_base64());
    assert_eq!(why(w.finish(&xml, &open)), Refusal::SamlSignature);
}

#[test]
fn s7_s27_weak_and_wrong_algorithms() {
    check(vec![
        (
            "RSA-SHA1",
            |a| (a.algorithm, a.digest) = (RSA_SHA1, SHA1),
            Refusal::SamlSignature,
        ),
        (
            "SHA-1 signature, SHA-256 digest",
            |a| a.algorithm = RSA_SHA1,
            Refusal::SamlSignature,
        ),
        (
            "SHA-256 signature, SHA-1 digest",
            |a| a.digest = SHA1,
            Refusal::SamlSignature,
        ),
        (
            "HMAC with the certificate as key",
            |a| a.algorithm = HMAC_SHA256,
            Refusal::SamlSignature,
        ),
    ]);
}

#[test]
fn s8_changed_after_signing() {
    let w = World::new();
    let swaps = [
        (
            "ann@example.test</saml:NameID>",
            "eve@example.test</saml:NameID>",
        ),
        (">ops<", ">owner<"),
        ("Ann@Example.test", "Eve@Example.test"),
        ("<ds:DigestValue>", "<ds:DigestValue>A"),
        ("<ds:SignatureValue>", "<ds:SignatureValue>AAAA"),
    ];
    for (from, to) in swaps {
        let open = w.open();
        let xml = Answer::new(&open.id, T0).xml(&MAIN);
        assert!(xml.contains(from));
        let r = w.finish(&xml.replacen(from, to, 1), &open);
        assert_eq!(why(r), Refusal::SamlSignature, "{to}");
    }
}

#[test]
fn s11_s12_forbidden_xml() {
    // Signed by the real identity provider: the form alone is the reason.
    check(vec![
        (
            "comment in NameID",
            |a| a.name_id = "ann@example.test<!---->.evil.test".into(),
            Refusal::SamlForbiddenXml,
        ),
        (
            "CDATA in NameID",
            |a| a.name_id = "<![CDATA[ann]]>".into(),
            Refusal::SamlForbiddenXml,
        ),
        (
            "processing instruction",
            |a| a.name_id = "ann<?x y?>".into(),
            Refusal::SamlForbiddenXml,
        ),
        (
            "undefined entity",
            |a| a.name_id = "ann&who;".into(),
            Refusal::SamlForbiddenXml,
        ),
    ]);
    let w = World::new();
    let changes: Vec<fn(&str) -> String> = vec![
        |x| x.replacen("ann@example.test<", "ann@example.test<!-- x --><", 1),
        |x| format!("<!DOCTYPE r>{x}"),
        |x| {
            format!(
                "<!DOCTYPE r [<!ENTITY who \"eve\">]>{}",
                x.replacen("ann@", "&who;@", 1)
            )
        },
        |x| {
            let dtd = "<!DOCTYPE r [<!ENTITY who SYSTEM \"file:///etc/hostname\">]>";
            format!("{dtd}{}", x.replacen("ann@", "&who;@", 1))
        },
        |x| format!("<?xml-stylesheet href=\"x\"?>{x}"),
        |x| format!("{x}<!-- end -->"),
    ];
    for (i, change) in changes.into_iter().enumerate() {
        let open = w.open();
        let xml = change(&Answer::new(&open.id, T0).xml(&MAIN));
        assert_eq!(
            why(w.finish(&xml, &open)),
            Refusal::SamlForbiddenXml,
            "case {i}"
        );
    }
    // The XML declaration itself is normal.
    let open = w.open();
    let xml = Answer::new(&open.id, T0).xml(&MAIN);
    let xml = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>{xml}");
    assert!(w.finish(&xml, &open).is_ok());
}

#[test]
fn s13_s14_s15_s21_wrong_values() {
    check(vec![
        (
            "audience",
            |a| a.restriction = Some(audience("https://other.example.test")),
            Refusal::SamlAudience,
        ),
        (
            "audience as prefix",
            |a| a.restriction = Some(audience(&format!("{ENTITY}x"))),
            Refusal::SamlAudience,
        ),
        (
            "two restrictions, one wrong",
            |a| {
                a.restriction = Some(format!(
                    "{}{}",
                    audience(ENTITY),
                    audience("https://other.example.test")
                ))
            },
            Refusal::SamlAudience,
        ),
        (
            "no audience",
            |a| a.restriction = Some(String::new()),
            Refusal::SamlAudience,
        ),
        (
            "no conditions",
            |a| a.restriction = None,
            Refusal::SamlAudience,
        ),
        (
            "recipient",
            |a| a.recipient = "https://other.example.test/acs".into(),
            Refusal::SamlRecipient,
        ),
        (
            "destination",
            |a| a.destination = Some("https://other.example.test/acs".into()),
            Refusal::SamlDestination,
        ),
        (
            "no destination",
            |a| a.destination = None,
            Refusal::SamlDestination,
        ),
        (
            "issuer of the assertion",
            |a| a.issuer = "https://evil.example.test".into(),
            Refusal::SamlIssuer,
        ),
        (
            "issuer of the response",
            |a| a.response_issuer = "https://evil.example.test".into(),
            Refusal::SamlIssuer,
        ),
        (
            "status",
            |a| a.status = "urn:oasis:names:tc:SAML:2.0:status:Responder".into(),
            Refusal::SamlStatus,
        ),
    ]);
}

#[test]
fn s16_time() {
    const MIN: i64 = 60_000;
    check(vec![
        (
            "conditions over",
            |a| a.not_after = T0 - 2 * MIN - 1000,
            Refusal::SamlExpired,
        ),
        (
            "confirmation over",
            |a| a.confirmation_end = T0 - 2 * MIN - 1000,
            Refusal::SamlExpired,
        ),
        (
            "not yet valid",
            |a| a.not_before = T0 + 2 * MIN + 1000,
            Refusal::SamlNotYetValid,
        ),
        (
            "issued long ago",
            |a| a.issued = T0 - 10 * MIN,
            Refusal::SamlExpired,
        ),
        (
            "issued in the future",
            |a| a.issued = T0 + 3 * MIN,
            Refusal::SamlNotYetValid,
        ),
    ]);
    for change in [
        (|a| a.not_after = T0 - 2 * MIN + 1000) as fn(&mut Answer),
        |a| a.confirmation_end = T0 - 2 * MIN + 1000,
        |a| a.not_before = T0 + 2 * MIN - 1000,
    ] {
        assert!(run(change).is_ok());
    }
}

#[test]
fn s17_s18_replay_and_requests() {
    let w = World::new();
    let open = w.open();
    let a = Answer::new(&open.id, T0);
    let xml = a.xml(&MAIN);
    assert!(w.finish(&xml, &open).is_ok());
    assert_eq!(why(w.finish(&xml, &open)), Refusal::SamlRequestUnknown);
    // The same assertion under a new request does not fit it.
    let other = w.open();
    assert_eq!(why(w.finish(&xml, &other)), Refusal::SamlInResponseTo);
    // And with the same request id its assertion id is remembered.
    let state = (w.open(), w.store.list(Table::SamlRequest, T0).unwrap());
    let (key, raw) = &state.1[0];
    let text = String::from_utf8(raw.to_vec())
        .unwrap()
        .replace(&state.0.id, &open.id);
    w.store.take(Table::SamlRequest, key, T0).unwrap();
    let written = w
        .store
        .insert_new(Table::SamlRequest, key, text.as_bytes(), None, T0);
    assert!(written.unwrap());
    assert_eq!(why(w.finish(&xml, &state.0)), Refusal::SamlReplayed);
    // RelayState that nobody has given out.
    let r = w.saml.finish(&post(&xml), "invented", &open.browser);
    assert_eq!(why(r), Refusal::SamlRequestUnknown);
    // Too late.
    let open = w.open();
    w.clock.advance(10 * 60_000);
    let xml = Answer::new(&open.id, T0 + 10 * 60_000).xml(&MAIN);
    assert_eq!(why(w.finish(&xml, &open)), Refusal::SamlRequestUnknown);
    check(vec![
        (
            "no InResponseTo anywhere",
            |a| (a.request, a.response_request) = (None, None),
            Refusal::SamlInResponseTo,
        ),
        (
            "none in the assertion",
            |a| a.request = None,
            Refusal::SamlInResponseTo,
        ),
        (
            "other in the assertion",
            |a| a.request = Some("_other".into()),
            Refusal::SamlInResponseTo,
        ),
        (
            "other in the response",
            |a| a.response_request = Some("_other".into()),
            Refusal::SamlInResponseTo,
        ),
    ]);
}

#[test]
fn s19_two_posts_at_once() {
    let w = World::new();
    let open = w.open();
    let xml = Answer::new(&open.id, T0).xml(&MAIN);
    let good = std::thread::scope(|t| {
        let runs: Vec<_> = (0..8)
            .map(|_| t.spawn(|| w.finish(&xml, &open).is_ok()))
            .collect();
        runs.into_iter()
            .map(|h| h.join().unwrap())
            .filter(|x| *x)
            .count()
    });
    assert_eq!(good, 1);
}

#[test]
fn s20_group_overage() {
    for name in [
        "http://schemas.microsoft.com/claims/groups.link",
        "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups.link",
        "_claim_names",
        "http://schemas.example.test/hasgroups",
    ] {
        let r = run(|a| a.attribute(name, &["https://graph.example.test/x"]));
        let e = r.unwrap_err();
        assert_eq!(e.refusal(), Some(Refusal::SamlGroupOverage));
        assert_eq!(e.public_code(), "saml_group_overage");
    }
}

#[test]
fn persons_without_a_lasting_id() {
    // R6: a persistent NameID is used if there is no object id, an address is not.
    let persistent = |a: &mut Answer| {
        a.attributes.clear();
        a.name_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".into();
    };
    let p = run(persistent).unwrap().principal;
    assert_eq!(p.id, format!("saml:{IDP}|ann@example.test"));
    assert_eq!(p.login, "ann@example.test");
    assert!(p.groups.is_empty());
    check(vec![
        (
            "transient",
            |a| {
                a.attributes.clear();
                a.name_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient".into();
            },
            Refusal::SamlSubject,
        ),
        (
            "e-mail address",
            |a| a.attributes.clear(),
            Refusal::SamlSubject,
        ),
        (
            "unspecified",
            |a| {
                a.attributes.clear();
                a.name_format = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified".into();
            },
            Refusal::SamlSubject,
        ),
        (
            "two names",
            |a| a.attribute(NAME, &["ann@example.test", "eve@example.test"]),
            Refusal::SamlSubject,
        ),
        (
            "space in the name",
            |a| a.attribute(NAME, &["ann eve"]),
            Refusal::SamlSubject,
        ),
        (
            "two ids",
            |a| a.attribute(OID, &["1", "2"]),
            Refusal::SamlSubject,
        ),
    ]);
}

#[test]
fn s22_garbage() {
    let w = World::new();
    let nested = format!("{}{}", "<a>".repeat(10_000), "</a>".repeat(10_000));
    let huge = "A".repeat(1024 * 1024);
    let posts = [
        String::new(),
        "%%%".into(),
        "AAA".into(),
        huge,
        post(""),
        post("text"),
        post("<a>"),
        post("<a></b>"),
        post(&nested),
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            [0xff, 0xfe, 0x00],
        ),
    ];
    for p in posts {
        let open = w.open();
        assert!(w.saml.finish(&p, &open.relay, &open.browser).is_err());
    }
}

#[test]
fn s23_certificate_dates() {
    // Expired: the identity provider is not usable, even with a good signature.
    let old = Idp::rsa(T0 - 10 * DAY, T0 - DAY);
    let w = World::with(metadata(&[&old], SSO)).unwrap();
    let open = w.open();
    let xml = Answer::new(&open.id, T0).xml(&old);
    assert_eq!(why(w.finish(&xml, &open)), Refusal::SamlIdpCertificate);
    // Old and new together: only the new one counts.
    let w = World::with(metadata(&[&old, &MAIN], SSO)).unwrap();
    let open = w.open();
    let xml = Answer::new(&open.id, T0).xml(&old);
    assert_eq!(why(w.finish(&xml, &open)), Refusal::SamlSignature);
    let open = w.open();
    assert!(
        w.finish(&Answer::new(&open.id, T0).xml(&MAIN), &open)
            .is_ok()
    );
    // Both are listed, with a warning for the one that ends.
    let warn: Vec<_> = w
        .saml
        .certificates()
        .iter()
        .map(|c| c.needs_warning(T0))
        .collect();
    assert_eq!(warn, [true, false]);
    let main = w.saml.certificates()[1].clone();
    assert!(main.needs_warning(T0 + 341 * DAY));
    assert!(!main.needs_warning(T0 + 339 * DAY));
    // A certificate that ends while the server runs.
    w.clock.set(T0 + 401 * DAY);
    let open = w.open();
    let xml = Answer::new(&open.id, T0 + 401 * DAY).xml(&MAIN);
    assert_eq!(why(w.finish(&xml, &open)), Refusal::SamlIdpCertificate);
}

#[test]
fn s25_bad_settings() {
    let good = metadata(&[&MAIN], SSO);
    let bad = [
        String::new(),
        "text".into(),
        format!("<!DOCTYPE x>{good}"),
        metadata(&[], SSO),
        metadata(&[&MAIN], "http://idp.example.test/sso"),
        metadata(&[&MAIN], "not an address"),
        good.replace("bindings:HTTP-Redirect", "bindings:SOAP"),
        good.replace(&MAIN.cert_base64(), "AAAA"),
        good.replace(IDP, ""),
    ];
    for (i, m) in bad.into_iter().enumerate() {
        assert!(
            matches!(World::with(m), Err(AuthError::Config(_))),
            "case {i}"
        );
    }
    let mut s = settings(good);
    s.acs_url = "http://vault.example.test/acs".into();
    let clock = Arc::new(ManualClock::new(T0));
    let r = SamlService::new(&s, Arc::new(MemoryStore::default()), clock);
    assert!(matches!(r, Err(AuthError::Config(_))));
}

#[test]
fn metadata_of_this_server() {
    let xml = World::new().saml.metadata_xml().unwrap();
    assert!(xml.contains(ENTITY) && xml.contains(ACS));
    assert!(xml.contains("WantAssertionsSigned=\"true\""));
}

/// S26: one byte changed anywhere never gives another person, group or a crash.
#[test]
fn s26_every_byte() {
    let w = World::new();
    let open = w.open();
    let (key, state) = w.store.list(Table::SamlRequest, T0).unwrap().remove(0);
    let xml = Answer::new(&open.id, T0).xml(&MAIN);
    let good = w.finish(&xml, &open).unwrap();
    let workers = 8;
    std::thread::scope(|t| {
        for n in 0..workers {
            let (key, state, xml, open, good) = (&key, &state, &xml, &open, &good);
            t.spawn(move || {
                let w = World::new();
                for i in (n..xml.len()).step_by(workers) {
                    let old = xml.as_bytes()[i];
                    let new = [b'x', b' ', b'<', b'"', b'&', old ^ 0x20][i % 6];
                    let mut bytes = xml.clone().into_bytes();
                    bytes[i] = if new == old { b'y' } else { new };
                    let Ok(text) = String::from_utf8(bytes) else {
                        continue;
                    };
                    w.store.purge_expired(i64::MAX).unwrap();
                    w.store.take(Table::SamlRequest, key, T0).unwrap();
                    w.store
                        .insert_new(Table::SamlRequest, key, state, None, T0)
                        .unwrap();
                    if let Ok(done) = w.finish(&text, open) {
                        assert_eq!(&done, good, "byte {i}");
                    }
                }
            });
        }
    });
}
