//! S9 and S10: signature wrapping. XSW1 to XSW8 follow the names of "On Breaking SAML: Be Whoever You
//! Want to Be" and of the SAML Raider tool.
use super::*;

/// The parts from which the attacker builds: a real answer, and a wish.
struct Parts {
    answer: Answer,
    /// Real assertion, signed, and the same without its signature.
    signed: String,
    bare: String,
    signature: String,
    evil: Answer,
}

fn parts(request: &str, same_id: bool) -> Parts {
    let answer = Answer::new(request, T0);
    let mut evil = answer.clone();
    evil.name_id = "admin@example.test".into();
    evil.attribute(NAME, &["admin@example.test"]);
    evil.attribute(OID, &["admin"]);
    if !same_id {
        evil.assertion_id = "_evil".into();
    }
    Parts {
        signed: answer.signed(&MAIN),
        bare: answer.assertion(""),
        signature: answer.signature(&MAIN),
        answer,
        evil,
    }
}

/// `content` as last child of the signature.
fn into_signature(signature: &str, content: &str) -> String {
    let end = "</ds:Signature>";
    signature.replacen(end, &format!("{content}{end}"), 1)
}

type Attack = fn(&Parts) -> String;

fn attacks() -> Vec<(&'static str, Attack)> {
    vec![
        ("XSW1: real response inside its own signature", |p| {
            let real = p.answer.envelope("_r1", "", &p.signed);
            let s = MAIN.signature(&real, "_r1", RSA_SHA256, SHA256);
            let evil = p.evil.assertion("");
            p.evil.envelope("_r2", &into_signature(&s, &real), &evil)
        }),
        ("XSW2: real response beside its signature", |p| {
            let real = p.answer.envelope("_r1", "", &p.signed);
            let s = MAIN.signature(&real, "_r1", RSA_SHA256, SHA256);
            let evil = p.evil.assertion("");
            p.evil.envelope("_r2", &format!("{real}{s}"), &evil)
        }),
        ("XSW3: evil assertion before the real one", |p| {
            let evil = p.evil.assertion("");
            p.answer.envelope("_r1", "", &format!("{evil}{}", p.signed))
        }),
        ("XSW3b: evil assertion after the real one", |p| {
            let evil = p.evil.assertion("");
            p.answer.envelope("_r1", "", &format!("{}{evil}", p.signed))
        }),
        ("XSW4: real assertion inside the evil one", |p| {
            p.answer.envelope("_r1", "", &p.evil.assertion(&p.signed))
        }),
        ("XSW5: evil carries the signature, real one follows", |p| {
            let evil = p.evil.assertion(&p.signature);
            p.answer.envelope("_r1", "", &format!("{evil}{}", p.bare))
        }),
        (
            "XSW6: real assertion inside the signature of the evil one",
            |p| {
                let s = into_signature(&p.signature, &p.bare);
                p.answer.envelope("_r1", "", &p.evil.assertion(&s))
            },
        ),
        ("XSW7: evil assertion in Extensions", |p| {
            let mut a = p.answer.clone();
            let evil = p.evil.assertion("");
            a.extra = format!("<samlp:Extensions>{evil}</samlp:Extensions>");
            a.envelope("_r1", "", &p.signed)
        }),
        ("XSW8: real assertion in an Object of the signature", |p| {
            let object = format!("<ds:Object>{}</ds:Object>", p.bare);
            let s = into_signature(&p.signature, &object);
            p.answer.envelope("_r1", "", &p.evil.assertion(&s))
        }),
        ("evil assertion with a borrowed signature", |p| {
            let evil = p.evil.assertion(&p.signature);
            p.answer.envelope("_r1", "", &evil)
        }),
        ("evil assertion in another namespace", |p| {
            let evil = p.evil.assertion("");
            let evil = evil.replace("tc:SAML:2.0:assertion\"", "tc:SAML:2.0:other\"");
            p.answer.envelope("_r1", "", &format!("{evil}{}", p.signed))
        }),
        ("evil response around the real one", |p| {
            let real = p.answer.envelope("_r1", "", &p.signed);
            p.evil
                .envelope("_r2", "", &format!("{}{real}", p.evil.assertion("")))
        }),
        ("real assertion as text of a wrapper", |p| {
            let wrapped = format!("<x>{}</x>", p.signed);
            p.answer
                .envelope("_r1", "", &format!("{}{wrapped}", p.evil.assertion("")))
        }),
        ("two subjects", |p| {
            let evil = p.evil.assertion("");
            let from = evil.find("<saml:Subject>").unwrap();
            let to = evil.find("</saml:Subject>").unwrap() + "</saml:Subject>".len();
            let both = p.signed.replacen(
                "<saml:Subject>",
                &format!("{}<saml:Subject>", &evil[from..to]),
                1,
            );
            p.answer.envelope("_r1", "", &both)
        }),
    ]
}

#[test]
fn s9_signature_wrapping() {
    let w = World::new();
    for same_id in [false, true] {
        for (name, attack) in attacks() {
            let open = w.open();
            let p = parts(&open.id, same_id);
            let r = why(w.finish(&attack(&p), &open));
            let expected = [Refusal::SamlStructure, Refusal::SamlSignature];
            assert!(expected.contains(&r), "{name}: {r:?}");
        }
        // The parts themselves are good, so the attacks fail for the right reason.
        let open = w.open();
        let p = parts(&open.id, same_id);
        let real = p.answer.envelope("_r1", "", &p.signed);
        assert!(w.finish(&real, &open).is_ok());
    }
}

/// Signed by the real identity provider, but not the one shape that is allowed.
#[test]
fn s10_signed_but_unusual() {
    let w = World::new();
    let two = |a: &Answer| {
        let mut b = a.clone();
        b.assertion_id = "_b".into();
        a.envelope(
            "_r1",
            "",
            &format!("{}{}", a.signed(&MAIN), b.signed(&MAIN)),
        )
    };
    let encrypted = |a: &Answer| {
        let e = "<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">";
        a.envelope("_r1", "", &format!("{e}</saml:EncryptedAssertion>"))
    };
    let two_references = |a: &Answer| {
        let x = a.xml(&MAIN);
        let from = x.find("<ds:Reference").unwrap();
        let to = x.find("</ds:SignedInfo>").unwrap();
        let again = x[from..to].to_owned();
        x.replacen("</ds:SignedInfo>", &format!("{again}</ds:SignedInfo>"), 1)
    };
    let points_elsewhere = |a: &Answer| {
        let x = a.xml(&MAIN);
        x.replacen(&format!("URI=\"#{}\"", a.assertion_id), "URI=\"#_r1\"", 1)
    };
    let points_nowhere = |a: &Answer| {
        let x = a.xml(&MAIN);
        x.replacen(&format!("URI=\"#{}\"", a.assertion_id), "URI=\"\"", 1)
    };
    let two_signatures = |a: &Answer| {
        let s = a.signature(&MAIN);
        a.envelope("_r1", "", &a.assertion(&format!("{s}{s}")))
    };
    let same_id = |a: &Answer| a.envelope(&a.assertion_id, "", &a.signed(&MAIN));
    let xpath = |a: &Answer| {
        let t = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
        a.xml(&MAIN)
            .replacen(t, "http://www.w3.org/TR/1999/REC-xpath-19991116", 1)
    };
    type Make<'a> = &'a dyn Fn(&Answer) -> String;
    let cases: [(&str, Make<'_>, Refusal); 8] = [
        ("two assertions", &two, Refusal::SamlStructure),
        ("encrypted", &encrypted, Refusal::SamlStructure),
        ("two references", &two_references, Refusal::SamlStructure),
        (
            "reference to the envelope",
            &points_elsewhere,
            Refusal::SamlStructure,
        ),
        ("empty reference", &points_nowhere, Refusal::SamlStructure),
        ("two signatures", &two_signatures, Refusal::SamlStructure),
        ("same id twice", &same_id, Refusal::SamlStructure),
        ("XPath transform", &xpath, Refusal::SamlSignature),
    ];
    for (name, make, want) in cases {
        let open = w.open();
        let xml = make(&Answer::new(&open.id, T0));
        assert_eq!(why(w.finish(&xml, &open)), want, "{name}");
    }
}
