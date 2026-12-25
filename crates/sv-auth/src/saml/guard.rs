//! Own look at the structure of a SAML response, before and independent of the library.
//!
//! Signature wrapping needs a second assertion, a signature in an unusual place or a duplicate id.
//! This check allows exactly one shape and refuses the rest, whatever the signatures say:
//! one Response, with one Assertion as its direct child, each with at most one signature of its own.
use crate::error::Refusal;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;
use quick_xml::{NsReader, XmlVersion};
use std::collections::HashSet;

const MAX_ELEMENTS: usize = 20_000;
const MAX_DEPTH: usize = 40;

const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";

/// Every algorithm name that may appear in a signature. SHA-1, HMAC, XPath and XSLT are not here.
const ALGORITHMS: &[&str] = &[
    "http://www.w3.org/2001/10/xml-exc-c14n#",
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
    "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
    "http://www.w3.org/2001/04/xmlenc#sha256",
    "http://www.w3.org/2001/04/xmldsig-more#sha384",
    "http://www.w3.org/2001/04/xmlenc#sha512",
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
];

/// What the one allowed shape says. The caller compares it with what the library read.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Outline {
    pub destination: Option<String>,
    pub in_response_to: Option<String>,
    pub response_issuer: Option<String>,
    pub status: Option<String>,
    pub assertion_id: String,
    pub name_id: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ns {
    Protocol,
    Assertion,
    Dsig,
    Other,
}

impl From<ResolveResult<'_>> for Ns {
    fn from(r: ResolveResult<'_>) -> Self {
        match r {
            ResolveResult::Bound(n) => match n.as_ref() {
                PROTOCOL => Self::Protocol,
                ASSERTION => Self::Assertion,
                DSIG => Self::Dsig,
                _ => Self::Other,
            },
            _ => Self::Other,
        }
    }
}

fn attr(e: &BytesStart<'_>, name: &str) -> Result<Option<String>, Refusal> {
    for a in e.attributes() {
        let a = a.map_err(|_| Refusal::SamlMalformed)?;
        if a.key.as_ref() == name {
            let v = a
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|_| Refusal::SamlForbiddenXml)?;
            return Ok(Some(v.into_owned()));
        }
    }
    Ok(None)
}

#[derive(Default)]
struct Walk {
    stack: Vec<(Ns, String)>,
    ids: HashSet<String>,
    elements: usize,
    assertions: usize,
    name_ids: usize,
    response_signatures: usize,
    assertion_signatures: usize,
    references: usize,
    response_id: String,
    out: Outline,
}

impl Walk {
    fn at(&self, path: &[(Ns, &str)]) -> bool {
        self.stack.len() == path.len()
            && self
                .stack
                .iter()
                .zip(path)
                .all(|((n, l), (wn, wl))| n == wn && l == wl)
    }

    fn open(&mut self, ns: Ns, e: &BytesStart<'_>) -> Result<(), Refusal> {
        use Refusal::{SamlForbiddenXml, SamlStructure};
        self.elements += 1;
        if self.elements > MAX_ELEMENTS || self.stack.len() >= MAX_DEPTH {
            return Err(SamlForbiddenXml);
        }
        let local = e.local_name().as_ref().to_owned();
        for a in e.attributes() {
            let a = a.map_err(|_| Refusal::SamlMalformed)?;
            let key = a.key.as_ref();
            // xml:id would be a second kind of id that parsers treat differently.
            if key == "xml:id" {
                return Err(SamlStructure);
            }
            if key.eq_ignore_ascii_case("id") {
                let v = a
                    .normalized_value(XmlVersion::Implicit1_0)
                    .map_err(|_| SamlForbiddenXml)?;
                if v.is_empty() || !self.ids.insert(v.into_owned()) {
                    return Err(SamlStructure);
                }
            }
        }
        self.stack.push((ns, local.clone()));
        let depth = self.stack.len();
        if depth == 1 && !self.at(&[(Ns::Protocol, "Response")]) {
            return Err(SamlStructure);
        }
        // Compared by local name only: the same name in a foreign namespace is refused as well.
        match local.as_str() {
            "Response" if depth != 1 => return Err(SamlStructure),
            "Response" => {
                self.response_id = attr(e, "ID")?.ok_or(SamlStructure)?;
                self.out.destination = attr(e, "Destination")?;
                self.out.in_response_to = attr(e, "InResponseTo")?;
            }
            "Assertion" => {
                self.assertions += 1;
                let place = [(Ns::Protocol, "Response"), (Ns::Assertion, "Assertion")];
                if self.assertions > 1 || !self.at(&place) {
                    return Err(SamlStructure);
                }
                self.out.assertion_id = attr(e, "ID")?.ok_or(SamlStructure)?;
            }
            "EncryptedAssertion" | "EncryptedID" | "EncryptedAttribute" | "Extensions"
            | "Object" | "Manifest" => return Err(SamlStructure),
            "Signature" => {
                let on_response = [(Ns::Protocol, "Response"), (Ns::Dsig, "Signature")];
                let on_assertion = [
                    (Ns::Protocol, "Response"),
                    (Ns::Assertion, "Assertion"),
                    (Ns::Dsig, "Signature"),
                ];
                if self.at(&on_response) {
                    self.response_signatures += 1;
                } else if self.at(&on_assertion) {
                    self.assertion_signatures += 1;
                } else {
                    return Err(SamlStructure);
                }
            }
            "Reference" => self.reference(e)?,
            "NameID" if self.at(&NAME_ID) => self.name_ids += 1,
            "StatusCode"
                if self.at(&[
                    (Ns::Protocol, "Response"),
                    (Ns::Protocol, "Status"),
                    (Ns::Protocol, "StatusCode"),
                ]) =>
            {
                self.out.status = attr(e, "Value")?;
            }
            _ => {}
        }
        match attr(e, "Algorithm")? {
            Some(a) if !ALGORITHMS.contains(&a.as_str()) => Err(Refusal::SamlSignature),
            _ => Ok(()),
        }
    }

    /// A signature must cover the element it sits in.
    fn reference(&mut self, e: &BytesStart<'_>) -> Result<(), Refusal> {
        self.references += 1;
        let covered = match self.stack.len() {
            4 => &self.response_id,
            5 => &self.out.assertion_id,
            _ => return Err(Refusal::SamlStructure),
        };
        if attr(e, "URI")?.is_some_and(|u| u.strip_prefix('#') == Some(covered)) {
            Ok(())
        } else {
            Err(Refusal::SamlStructure)
        }
    }

    fn text(&mut self, t: &str) {
        if self.at(&NAME_ID) {
            self.out.name_id.push_str(t);
        } else if self.at(&[(Ns::Protocol, "Response"), (Ns::Assertion, "Issuer")]) {
            self.out.response_issuer.get_or_insert_default().push_str(t);
        }
    }

    fn finish(self) -> Result<Outline, Refusal> {
        let signatures = self.response_signatures + self.assertion_signatures;
        if self.assertions != 1 || self.name_ids != 1 || self.response_signatures > 1 {
            return Err(Refusal::SamlStructure);
        }
        // The assertion itself must be signed (SPEC section 6), a signed envelope is not enough.
        if self.assertion_signatures == 0 {
            return Err(Refusal::SamlSignature);
        }
        if self.assertion_signatures != 1 || self.references != signatures {
            return Err(Refusal::SamlStructure);
        }
        Ok(self.out)
    }
}

const NAME_ID: [(Ns, &str); 4] = [
    (Ns::Protocol, "Response"),
    (Ns::Assertion, "Assertion"),
    (Ns::Assertion, "Subject"),
    (Ns::Assertion, "NameID"),
];

/// Reads the whole document once. Any refusal here ends the sign-in.
pub(super) fn outline(xml: &str) -> Result<Outline, Refusal> {
    use Refusal::{SamlForbiddenXml, SamlMalformed};
    let mut reader = NsReader::from_str(xml);
    reader.config_mut().expand_empty_elements = true;
    let mut walk = Walk::default();
    let mut first = true;
    loop {
        let (ns, event) = reader.read_resolved_event().map_err(|_| SamlMalformed)?;
        match event {
            Event::Start(e) => {
                if matches!(ns, ResolveResult::Unknown(_)) {
                    return Err(SamlMalformed);
                }
                walk.open(ns.into(), &e)?;
            }
            Event::End(_) => {
                walk.stack.pop();
            }
            Event::Text(t) => walk.text(&t.xml10_content()),
            Event::GeneralRef(r) => {
                let c = match r.as_ref() {
                    "lt" => '<',
                    "gt" => '>',
                    "amp" => '&',
                    "quot" => '"',
                    "apos" => '\'',
                    _ => r
                        .resolve_char_ref()
                        .map_err(|_| SamlForbiddenXml)?
                        .ok_or(SamlForbiddenXml)?,
                };
                walk.text(c.encode_utf8(&mut [0; 4]));
            }
            Event::Decl(_) if first => {}
            Event::Eof => break,
            // Comments, CDATA, processing instructions and DTDs are read differently by different
            // parsers, and no identity provider needs them.
            _ => return Err(SamlForbiddenXml),
        }
        first = false;
    }
    if walk.stack.is_empty() {
        walk.finish()
    } else {
        Err(SamlMalformed)
    }
}
