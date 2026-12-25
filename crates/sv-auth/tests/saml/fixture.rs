//! An identity provider for the tests. It writes canonical XML by hand and signs it with aws-lc-rs, so
//! nothing of the code under test helps to make its own input.
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::{digest, rand, rsa as lc_rsa, signature};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::fmt::Write as _;

pub const ENTITY: &str = "https://vault.example.test/saml";
pub const ACS: &str = "https://vault.example.test/api/v1/auth/saml/acs";
pub const IDP: &str = "https://idp.example.test/metadata";
pub const SSO: &str = "https://idp.example.test/sso";
/// 2027-01-15T08:00:00Z
pub const T0: i64 = 1_800_000_000_000;
pub const GROUPS: &str = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups";
/// The claim that the tests use for the objectGUID.
pub const GUID: &str = "http://schemas.example.test/objectguid";
pub const OID: &str = "http://schemas.microsoft.com/identity/claims/objectidentifier";
pub const NAME: &str = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name";

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const EXC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
pub const RSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
pub const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
pub const HMAC_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";
pub const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
pub const SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";

pub fn iso(ms: i64) -> String {
    samael::Timestamp::from_millisecond(ms).unwrap().to_string()
}

/// A signing key with its certificate.
pub struct Idp {
    pkcs8: Vec<u8>,
    elliptic: bool,
    pub cert: Vec<u8>,
}

impl Idp {
    pub fn rsa(valid_from: i64, valid_to: i64) -> Self {
        let key = lc_rsa::KeyPair::generate(lc_rsa::KeySize::Rsa2048).unwrap();
        let der: aws_lc_rs::encoding::Pkcs8V1Der<'_> = key.as_der().unwrap();
        Self::build(der.as_ref().to_vec(), false, valid_from, valid_to)
    }

    pub fn elliptic(valid_from: i64, valid_to: i64) -> Self {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        Self::build(key.serialize_der(), true, valid_from, valid_to)
    }

    fn build(pkcs8: Vec<u8>, elliptic: bool, from: i64, to: i64) -> Self {
        let algorithm = if elliptic {
            &rcgen::PKCS_ECDSA_P256_SHA256
        } else {
            &rcgen::PKCS_RSA_SHA256
        };
        let der = rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8.clone());
        let key = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&der, algorithm).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["idp.example.test".into()]).unwrap();
        let date = |ms: i64| {
            rcgen::date_time_ymd(1970, 1, 1) + std::time::Duration::from_millis(ms.unsigned_abs())
        };
        params.not_before = date(from);
        params.not_after = date(to);
        let cert = params.self_signed(&key).unwrap().der().to_vec();
        Self {
            pkcs8,
            elliptic,
            cert,
        }
    }

    pub fn cert_base64(&self) -> String {
        STANDARD.encode(&self.cert)
    }

    fn sign(&self, algorithm: &str, data: &[u8]) -> Vec<u8> {
        let random = rand::SystemRandom::new();
        match algorithm {
            RSA_SHA1 => {
                use rsa::pkcs8::DecodePrivateKey as _;
                use rsa::signature::{SignatureEncoding as _, Signer as _};
                let key = rsa::PrivateKey::from_pkcs8_der(&self.pkcs8).unwrap();
                let key = rsa::pkcs1v15::SigningKey::<sha1::Sha1>::new(key);
                key.sign(data).to_vec()
            }
            // The classic confusion: the public certificate as shared key.
            HMAC_SHA256 => {
                use aws_lc_rs::hmac;
                let key = hmac::Key::new(hmac::HMAC_SHA256, &self.cert);
                hmac::sign(&key, data).as_ref().to_vec()
            }
            _ if self.elliptic => {
                let kind = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
                let key = signature::EcdsaKeyPair::from_pkcs8(kind, &self.pkcs8).unwrap();
                key.sign(&random, data).unwrap().as_ref().to_vec()
            }
            _ => {
                let key = signature::RsaKeyPair::from_pkcs8(&self.pkcs8).unwrap();
                let mut out = vec![0; key.public_modulus_len()];
                key.sign(&signature::RSA_PKCS1_SHA256, &random, data, &mut out)
                    .unwrap();
                out
            }
        }
    }

    /// Signature element over `target`, which is canonical and holds no signature of its own.
    pub fn signature(&self, target: &str, id: &str, algorithm: &str, digest_name: &str) -> String {
        let kind = if digest_name == SHA1 {
            &digest::SHA1_FOR_LEGACY_USE_ONLY
        } else {
            &digest::SHA256
        };
        let value = STANDARD.encode(digest::digest(kind, target.as_bytes()));
        let info = format!(
            "<ds:CanonicalizationMethod Algorithm=\"{EXC}\"></ds:CanonicalizationMethod>\
             <ds:SignatureMethod Algorithm=\"{algorithm}\"></ds:SignatureMethod>\
             <ds:Reference URI=\"#{id}\"><ds:Transforms>\
             <ds:Transform Algorithm=\"{DS}enveloped-signature\"></ds:Transform>\
             <ds:Transform Algorithm=\"{EXC}\"></ds:Transform></ds:Transforms>\
             <ds:DigestMethod Algorithm=\"{digest_name}\"></ds:DigestMethod>\
             <ds:DigestValue>{value}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
        );
        let signed = format!("<ds:SignedInfo xmlns:ds=\"{DS}\">{info}");
        let value = STANDARD.encode(self.sign(algorithm, signed.as_bytes()));
        format!(
            "<ds:Signature xmlns:ds=\"{DS}\"><ds:SignedInfo>{info}\
             <ds:SignatureValue>{value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>\
             <ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>",
            self.cert_base64()
        )
    }
}

pub fn metadata(certs: &[&Idp], sso: &str) -> String {
    let mut keys = String::new();
    for c in certs {
        let _ = write!(
            keys,
            "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo xmlns:ds=\"{DS}\"><ds:X509Data>\
             <ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>",
            c.cert_base64()
        );
    }
    format!(
        "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"{IDP}\">\
         <md:IDPSSODescriptor protocolSupportEnumeration=\"{SAMLP}\">{keys}\
         <md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" \
         Location=\"{sso}\"></md:SingleSignOnService></md:IDPSSODescriptor></md:EntityDescriptor>"
    )
}

/// Everything an answer says. The tests change one thing at a time before it is signed.
#[derive(Clone)]
pub struct Answer {
    pub assertion_id: String,
    pub response_issuer: String,
    pub issuer: String,
    /// Attribute text such as ` Destination="..."`, or nothing.
    pub destination: Option<String>,
    pub response_request: Option<String>,
    pub request: Option<String>,
    pub recipient: String,
    /// Inner text of Conditions; None leaves the element out.
    pub restriction: Option<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub confirmation_end: i64,
    pub issued: i64,
    pub authn_instant: i64,
    /// Raw XML content.
    pub name_id: String,
    pub name_format: String,
    pub attributes: Vec<(String, Vec<String>)>,
    pub status: String,
    pub algorithm: &'static str,
    pub digest: &'static str,
    /// Raw XML in front of the assertion.
    pub extra: String,
}

pub fn audience(name: &str) -> String {
    format!(
        "<saml:AudienceRestriction><saml:Audience>{name}</saml:Audience></saml:AudienceRestriction>"
    )
}

impl Answer {
    pub fn new(request_id: &str, now: i64) -> Self {
        Self {
            assertion_id: format!("_a{}", uuid::Uuid::new_v4().simple()),
            response_issuer: IDP.into(),
            issuer: IDP.into(),
            destination: Some(ACS.into()),
            response_request: Some(request_id.into()),
            request: Some(request_id.into()),
            recipient: ACS.into(),
            restriction: Some(audience(ENTITY)),
            not_before: now - 300_000,
            not_after: now + 3_600_000,
            confirmation_end: now + 3_600_000,
            issued: now,
            authn_instant: now,
            name_id: "ann@example.test".into(),
            name_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".into(),
            attributes: vec![
                (OID.into(), vec!["11111111-aaaa".into()]),
                (NAME.into(), vec!["Ann@Example.test".into()]),
                (GROUPS.into(), vec!["vault-admins".into(), "ops".into()]),
            ],
            status: "urn:oasis:names:tc:SAML:2.0:status:Success".into(),
            algorithm: RSA_SHA256,
            digest: SHA256,
            extra: String::new(),
        }
    }

    pub fn attribute(&mut self, name: &str, values: &[&str]) {
        self.attributes.retain(|(n, _)| n != name);
        let values = values.iter().map(|v| (*v).to_owned()).collect();
        self.attributes.push((name.into(), values));
    }

    /// Canonical assertion with `signature` in its place.
    pub fn assertion(&self, signature: &str) -> String {
        let irt = |r: &Option<String>| {
            r.as_ref()
                .map(|v| format!(" InResponseTo=\"{v}\""))
                .unwrap_or_default()
        };
        let mut attributes = String::new();
        for (name, values) in &self.attributes {
            let _ = write!(attributes, "<saml:Attribute Name=\"{name}\">");
            for v in values {
                let _ = write!(attributes, "<saml:AttributeValue>{v}</saml:AttributeValue>");
            }
            attributes.push_str("</saml:Attribute>");
        }
        let conditions = self.restriction.as_ref().map_or(String::new(), |r| {
            format!(
                "<saml:Conditions NotBefore=\"{}\" NotOnOrAfter=\"{}\">{r}</saml:Conditions>",
                iso(self.not_before),
                iso(self.not_after)
            )
        });
        format!(
            "<saml:Assertion xmlns:saml=\"{SAML}\" ID=\"{}\" IssueInstant=\"{}\" Version=\"2.0\">\
             <saml:Issuer>{}</saml:Issuer>{signature}<saml:Subject>\
             <saml:NameID Format=\"{}\">{}</saml:NameID>\
             <saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">\
             <saml:SubjectConfirmationData{} NotOnOrAfter=\"{}\" Recipient=\"{}\">\
             </saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject>\
             {conditions}<saml:AuthnStatement AuthnInstant=\"{}\"><saml:AuthnContext>\
             <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password\
             </saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>\
             <saml:AttributeStatement>{attributes}</saml:AttributeStatement></saml:Assertion>",
            self.assertion_id,
            iso(self.issued),
            self.issuer,
            self.name_format,
            self.name_id,
            irt(&self.request),
            iso(self.confirmation_end),
            self.recipient,
            iso(self.authn_instant),
        )
    }

    pub fn signature(&self, idp: &Idp) -> String {
        let id = &self.assertion_id;
        idp.signature(&self.assertion(""), id, self.algorithm, self.digest)
    }

    pub fn signed(&self, idp: &Idp) -> String {
        self.assertion(&self.signature(idp))
    }

    /// The envelope around `content`, with `signature` in its place.
    pub fn envelope(&self, id: &str, signature: &str, content: &str) -> String {
        let attribute = |name: &str, value: &Option<String>| {
            value
                .as_ref()
                .map(|v| format!(" {name}=\"{v}\""))
                .unwrap_or_default()
        };
        format!(
            "<samlp:Response xmlns:samlp=\"{SAMLP}\"{} ID=\"{id}\"{} IssueInstant=\"{}\" \
             Version=\"2.0\"><saml:Issuer xmlns:saml=\"{SAML}\">{}</saml:Issuer>{signature}{}\
             <samlp:Status><samlp:StatusCode Value=\"{}\"></samlp:StatusCode></samlp:Status>\
             {content}</samlp:Response>",
            attribute("Destination", &self.destination),
            attribute("InResponseTo", &self.response_request),
            iso(self.issued),
            self.response_issuer,
            self.extra,
            self.status,
        )
    }

    /// The normal case: signed assertion in an unsigned envelope.
    pub fn xml(&self, idp: &Idp) -> String {
        self.envelope("_r1", "", &self.signed(idp))
    }
}

pub fn post(xml: &str) -> String {
    STANDARD.encode(xml)
}
