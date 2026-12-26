//! A small SAML identity provider for the tests. It writes canonical XML by hand and signs it with aws-lc-rs.
use aws_lc_rs::{digest, encoding::AsDer as _, rand, rsa, signature};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::io::Read as _;
use sv_types::SamlSettings;
use time::format_description::well_known::Rfc3339;

const ENTITY: &str = "https://vault.example.test/saml";
const ACS: &str = "https://vault.example.test/api/v1/auth/saml/acs";
const IDP: &str = "https://idp.example.test/metadata";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const EXC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub const GUID_CLAIM: &str = "https://vault.example.test/claims/objectguid";

fn iso(ms: i64) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp(ms.div_euclid(1000)).unwrap();
    t.format(&Rfc3339).unwrap()
}

pub struct Idp {
    pkcs8: Vec<u8>,
    cert: String,
}

/// The parts of a query or form, decoded.
pub fn part(query: &str, name: &str) -> String {
    form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .unwrap()
}

impl Idp {
    pub fn new() -> Self {
        let key = rsa::KeyPair::generate(rsa::KeySize::Rsa2048).unwrap();
        let der: aws_lc_rs::encoding::Pkcs8V1Der<'_> = key.as_der().unwrap();
        let pkcs8 = der.as_ref().to_vec();
        let der = rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8.clone());
        let key = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&der, &rcgen::PKCS_RSA_SHA256);
        let mut params = rcgen::CertificateParams::new(vec!["idp.example.test".into()]).unwrap();
        params.not_after = rcgen::date_time_ymd(2099, 1, 1);
        let cert = params.self_signed(&key.unwrap()).unwrap();
        Self {
            pkcs8,
            cert: STANDARD.encode(cert.der()),
        }
    }

    pub fn settings(&self) -> SamlSettings {
        SamlSettings {
            enabled: true,
            label: "Company sign-in".into(),
            entity_id: ENTITY.into(),
            acs_url: ACS.into(),
            idp_metadata_xml: format!(
                "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"{IDP}\">\
                 <md:IDPSSODescriptor protocolSupportEnumeration=\"{SAMLP}\">\
                 <md:KeyDescriptor use=\"signing\"><ds:KeyInfo xmlns:ds=\"{DS}\"><ds:X509Data>\
                 <ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>\
                 <md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" \
                 Location=\"https://idp.example.test/sso\"></md:SingleSignOnService>\
                 </md:IDPSSODescriptor></md:EntityDescriptor>",
                self.cert
            ),
            group_attribute: String::new(),
            object_guid_claim: GUID_CLAIM.into(),
            idp_cert_expiry: vec![],
            step_up_tolerance_seconds: 60,
        }
    }

    fn sign(&self, target: &str, id: &str) -> String {
        let value = STANDARD.encode(digest::digest(&digest::SHA256, target.as_bytes()));
        let info = format!(
            "<ds:CanonicalizationMethod Algorithm=\"{EXC}\"></ds:CanonicalizationMethod>\
             <ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds:SignatureMethod>\
             <ds:Reference URI=\"#{id}\"><ds:Transforms>\
             <ds:Transform Algorithm=\"{DS}enveloped-signature\"></ds:Transform>\
             <ds:Transform Algorithm=\"{EXC}\"></ds:Transform></ds:Transforms>\
             <ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>\
             <ds:DigestValue>{value}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
        );
        let signed = format!("<ds:SignedInfo xmlns:ds=\"{DS}\">{info}");
        let key = signature::RsaKeyPair::from_pkcs8(&self.pkcs8).unwrap();
        let mut out = vec![0; key.public_modulus_len()];
        let random = rand::SystemRandom::new();
        key.sign(
            &signature::RSA_PKCS1_SHA256,
            &random,
            signed.as_bytes(),
            &mut out,
        )
        .unwrap();
        format!(
            "<ds:Signature xmlns:ds=\"{DS}\"><ds:SignedInfo>{info}\
             <ds:SignatureValue>{}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>\
             <ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>",
            STANDARD.encode(out),
            self.cert
        )
    }

    /// The form that the browser of a person posts, for the address that the vault sent the browser to.
    pub fn form(
        &self,
        location: &str,
        object_id: &str,
        claims: &[(&str, &str)],
        now: i64,
    ) -> String {
        let query = location.split_once('?').unwrap().1;
        let raw = STANDARD.decode(part(query, "SAMLRequest")).unwrap();
        let mut request = String::new();
        flate2::read::DeflateDecoder::new(&raw[..])
            .read_to_string(&mut request)
            .unwrap();
        let at = request.find(" ID=\"").unwrap() + 5;
        let id = request[at..].split('"').next().unwrap();
        let mut all = vec![
            (
                "http://schemas.microsoft.com/identity/claims/objectidentifier",
                object_id,
            ),
            (
                "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
                "ann@corp.example",
            ),
            (
                "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
                "vault-admins",
            ),
        ];
        all.extend_from_slice(claims);
        let attributes: String = all
            .iter()
            .map(|(k, v)| {
                format!(
                    "<saml:Attribute Name=\"{k}\"><saml:AttributeValue>{v}</saml:AttributeValue></saml:Attribute>"
                )
            })
            .collect();
        let own = format!("_a{}", uuid::Uuid::new_v4().simple());
        let (at, end, start) = (iso(now), iso(now + 3_600_000), iso(now - 300_000));
        let assertion = |signature: &str| {
            format!(
                "<saml:Assertion xmlns:saml=\"{SAML}\" ID=\"{own}\" IssueInstant=\"{at}\" Version=\"2.0\">\
                 <saml:Issuer>{IDP}</saml:Issuer>{signature}<saml:Subject>\
                 <saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">ann@corp.example</saml:NameID>\
                 <saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">\
                 <saml:SubjectConfirmationData InResponseTo=\"{id}\" NotOnOrAfter=\"{end}\" Recipient=\"{ACS}\">\
                 </saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject>\
                 <saml:Conditions NotBefore=\"{start}\" NotOnOrAfter=\"{end}\">\
                 <saml:AudienceRestriction><saml:Audience>{ENTITY}</saml:Audience></saml:AudienceRestriction>\
                 </saml:Conditions><saml:AuthnStatement AuthnInstant=\"{at}\"><saml:AuthnContext>\
                 <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password\
                 </saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>\
                 <saml:AttributeStatement>{attributes}</saml:AttributeStatement></saml:Assertion>"
            )
        };
        let signed = assertion(&self.sign(&assertion(""), &own));
        let xml = format!(
            "<samlp:Response xmlns:samlp=\"{SAMLP}\" Destination=\"{ACS}\" ID=\"_r1\" InResponseTo=\"{id}\" \
             IssueInstant=\"{at}\" Version=\"2.0\"><saml:Issuer xmlns:saml=\"{SAML}\">{IDP}</saml:Issuer>\
             <samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"></samlp:StatusCode>\
             </samlp:Status>{signed}</samlp:Response>"
        );
        form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLResponse", &STANDARD.encode(xml))
            .append_pair("RelayState", &part(query, "RelayState"))
            .finish()
    }
}
