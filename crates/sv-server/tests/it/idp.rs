//! A small SAML identity provider for the tests. It writes canonical XML by hand and signs it with aws-lc-rs.
use aws_lc_rs::{encoding::AsDer as _, rsa};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sv_types::SamlSettings;

const ENTITY: &str = "https://vault.example.test/saml";
const ACS: &str = "https://vault.example.test/api/v1/auth/saml/acs";
const IDP: &str = "https://idp.example.test/metadata";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
pub const GUID_CLAIM: &str = "https://vault.example.test/claims/objectguid";

pub struct Idp {
    cert: String,
}

impl Idp {
    pub fn new() -> Self {
        let key = rsa::KeyPair::generate(rsa::KeySize::Rsa2048).unwrap();
        let der: aws_lc_rs::encoding::Pkcs8V1Der<'_> = key.as_der().unwrap();
        let der = rustls::pki_types::PrivatePkcs8KeyDer::from(der.as_ref().to_vec());
        let key = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&der, &rcgen::PKCS_RSA_SHA256);
        let mut params = rcgen::CertificateParams::new(vec!["idp.example.test".into()]).unwrap();
        params.not_after = rcgen::date_time_ymd(2099, 1, 1);
        let cert = params.self_signed(&key.unwrap()).unwrap();
        Self {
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
}
