//! A small SAML identity provider for the tests. It writes canonical XML by hand and signs it with aws-lc-rs.
use aws_lc_rs::{digest, encoding::AsDer as _, rand, rsa, signature};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sv_types::SamlSettings;

const ENTITY: &str = "https://vault.example.test/saml";
const ACS: &str = "https://vault.example.test/api/v1/auth/saml/acs";
const IDP: &str = "https://idp.example.test/metadata";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const EXC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const OID: &str = "http://schemas.microsoft.com/identity/claims/objectidentifier";
const SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
pub const GUID_CLAIM: &str = "https://vault.example.test/claims/objectguid";

pub struct Idp {
    cert: String,
    key: rsa::KeyPair,
}

impl Idp {
    pub fn new() -> Self {
        let key = rsa::KeyPair::generate(rsa::KeySize::Rsa2048).unwrap();
        let pkcs8: aws_lc_rs::encoding::Pkcs8V1Der<'_> = key.as_der().unwrap();
        let der = rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec());
        let signer = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&der, &rcgen::PKCS_RSA_SHA256);
        let mut params = rcgen::CertificateParams::new(vec!["idp.example.test".into()]).unwrap();
        params.not_after = rcgen::date_time_ymd(2099, 1, 1);
        let cert = params.self_signed(&signer.unwrap()).unwrap();
        Self {
            cert: STANDARD.encode(cert.der()),
            key,
        }
    }

    /// A signed answer to the request `request`, as the form field `SAMLResponse` carries it. `class` says how the
    /// person signed in at the provider.
    pub fn answer(&self, request: &str, now: i64, class: &str) -> String {
        let iso = |ms: i64| {
            let t = time::OffsetDateTime::from_unix_timestamp(ms / 1000).unwrap();
            let (y, mo, d) = (t.year(), u8::from(t.month()), t.day());
            let (h, m, s) = (t.hour(), t.minute(), t.second());
            format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
        };
        let (issued, before, end) = (iso(now), iso(now - 300_000), iso(now + 3_600_000));
        let id = format!("_a{now}");
        let assertion = |signature: &str| {
            format!(
                "<saml:Assertion xmlns:saml=\"{SAML}\" ID=\"{id}\" IssueInstant=\"{issued}\" Version=\"2.0\">\
                 <saml:Issuer>{IDP}</saml:Issuer>{signature}<saml:Subject>\
                 <saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">ann@example.test\
                 </saml:NameID>\
                 <saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">\
                 <saml:SubjectConfirmationData InResponseTo=\"{request}\" NotOnOrAfter=\"{end}\" \
                 Recipient=\"{ACS}\"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject>\
                 <saml:Conditions NotBefore=\"{before}\" NotOnOrAfter=\"{end}\"><saml:AudienceRestriction>\
                 <saml:Audience>{ENTITY}</saml:Audience></saml:AudienceRestriction></saml:Conditions>\
                 <saml:AuthnStatement AuthnInstant=\"{issued}\"><saml:AuthnContext>\
                 <saml:AuthnContextClassRef>{class}</saml:AuthnContextClassRef></saml:AuthnContext>\
                 </saml:AuthnStatement><saml:AttributeStatement>\
                 <saml:Attribute Name=\"{OID}\"><saml:AttributeValue>11111111-aaaa</saml:AttributeValue>\
                 </saml:Attribute></saml:AttributeStatement></saml:Assertion>"
            )
        };
        let digest = STANDARD.encode(digest::digest(&digest::SHA256, assertion("").as_bytes()));
        let info = format!(
            "<ds:CanonicalizationMethod Algorithm=\"{EXC}\"></ds:CanonicalizationMethod>\
             <ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\">\
             </ds:SignatureMethod><ds:Reference URI=\"#{id}\"><ds:Transforms>\
             <ds:Transform Algorithm=\"{DS}enveloped-signature\"></ds:Transform>\
             <ds:Transform Algorithm=\"{EXC}\"></ds:Transform></ds:Transforms>\
             <ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>\
             <ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
        );
        let signed = format!("<ds:SignedInfo xmlns:ds=\"{DS}\">{info}");
        let mut value = vec![0; self.key.public_modulus_len()];
        let random = rand::SystemRandom::new();
        self.key
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &random,
                signed.as_bytes(),
                &mut value,
            )
            .unwrap();
        let value = STANDARD.encode(value);
        let signature = format!(
            "<ds:Signature xmlns:ds=\"{DS}\"><ds:SignedInfo>{info}<ds:SignatureValue>{value}</ds:SignatureValue>\
             <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>\
             </ds:Signature>",
            self.cert
        );
        STANDARD.encode(format!(
            "<samlp:Response xmlns:samlp=\"{SAMLP}\" Destination=\"{ACS}\" ID=\"_r1\" \
             InResponseTo=\"{request}\" IssueInstant=\"{issued}\" Version=\"2.0\">\
             <saml:Issuer xmlns:saml=\"{SAML}\">{IDP}</saml:Issuer><samlp:Status>\
             <samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"></samlp:StatusCode>\
             </samlp:Status>{}</samlp:Response>",
            assertion(&signature)
        ))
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

/// The `ID` of the request that the vault put into the address of the provider: base64 of raw DEFLATE (RFC 1951).
pub fn request_id(saml_request: &str) -> String {
    let xml = String::from_utf8(inflate(&STANDARD.decode(saml_request).unwrap())).unwrap();
    let after = xml.split_once(" ID=\"").unwrap().1;
    after.split_once('"').unwrap().0.to_owned()
}

struct Bits<'a>(&'a [u8], usize);

impl Bits<'_> {
    fn take(&mut self, n: usize) -> usize {
        (0..n).fold(0, |all, i| {
            let bit = (self.0[self.1 >> 3] >> (self.1 & 7)) & 1;
            self.1 += 1;
            all | usize::from(bit) << i
        })
    }

    /// The next symbol of the canonical Huffman code with these code lengths.
    fn symbol(&mut self, lengths: &[usize]) -> usize {
        let (mut code, mut first) = (0, 0);
        for len in 1..=15 {
            code |= self.take(1);
            let count = lengths.iter().filter(|l| **l == len).count();
            if code < first + count {
                let mut of_len = lengths.iter().enumerate().filter(|(_, l)| **l == len);
                return of_len.nth(code - first).unwrap().0;
            }
            first = (first + count) << 1;
            code <<= 1;
        }
        panic!("not a DEFLATE stream");
    }
}

fn inflate(data: &[u8]) -> Vec<u8> {
    const LENGTHS: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let (mut bits, mut out) = (Bits(data, 0), Vec::new());
    loop {
        let last = bits.take(1) == 1;
        let kind = bits.take(2);
        if kind == 0 {
            bits.1 = bits.1.div_ceil(8) * 8;
            let n = bits.take(16);
            bits.take(16);
            for _ in 0..n {
                out.push(u8::try_from(bits.take(8)).unwrap());
            }
        } else {
            let (literal, distance) = if kind == 1 {
                let fixed = |s| match s {
                    0..=143 | 280.. => 8,
                    144..=255 => 9,
                    _ => 7,
                };
                ((0..288).map(fixed).collect::<Vec<usize>>(), vec![5; 30])
            } else {
                let (l, d, c) = (bits.take(5) + 257, bits.take(5) + 1, bits.take(4) + 4);
                let mut codes = [0; 19];
                for at in ORDER.iter().take(c) {
                    codes[*at] = bits.take(3);
                }
                let mut all = Vec::new();
                while all.len() < l + d {
                    let (value, times) = match bits.symbol(&codes) {
                        16 => (*all.last().unwrap(), 3 + bits.take(2)),
                        17 => (0, 3 + bits.take(3)),
                        18 => (0, 11 + bits.take(7)),
                        s => (s, 1),
                    };
                    all.extend(std::iter::repeat_n(value, times));
                }
                let distance = all.split_off(l);
                (all, distance)
            };
            loop {
                let s = bits.symbol(&literal);
                if s == 256 {
                    break;
                }
                if let Ok(byte) = u8::try_from(s) {
                    out.push(byte);
                    continue;
                }
                let extra = if s < 265 || s == 285 {
                    0
                } else {
                    (s - 261) / 4
                };
                let length = LENGTHS[s - 257] + bits.take(extra);
                let d = bits.symbol(&distance);
                let extra = if d < 4 { 0 } else { d / 2 - 1 };
                let base = if d < 4 {
                    d + 1
                } else {
                    ((2 + (d & 1)) << extra) + 1
                };
                let from = out.len() - base - bits.take(extra);
                for i in 0..length {
                    out.push(out[from + i]);
                }
            }
        }
        if last {
            return out;
        }
    }
}
