//! Rules of the sign-in at an identity provider that need no browser: when the page may go there by itself, what came
//! back, and what the answers of Microsoft mean (docs/adr/0001-oidc-existing-app-registration.md).
use serde::Deserialize;
use sv_types::MicrosoftKey;
use zeroize::{Zeroize, Zeroizing};

pub const HOST: &str = "https://login.microsoftonline.com/";
/// The page of the vault that Microsoft sends the browser back to.
pub const PAGE: &str = "/signin/microsoft";
/// After one try the page does not go to the identity provider by itself for so long.
pub const PAUSE_MS: i64 = 600_000;
/// More keys than Microsoft ever lists. A longer list is not read.
const MOST_KEYS: usize = 64;

/// How the browser came to this page.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Entry {
    Usual,
    /// "/signin?manual=1", printed in the manual for an outage of the identity provider.
    Manual,
    /// The identity provider said yes, the vault said no. Carries the checked code.
    Refused(String),
    Microsoft(Arrival),
}

/// The address where this browser checks the way to Microsoft, and then goes back to the page.
pub fn check_address(back: &str, quiet: bool) -> String {
    let mut to = format!("{}?check={}", PAGE, back.split('?').next().unwrap_or("/"));
    if quiet {
        to.push_str("&quiet=1");
    }
    to
}

/// What the address of the page "/signin/microsoft" says.
#[derive(Clone, PartialEq, Eq)]
pub enum Arrival {
    Code {
        code: String,
        state: String,
    },
    /// Microsoft said no. The second part is for the audit of the vault.
    Trouble(Trouble, Reported),
    /// Not a sign-in: this browser looks what it can reach, then goes back to the page.
    /// Quiet: only reads the keys for the vault and goes back at once.
    Check {
        back: String,
        quiet: bool,
    },
}

/// What Microsoft wrote, as the vault wants it. The state is empty when there was none: then there is nobody to tell.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Reported {
    pub state: String,
    pub error: String,
    pub description: String,
}
impl Reported {
    /// Longer texts are cut: the vault looks for a number only.
    fn new(state: String, error: &str, description: &str) -> Self {
        let cut = |t: &str, n| t.chars().take(n).collect();
        Reported {
            state,
            error: cut(error, 80),
            description: cut(description, 500),
        }
    }
}

/// The beginning of the state is enough to know a test of this tab again. The whole state is not kept.
pub fn mark(state: &str) -> Option<String> {
    state.get(..8).map(str::to_owned)
}
/// The same from the address that the vault gave for a test.
pub fn mark_of(url: &str) -> Option<String> {
    let (_, query) = url.split_once('?')?;
    mark(&param(query, "state")?)
}

/// The code of a sign-in is worth a session, so it is not shown.
impl std::fmt::Debug for Arrival {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Arrival::Code { .. } => "Code",
            Arrival::Trouble(..) => "Trouble",
            Arrival::Check { .. } => "Check",
        })
    }
}

/// Why Microsoft did not give an ID token.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Trouble {
    Consent,
    Assignment,
    /// The address of the vault is missing in the registration, or is there as "Web".
    Address,
    NoSuchApp,
    NoSuchTenant,
    TooLate,
    Cancelled,
    /// This browser cannot reach Microsoft.
    Unreachable,
    /// The address was opened without a sign-in, or twice.
    Empty,
    /// Number of Microsoft for the help desk, if there was one.
    Other(Option<u32>),
}

fn param(query: &str, name: &str) -> Option<String> {
    query
        .trim_start_matches('?')
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| crate::util::dec(&v.replace('+', " ")))
        .filter(|v| !v.is_empty())
}

pub fn entry(path: &str, query: &str) -> Entry {
    let path = path.trim_end_matches('/');
    if path == PAGE {
        return Entry::Microsoft(arrival(query));
    }
    if path == "/signin" && param(query, "manual").is_some() {
        return Entry::Manual;
    }
    let plain = |c: &String| {
        c.len() <= 64
            && c.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    match param(query, "refused") {
        Some(code) if path.is_empty() => Entry::Refused(if plain(&code) {
            code
        } else {
            "sign_in_refused".into()
        }),
        _ => Entry::Usual,
    }
}

fn arrival(query: &str) -> Arrival {
    if let Some(back) = param(query, "check") {
        let back = if own_page(&back) { back } else { "/".into() };
        let quiet = param(query, "quiet").is_some();
        return Arrival::Check { back, quiet };
    }
    if let Some(error) = param(query, "error") {
        let text = param(query, "error_description").unwrap_or_default();
        let state = param(query, "state").unwrap_or_default();
        return Arrival::Trouble(
            trouble(&error, &numbers(&text)),
            Reported::new(state, &error, &text),
        );
    }
    match (param(query, "code"), param(query, "state")) {
        (Some(code), Some(state)) => Arrival::Code { code, state },
        _ => Arrival::Trouble(Trouble::Empty, Reported::default()),
    }
}

/// The address after "#" for a page that was asked for as a path, for example from "/secrets/s-1?folder=erp".
pub fn as_hash(path: &str, query: &str) -> Option<String> {
    let page = format!("{path}{query}");
    (path != "/" && !path.starts_with("/signin") && own_page(&page)).then(|| format!("/#{page}"))
}

/// A page of this vault that a browser cannot read as another address. The server checks the same again.
pub fn own_page(path: &str) -> bool {
    let page = path.split('?').next().unwrap_or_default();
    path.len() <= 512
        && path.starts_with('/')
        && !page.contains("//")
        && !page.contains('%')
        && !page.split('/').any(|p| p == "." || p == "..")
        && !page.to_ascii_lowercase().starts_with("/api")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.~%?=&:+,@!*".contains(&b))
}

/// Everything that decides whether the page goes to the identity provider without a click.
pub struct Auto {
    /// The setting, and an identity provider that is set up.
    pub allowed: bool,
    /// The person asked for the other ways, was refused, or has just been signed out.
    pub stopped: bool,
    pub last_try: Option<i64>,
    pub now: i64,
}

impl Auto {
    /// A clock that was set back makes the last try lie in the future. That counts as "just now".
    pub fn goes(&self) -> bool {
        self.allowed && !self.stopped && self.last_try.is_none_or(|t| self.now - t >= PAUSE_MS)
    }
}

pub fn guid_ok(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12])
        && parts
            .iter()
            .all(|p| p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Tenant id in the metadata file of a SAML application.
pub fn tenant_of(metadata: &str) -> Option<&str> {
    let (_, rest) = metadata.split_once("entityID=")?;
    let id = rest
        .trim_start_matches(['"', '\''])
        .split(['"', '\''])
        .next()?;
    id.split('/').find(|p| guid_ok(p))
}

/// The code goes only to the token address of one tenant at Microsoft.
pub fn token_url_ok(url: &str) -> bool {
    url.strip_prefix(HOST)
        .and_then(|r| r.strip_suffix("/oauth2/v2.0/token"))
        .is_some_and(guid_ok)
}
/// Without a tenant: only to see whether this browser gets through.
pub fn config_url(tenant: Option<&str>) -> String {
    let tenant = tenant.unwrap_or("organizations");
    format!("{HOST}{tenant}/v2.0/.well-known/openid-configuration")
}
/// With the application, because it can have keys of its own.
pub fn keys_url(tenant: &str, client: &str) -> String {
    format!("{HOST}{tenant}/discovery/v2.0/keys?appid={client}")
}

/// Every "AADSTS" number in a text of Microsoft.
fn numbers(text: &str) -> Vec<u32> {
    text.split("AADSTS")
        .skip(1)
        .filter_map(|p| {
            let end = p.find(|c: char| !c.is_ascii_digit()).unwrap_or(p.len());
            p[..end].parse().ok()
        })
        .collect()
}

fn trouble(error: &str, numbers: &[u32]) -> Trouble {
    for n in numbers {
        match n {
            65001 | 65005 | 90094 | 90095 | 900_941 => return Trouble::Consent,
            50105 | 50177 => return Trouble::Assignment,
            50011 | 500_113 | 7_000_218 | 9_002_325 | 9_002_326 => return Trouble::Address,
            700_016 | 700_038 => return Trouble::NoSuchApp,
            90002 | 900_023 | 900_021 => return Trouble::NoSuchTenant,
            54005 | 70000 | 70008 | 700_082 | 700_084 => return Trouble::TooLate,
            50126 | 50058 | 65004 => return Trouble::Cancelled,
            _ => {}
        }
    }
    match error {
        "consent_required" => Trouble::Consent,
        "access_denied" if numbers.is_empty() => Trouble::Cancelled,
        "invalid_grant" if numbers.is_empty() => Trouble::TooLate,
        _ => Trouble::Other(numbers.first().copied()),
    }
}

/// The ID token from the answer of the token address. Other tokens in it are never copied.
pub fn id_token(status: u16, body: &[u8]) -> Result<Zeroizing<String>, Trouble> {
    #[derive(Deserialize)]
    struct Tokens {
        id_token: Option<String>,
    }
    #[derive(Deserialize)]
    struct Refused {
        #[serde(default)]
        error: String,
        #[serde(default)]
        error_codes: Vec<u32>,
    }
    if (200..300).contains(&status) {
        return serde_json::from_slice::<Tokens>(body)
            .ok()
            .and_then(|t| t.id_token)
            .map(Zeroizing::new)
            .filter(|t| t.split('.').count() == 3)
            .ok_or(Trouble::Other(None));
    }
    let r: Refused = serde_json::from_slice(body).map_err(|_| Trouble::Other(None))?;
    Err(trouble(&r.error, &r.error_codes))
}

/// What the token address said when it gave no token, for the audit of the vault.
pub fn said_no(state: &str, body: &[u8]) -> Reported {
    #[derive(Deserialize, Default)]
    struct Refused {
        #[serde(default)]
        error: String,
        #[serde(default)]
        error_description: String,
    }
    let r: Refused = serde_json::from_slice(body).unwrap_or_default();
    let error = if r.error.is_empty() {
        "no_token"
    } else {
        &r.error
    };
    Reported::new(state.to_owned(), error, &r.error_description)
}

/// The signing keys in the list of Microsoft. None when the list is not what it should be.
pub fn read_keys(body: &[u8]) -> Option<Vec<MicrosoftKey>> {
    #[derive(Deserialize)]
    struct Key {
        kid: String,
        kty: String,
        #[serde(default)]
        r#use: Option<String>,
        #[serde(default)]
        n: String,
        #[serde(default)]
        e: String,
    }
    #[derive(Deserialize)]
    struct List {
        keys: Vec<Key>,
    }
    let list: List = serde_json::from_slice(body).ok()?;
    let keys: Vec<MicrosoftKey> = list
        .keys
        .into_iter()
        .filter(|k| k.kty == "RSA" && k.r#use.as_deref().is_none_or(|u| u == "sig"))
        .map(|k| MicrosoftKey {
            kid: k.kid,
            n: k.n,
            e: k.e,
        })
        .collect();
    let whole = keys
        .iter()
        .all(|k| !k.kid.is_empty() && !k.n.is_empty() && !k.e.is_empty());
    (whole && (1..=MOST_KEYS).contains(&keys.len())).then_some(keys)
}

/// Form body of the request for the ID token.
pub fn token_form(client: &str, back: &str, code: &str, verifier: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(
        256 + 3 * (client.len() + back.len() + code.len() + verifier.len()),
    ));
    out.push_str("grant_type=authorization_code&scope=openid%20profile");
    for (name, value) in [
        ("client_id", client),
        ("redirect_uri", back),
        ("code", code),
        ("code_verifier", verifier),
    ] {
        let mut value = crate::util::enc(value);
        out.push('&');
        out.push_str(name);
        out.push('=');
        out.push_str(&value);
        value.zeroize();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: &str = "11111111-2222-3333-4444-555555555555";

    #[test]
    fn the_address_says_how_the_browser_came() {
        assert_eq!(entry("/", ""), Entry::Usual);
        assert_eq!(entry("/secrets", "?folder=a"), Entry::Usual);
        assert_eq!(entry("/signin", ""), Entry::Usual);
        assert_eq!(entry("/signin", "?manual=1"), Entry::Manual);
        assert_eq!(entry("/signin/", "?manual=1"), Entry::Manual);
        let refused = |c: &str| Entry::Refused(c.into());
        assert_eq!(entry("/", "?refused=not_assigned"), refused("not_assigned"));
        assert_eq!(entry("/", "?refused=<b>"), refused("sign_in_refused"));
        let came = |q: &str| match entry(PAGE, q) {
            Entry::Microsoft(a) => a,
            _ => Arrival::Trouble(Trouble::Other(None), Reported::default()),
        };
        assert!(
            came("?code=a%2Bb&state=s")
                == Arrival::Code {
                    code: "a+b".into(),
                    state: "s".into()
                }
        );
        for (query, why) in [
            ("", Trouble::Empty),
            ("?code=x", Trouble::Empty),
            ("?state=x", Trouble::Empty),
            ("?code=&state=x", Trouble::Empty),
            ("?error=access_denied&state=x", Trouble::Cancelled),
            (
                "?error=access_denied&error_description=AADSTS50105%3a+The+user",
                Trouble::Assignment,
            ),
            (
                "?error=access_denied&error_description=AADSTS65004:+declined",
                Trouble::Cancelled,
            ),
            (
                "?error=x&error_description=AADSTS65001:+no+consent&code=c&state=s",
                Trouble::Consent,
            ),
            (
                "?error=server_error&error_description=AADSTS90033:+x",
                Trouble::Other(Some(90033)),
            ),
            (
                "?error=<script>&error_description=AADSTS",
                Trouble::Other(None),
            ),
        ] {
            let said = matches!(came(query), Arrival::Trouble(w, _) if w == why);
            assert!(said, "{query}");
        }
        for (query, page) in [
            ("?check=/readiness", "/readiness"),
            ("?check=%2Fsettings%2Fmicrosoft", "/settings/microsoft"),
            ("?check=//evil.example", "/"),
            ("?check=https://evil.example", "/"),
            ("?check=/%2fevil.example", "/"),
        ] {
            assert!(
                came(query)
                    == Arrival::Check {
                        back: page.into(),
                        quiet: false
                    },
                "{query}"
            );
        }
        let long = "x".repeat(900);
        let told = match came(&format!("?error=e&error_description={long}&state=s")) {
            Arrival::Trouble(_, told) => told,
            _ => Reported::default(),
        };
        assert_eq!((told.state.as_str(), told.error.as_str()), ("s", "e"));
        assert_eq!(told.description.len(), 500);
        let told = said_no(
            "s",
            br#"{"error":"invalid_grant","error_description":"AADSTS70008"}"#,
        );
        assert_eq!(
            (told.error.as_str(), told.description.as_str()),
            ("invalid_grant", "AADSTS70008")
        );
        assert_eq!(said_no("s", b"<html>").error, "no_token");
        let shown = format!("{:?}", came("?code=hide-me&state=hide-me"));
        assert!(!shown.contains("hide-me"), "{shown}");
    }

    #[test]
    fn a_test_is_known_again_by_the_beginning_of_its_state() {
        let url = "https://login.microsoftonline.com/t/oauth2/v2.0/authorize?client_id=c&state=abcdefghijkl&nonce=n";
        assert_eq!(mark_of(url).as_deref(), Some("abcdefgh"));
        assert_eq!(mark("abcdefghijkl"), mark_of(url));
        assert_ne!(mark("abcdefgXijkl"), mark_of(url));
        for none in [
            "https://x.example/",
            "https://x.example/?state=short",
            "",
            "?state=",
        ] {
            assert_eq!(mark_of(none), None, "{none}");
        }
        assert_eq!(mark("1234567é"), None);
    }

    #[test]
    fn only_pages_of_this_vault() {
        for good in [
            "/",
            "/secrets/s-1?folder=erp%2Fprod",
            "/signin?manual=1",
            "/settings/microsoft",
        ] {
            assert!(own_page(good), "{good}");
        }
        for bad in [
            "",
            "secrets",
            "//evil.example",
            "/\\evil.example",
            "/\t/evil.example",
            "https://evil.example",
            "javascript:alert(1)",
            "/%2fevil.example",
            "/a/../b",
            "/api/v1/auth/logout",
            "/API/v1",
            "/a#b",
            &format!("/{}", "a".repeat(512)),
        ] {
            assert!(!own_page(bad), "{bad}");
        }
        assert_eq!(
            as_hash("/secrets/s-1", "?folder=a").as_deref(),
            Some("/#/secrets/s-1?folder=a")
        );
        for same in ["/", "/signin", "/signin/microsoft", "//evil.example"] {
            assert_eq!(as_hash(same, ""), None, "{same}");
        }
    }

    #[test]
    fn the_page_goes_by_itself_only_when_nothing_speaks_against_it() {
        let auto = |allowed, stopped, last_try, now| {
            Auto {
                allowed,
                stopped,
                last_try,
                now,
            }
            .goes()
        };
        let now = 10 * PAUSE_MS;
        assert!(auto(true, false, None, now));
        assert!(auto(true, false, Some(now - PAUSE_MS), now));
        assert!(!auto(true, false, Some(now - PAUSE_MS + 1), now));
        assert!(!auto(true, false, Some(now), now));
        assert!(!auto(true, false, Some(now + PAUSE_MS), now), "clock");
        assert!(!auto(false, false, None, now));
        assert!(!auto(true, true, None, now));
    }

    #[test]
    fn the_code_goes_to_one_tenant_only() {
        assert!(token_url_ok(&format!("{HOST}{TENANT}/oauth2/v2.0/token")));
        for bad in [
            "https://login.microsoftonline.com/common/oauth2/v2.0/token".to_owned(),
            format!("https://login.microsoftonline.com.evil.example/{TENANT}/oauth2/v2.0/token"),
            format!("http://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"),
            format!("{HOST}{TENANT}/oauth2/v2.0/token?x=1"),
            format!("{HOST}x/{TENANT}/oauth2/v2.0/token"),
            String::new(),
        ] {
            assert!(!token_url_ok(&bad), "{bad}");
        }
        assert!(guid_ok(TENANT) && guid_ok(&TENANT.replace('5', "a")));
        for bad in ["", "common", &TENANT[1..], &TENANT.replace('5', "g")] {
            assert!(!guid_ok(bad), "{bad}");
        }
        let xml = format!("<EntityDescriptor entityID='https://sts.windows.net/{TENANT}/'>");
        assert_eq!(tenant_of(&xml), Some(TENANT));
        assert_eq!(tenant_of("<EntityDescriptor entityID=\"urn:x\">"), None);
    }

    #[test]
    fn answers_of_the_token_address() {
        let good = br#"{"access_token":"other","id_token":"a.b.c","token_type":"Bearer"}"#;
        assert_eq!(
            id_token(200, good).map(|t| t.to_string()),
            Ok("a.b.c".into())
        );
        for (status, body, why) in [
            (200, r#"{"access_token":"x"}"#, Trouble::Other(None)),
            (200, r#"{"id_token":"abc"}"#, Trouble::Other(None)),
            (200, "<html>", Trouble::Other(None)),
            (502, "<html>", Trouble::Other(None)),
            (
                400,
                r#"{"error":"invalid_grant","error_codes":[65001]}"#,
                Trouble::Consent,
            ),
            (
                400,
                r#"{"error":"invalid_grant","error_codes":[50105]}"#,
                Trouble::Assignment,
            ),
            (
                400,
                r#"{"error":"invalid_grant","error_codes":[70008]}"#,
                Trouble::TooLate,
            ),
            (
                400,
                r#"{"error":"invalid_request","error_codes":[9002326]}"#,
                Trouble::Address,
            ),
            (
                401,
                r#"{"error":"invalid_client","error_codes":[7000218]}"#,
                Trouble::Address,
            ),
            (
                400,
                r#"{"error":"unauthorized_client","error_codes":[700016]}"#,
                Trouble::NoSuchApp,
            ),
            (
                400,
                r#"{"error":"invalid_request","error_codes":[90002]}"#,
                Trouble::NoSuchTenant,
            ),
            (
                400,
                r#"{"error":"x","error_codes":[12345]}"#,
                Trouble::Other(Some(12345)),
            ),
        ] {
            assert_eq!(
                id_token(status, body.as_bytes()).err(),
                Some(why),
                "{status} {body}"
            );
        }
    }

    #[test]
    fn the_list_of_keys_is_whole_or_not_used() {
        let key = |kid: &str, kty: &str, r#use: &str, n: &str| {
            format!(
                r#"{{"kid":"{kid}","kty":"{kty}","use":"{use}","n":"{n}","e":"AQAB","x5c":["y"]}}"#
            )
        };
        let list = |keys: &[String]| {
            let body = format!(r#"{{"keys":[{}]}}"#, keys.join(","));
            read_keys(body.as_bytes()).map(|k| k.len())
        };
        let good = key("a", "RSA", "sig", "n1");
        assert_eq!(list(std::slice::from_ref(&good)), Some(1));
        let others = [
            good.clone(),
            key("b", "EC", "sig", ""),
            key("c", "RSA", "enc", "n"),
        ];
        assert_eq!(list(&others), Some(1));
        assert_eq!(list(&[good.clone(), key("d", "RSA", "sig", "")]), None);
        assert_eq!(list(&[]), None);
        assert_eq!(list(&vec![good; MOST_KEYS + 1]), None);
        assert_eq!(read_keys(b"<html>").map(|k| k.len()), None);
        assert_eq!(read_keys(b"{}").map(|k| k.len()), None);
    }

    #[test]
    fn nothing_breaks_out_of_the_form() {
        let form = token_form("c", "https://v.example/signin/microsoft", "a&b=c", "v+w");
        assert_eq!(
            form.as_str(),
            "grant_type=authorization_code&scope=openid%20profile&client_id=c\
             &redirect_uri=https%3A%2F%2Fv.example%2Fsignin%2Fmicrosoft&code=a%26b%3Dc&code_verifier=v%2Bw"
        );
    }
}
