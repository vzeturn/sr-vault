//! Steps that several cases share.
use crate::cdp::Out;
use crate::page::Page;

pub const MICROSOFT: &str = "https://login.microsoftonline.com/";
/// As in src/mock/auth.rs.
pub const TENANT: &str = "11111111-2222-4333-8444-555555555555";
/// Must never be read, kept or shown by the page.
pub const ACCESS_TOKEN: &str = "made-up-access-token";
pub const ID_TOKEN: &str = "made.up.token";

/// Microsoft as it should be: it knows the organisation, lists two keys and gives an ID token.
pub fn microsoft_answers(p: &mut Page) {
    p.reply(MICROSOFT, 200, r#"{"issuer":"made up"}"#);
    let key = |kid: &str| {
        format!(r#"{{"kid":"{kid}","kty":"RSA","use":"sig","n":"made-up","e":"AQAB"}}"#)
    };
    let keys = format!(
        r#"{{"keys":[{},{}]}}"#,
        key("made-up-key-2"),
        key("made-up-key-3")
    );
    p.reply(&format!("{MICROSOFT}{TENANT}/discovery/"), 200, &keys);
    let tokens = format!(r#"{{"id_token":"{ID_TOKEN}","access_token":"{ACCESS_TOKEN}"}}"#);
    p.reply(
        &format!("{MICROSOFT}{TENANT}/oauth2/v2.0/token"),
        200,
        &tokens,
    );
}

/// From the sign-in page with a domain account.
pub fn sign_in(p: &mut Page, code: &str, next: Option<&str>) -> Out {
    p.fill("user", "minh.anh")?;
    p.fill("pass", "mat khau dai")?;
    p.press("Tiếp tục")?;
    p.appears("#totp")?;
    p.code("totp", code)?;
    if let Some(next) = next {
        p.appears("#totp-next")?;
        p.fill("totp", "123456")?;
        p.code("totp-next", next)?;
    }
    if p.vanishes("#totp") {
        p.rest()
    } else {
        Err("the code did not let me in".into())
    }
}

/// Confirms the identity again, when the page asks for it.
pub fn step_up(p: &mut Page) -> Out {
    p.appears("#step-up-code")?;
    p.code("step-up-code", "123456")?;
    if p.vanishes("#step-up-code") {
        p.rest()
    } else {
        Err("the identity was not confirmed".into())
    }
}
