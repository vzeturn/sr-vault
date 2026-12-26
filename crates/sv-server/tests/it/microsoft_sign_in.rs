//! Attacks on the sign-in at Microsoft, and what happens when it does not work (docs/tests/sv-server.md, Microsoft).
use crate::entra::*;
use crate::microsoft::{ANN, Office};
use crate::people::{DIRECTORY_PASSWORD, Person, cookie};
use crate::samples::{Disk, on_disk};
use crate::support::{Client, OWNER, PASSWORD, Reply, Server};
use serde_json::{Value, json};
use sv_types::Outcome;

const ME: &str = "/api/v1/auth/me";

/// Status and body of an answer, without the number of the request.
fn look(r: &Reply) -> (u16, Value) {
    let mut body = r.json();
    body["request_id"].take();
    (r.status.as_u16(), body)
}
fn opened(r: &Reply) -> bool {
    r.header("set-cookie").contains("__Host-sv=")
}

/// MS16 to MS18: from outside every wrong token looks the same. The audit knows the reason.
#[tokio::test(flavor = "multi_thread")]
async fn wrong_tokens_open_nothing_and_look_the_same() {
    let o = Office::open().await;
    o.ann().await;
    let now = o.s.now() / 1000;
    let other = "bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let foreign = format!("https://login.microsoftonline.com/{other}/v2.0");
    let changes: Vec<(&str, Value)> = vec![
        ("tid", json!(other)),
        ("iss", json!(foreign)),
        ("iss", json!("https://evil.example/v2.0")),
        ("aud", json!(other)),
        ("aud", json!([CLIENT, other])),
        ("nonce", json!("another nonce")),
        ("nonce", Value::Null),
        ("exp", json!(now - 200)),
        ("exp", Value::Null),
        ("nbf", json!(now + 600)),
        ("iat", json!(now + 600)),
        ("oid", json!("")),
        ("oid", json!("not a guid")),
        ("ver", json!("1.0")),
    ];
    let mut seen = Vec::new();
    for (claim, value) in changes {
        let round = o.leave().await;
        let mut claims = round.claims(ANN, o.s.now());
        claims[claim] = value;
        seen.push((claim, o.finish(&round, &o.entra.token(&claims)).await));
    }
    // Without a signature, with the public key as password, cut, changed after it was signed, and signed by a key of the
    // attacker under the name of the good one.
    let forged = Entra::new(&o.entra.kid);
    for how in 0..6 {
        let round = o.leave().await;
        let claims = round.claims(ANN, o.s.now());
        let good = o.entra.token(&claims);
        let (body, signature) = good.rsplit_once('.').unwrap();
        let token = match how {
            0 => o.entra.token_with("none", &claims),
            1 => o.entra.token_with("HS256", &claims),
            2 => body.to_owned(),
            3 => {
                let more = forged.token(&round.claims("admin", o.s.now()));
                format!("{}.{signature}", more.rsplit_once('.').unwrap().0)
            }
            4 => forged.token(&claims),
            _ => String::new(),
        };
        seen.push(("signature", o.finish(&round, &token).await));
    }
    let first = look(&seen[0].1);
    assert_eq!(
        (first.0, &first.1["code"]),
        (401, &json!("sign_in_refused"))
    );
    for (what, r) in &seen {
        assert_eq!(look(r), first, "{what}");
        assert!(!opened(r), "{what}");
    }
    let refused = o.s.audit("auth.microsoft");
    let refused = refused.iter().filter(|r| r.outcome == Outcome::Denied);
    let mut why: Vec<_> = refused.map(|r| r.details["why"].to_string()).collect();
    assert_eq!(why.len(), seen.len());
    why.sort();
    why.dedup();
    assert!(why.len() > 5, "{why:?}");
}

/// MS17: an answer counts once, and only in the browser that asked.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_counts_once_and_in_its_own_browser() {
    let o = Office::open().await;
    o.ann().await;
    let c = o.s.client();
    let (mine, theirs) = (o.leave().await, o.leave().await);
    let token = o.token(&mine, ANN);
    let body = json!({ "state": mine.state, "id_token": token });
    let verifier = json!({ "state": mine.state });
    // The attacker sends the victim the end of a sign-in of their own, or has the state and no cookie.
    for browser in [
        c.clone(),
        theirs.on(&c),
        with_cookie(&c, "__Host-sv-oidc=x"),
    ] {
        let r = browser.post(REDEEM, &verifier).await;
        r.fails(401, "sign_in_refused");
        let r = browser.post(FINISH, &body).await;
        assert!(!opened(&r));
        r.fails(401, "sign_in_refused");
    }
    // A stranger could not use the request up either.
    let r = o.finish(&mine, &token).await.is(200);
    assert!(opened(&r));
    // Again, the same browser.
    let r = o.finish(&mine, &token).await;
    assert!(!opened(&r));
    r.fails(401, "sign_in_refused");
    let r = mine.on(&c).post(REDEEM, &verifier).await;
    r.fails(401, "sign_in_refused");
    // The token of one request does not fit another.
    let r = o.finish(&theirs, &token).await;
    r.fails(401, "sign_in_refused");
    for state in ["", "x", "../../etc", &"x".repeat(500)] {
        let body = json!({ "state": state, "id_token": token });
        let r = mine.on(&c).post(FINISH, &body).await;
        r.fails(401, "sign_in_refused");
    }
    // Too late.
    let late = o.leave().await;
    o.s.clock.advance(3_600_000);
    let r = o.finish(&late, &o.token(&late, ANN)).await;
    r.fails(401, "sign_in_refused");
    // Two at once: one of them.
    let round = o.leave().await;
    let token = o.token(&round, ANN);
    let (a, b) = tokio::join!(o.finish(&round, &token), o.finish(&round, &token));
    assert!(opened(&a) != opened(&b));
}

/// MS22, MS23 and MS24: where the browser is sent, what it carries, and what the server gives out.
#[tokio::test(flavor = "multi_thread")]
async fn the_browser_goes_to_microsoft_and_back_to_a_page_of_the_vault() {
    let o = Office::open().await;
    o.ann().await;
    let r = o.s.client().get(START).await.is(303);
    let to = r.header("location");
    let authorize = format!("https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/authorize?");
    assert!(to.starts_with(&authorize), "{to}");
    let query = to.split_once('?').unwrap().1;
    let part = |name: &str| crate::idp::part(query, name);
    assert_eq!(
        (part("client_id"), part("response_type")),
        (CLIENT.into(), "code".into())
    );
    assert_eq!(part("code_challenge_method"), "S256");
    assert_eq!(part("redirect_uri"), "https://localhost/signin/microsoft");
    assert!(!to.contains("client_secret"));
    let set = r.header("set-cookie").to_owned();
    assert!(set.starts_with("__Host-sv-oidc="));
    let attributes: Vec<_> = set.split("; ").skip(1).collect();
    for wanted in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(attributes.contains(&wanted), "{set}");
    }
    assert!(!set.contains("Domain"));
    // The state and the verifier never travel to a page or a log of somebody else.
    assert_eq!(r.header("referrer-policy"), "no-referrer");
    assert!(r.header("cache-control").contains("no-store"));
    let round = Round::of(to, &r);
    let body = json!({ "state": round.state });
    let got = round.on(&o.s.client()).post(REDEEM, &body).await.is(200);
    assert!(got.header("cache-control").contains("no-store"));
    let got = got.json();
    let token_url = format!("https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token");
    assert_eq!(got["token_url"], token_url);
    let verifier = got["code_verifier"].as_str().unwrap();
    let challenge = sv_auth::crypto::sha256(verifier.as_bytes());
    use base64::Engine as _;
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge);
    assert_eq!(challenge, part("code_challenge"));

    for (asked, page) in [
        ("?return=%2Fsecrets", "/secrets"),
        ("?return=https%3A%2F%2Fevil.example%2F", "/"),
        ("?return=%2F%2Fevil.example", "/"),
        ("?return=%2F%5Cevil.example", "/"),
        ("?return=javascript%3Aalert(1)", "/"),
        ("", "/"),
    ] {
        let round = leave(&o.s.client(), asked).await;
        let r = o.finish(&round, &o.token(&round, ANN)).await.is(200);
        assert_eq!(r.json()["return_to"], page, "{asked}");
    }
    let ask = leave(&o.s.client(), "?account=ask").await;
    assert!(ask.url.contains("prompt=select_account"));
}

/// MS21: the answers of Microsoft that say no.
#[tokio::test(flavor = "multi_thread")]
async fn the_errors_of_microsoft_are_explained() {
    let o = Office::open().await;
    let mut seen = Vec::new();
    for (error, text, hint) in [
        ("access_denied", "", "cancelled"),
        ("invalid_grant", "AADSTS65001: no consent", "consent"),
        ("invalid_grant", "AADSTS50105: not assigned", "not assigned"),
        ("invalid_request", "AADSTS50011: address", "Single-page"),
        (
            "unauthorized_client",
            "AADSTS700016: no app",
            "tenant id and the client id",
        ),
        ("<script>", "<b>planted text of a stranger</b>", "Try again"),
    ] {
        let round = o.leave().await;
        let body = json!({ "state": round.state, "error": error, "error_description": text });
        // Only the browser that asked learns more than "refused".
        let r = o.s.client().post(FINISH, &body).await;
        r.fails(401, "sign_in_refused");
        let r = round.on(&o.s.client()).post(FINISH, &body).await.is(403);
        let message = r.json()["message"].as_str().unwrap().to_owned();
        assert!(message.contains(hint), "{message}");
        assert!(!r.text().contains("planted") && !r.text().contains("AADSTS"));
        seen.push(r.code());
        // The request is used up.
        let r = o.finish(&round, &o.token(&round, ANN)).await;
        r.fails(401, "sign_in_refused");
    }
    seen.dedup();
    assert_eq!(seen.len(), 6, "{seen:?}");
    let records = format!("{:?}", o.s.audit("auth.microsoft"));
    assert!(!records.contains("planted text"));
}

/// MS18 and MS20: Microsoft changed its key and nobody has accepted the new one. The other two ways work on.
#[tokio::test(flavor = "multi_thread")]
async fn when_microsoft_is_broken_the_other_ways_work() {
    let o = Office::open().await;
    let there = o.ann().await;
    let new = Entra::new("key-2");
    let come = async |key: &Entra| {
        let round = o.leave().await;
        o.finish(&round, &key.token(&round.claims(ANN, o.s.now())))
            .await
    };
    let r = come(&new).await;
    assert!(!opened(&r));
    assert!(r.text().contains("has not accepted yet"));
    r.fails(403, "oidc_key_unknown");
    let alert = o.s.audit("auth.signing_key_unknown");
    assert_eq!(alert.len(), 1);
    assert_eq!(alert[0].details["kid"], "key-2");
    // The accepted key is taken away: what rests on it is over at once.
    let key = o.entra.of(&o.owner.get(KEYS).await);
    o.owner.step_up(&o.s).await;
    let body = json!({ "fingerprint": key["fingerprint"], "accept": false,
        "code": o.owner.code(&o.s) });
    let r = o.owner.post(&format!("{KEYS}/key-1"), &body).await.is(200);
    assert_eq!(o.entra.of(&r)["state"], "removed");
    there.get(ME).await.fails(401, "unauthenticated");
    let r = come(&o.entra).await;
    assert!(!opened(&r) && r.status.as_u16() >= 400);
    // The emergency account and the accounts of the directory.
    let r = o.s.sign_in("local", OWNER, PASSWORD, &o.owner).await;
    assert!(opened(&r.is(200)));
    let r =
        o.s.sign_in("ldap", "admin", DIRECTORY_PASSWORD, &o.admin)
            .await;
    assert!(opened(&r.is(200)));
    // The switch off works from there.
    let r = o.s.sign_in("local", OWNER, PASSWORD, &o.owner).await;
    let owner = Person::from(&o.s.client(), &r, o.owner.totp.clone());
    owner.step_up(&o.s).await;
    owner.put(SETTINGS, &settings(false)).await.is(200);
    // Switched off, the way back looks at no token, and says so before it reads the body.
    let long = json!("x".repeat(40_000));
    let c = o.s.client();
    let r = c.post("/api/v1/auth/microsoft/finish", &long).await;
    r.fails(404, "not_configured");
}

/// MS25: strangers can go to Microsoft as often as they like. It must not fill the disk, and works on a full one.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_writes_nothing_to_the_disk() {
    let disk = Disk::default();
    let s = on_disk(&disk).await;
    s.owner().await;
    switched_on(&s);
    disk.fail();
    let round = leave(&s.client(), "").await;
    let body = json!({ "state": round.state });
    // Here the record is missing, so nothing leaves.
    let r = round.on(&s.client()).post(REDEEM, &body).await;
    assert!(r.status.is_server_error() && !r.text().contains("verifier"));
}

/// MS29 and MS30: the ticket between Microsoft and the directory.
#[tokio::test(flavor = "multi_thread")]
async fn the_ticket_of_a_link_is_for_one_browser_and_opens_nothing_alone() {
    let o = Office::open().await;
    let ann = o.s.person(ANN).await;
    let first = o.come(ANN).await.is(200);
    let ticket = first.json()["link_ticket"].clone();
    let c = o.s.client();
    let mine = c.with("cookie", &cookie(&first));
    let ask = |ticket: &Value, name: &str, password: &str| json!({ "ticket": ticket, "username": name, "password": password });
    let good = ask(&ticket, ANN, DIRECTORY_PASSWORD);
    // Not without the cookie of the browser, not as the ticket of a password.
    let r = c.post(LINK, &good).await;
    assert!(r.status.as_u16() == 401 && !opened(&r));
    let body = json!({ "ticket": ticket, "code": ann.code(&o.s) });
    let r = mine.post(TOTP, &body).await;
    assert!(r.status.as_u16() == 401 && !opened(&r));
    // Wrong password, unknown name, emergency account: one answer.
    let first = o.come(ANN).await.is(200);
    let mine = c.with("cookie", &cookie(&first));
    let ticket = first.json()["link_ticket"].clone();
    let mut seen = Vec::new();
    for (name, password) in [
        (ANN, "wrong password"),
        ("no-such", DIRECTORY_PASSWORD),
        (OWNER, PASSWORD),
    ] {
        let r = mine.post(LINK, &ask(&ticket, name, password)).await;
        assert!(!opened(&r));
        seen.push(look(&r));
    }
    assert_eq!(seen[0].0, 401);
    assert!(seen.iter().all(|r| *r == seen[0]), "{seen:?}");
    // The typed names are not in the audit: people type passwords there.
    let records = format!("{:?}", o.s.audit("auth.microsoft_link"));
    assert!(!records.contains("no-such") && !records.contains(OWNER));
    // Right, and then a wrong code: nothing is linked.
    let (c, second) = o.ask_link(ANN, ANN).await;
    let body = json!({ "ticket": second["ticket"], "code": "000000" });
    let r = c.post(TOTP, &body).await;
    assert!(!opened(&r));
    r.fails(401, "bad_code");
    let r = o.come(ANN).await.is(200).json();
    assert!(r["me"].is_null() && r["link_ticket"].is_string());
}

/// MS35 and MS36: only one page may talk to Microsoft. It opens while the vault is sealed, too.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_page_of_microsoft_may_talk_to_microsoft() {
    const PAGE: &str = "/signin/microsoft";
    let o = Office::open().await;
    let c = o.s.client();
    let open = |r: &Reply| {
        r.header("content-security-policy")
            .contains("microsoftonline")
    };
    let page = c.get(&format!("{PAGE}?code=x&state=y")).await.is(200);
    let policy = page.header("content-security-policy");
    assert!(policy.contains("connect-src 'self' https://login.microsoftonline.com;"));
    assert_eq!(policy.matches("https:").count(), 1);
    let home = c.get("/").await.is(200);
    assert_eq!(page.body, home.body);
    let rest = policy.replace(" https://login.microsoftonline.com", "");
    assert_eq!(rest, home.header("content-security-policy"));
    for other in [
        "/",
        "/signin",
        "/signin/",
        "/signin/microsoft/",
        "/signin/microsoft/x",
        "/signin/Microsoft",
        "/signin//microsoft",
        "/signin/microsoft%2F",
        "/settings",
        "/settings/microsoft",
        "/index.html",
        "/?/signin/microsoft",
        "/api/v1/health",
        "/api/v1/nothing",
        SETTINGS,
        START,
    ] {
        assert!(!open(&o.owner.get(other).await), "{other}");
    }
    assert!(!open(&c.post(PAGE, &json!({})).await));
    let apps = o.s.running.address_client_cert.unwrap();
    let apps = Client::new(apps, &o.s.app().tls.ca_pem().unwrap(), None);
    let r = apps.get(PAGE).await;
    assert!(r.status.as_u16() == 404 && !open(&r));
    o.owner.step_up(&o.s).await;
    o.owner.post("/api/v1/seal", &json!({})).await.is(200);
    assert!(open(&c.get(PAGE).await.is(200)));
}

/// MS40: a request that was open when the vault was sealed is gone.
#[tokio::test(flavor = "multi_thread")]
async fn sealing_ends_what_was_begun() {
    let s = Server::with_directory().await;
    let code = s.setup_code();
    let shares = s.set_up().await;
    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    switched_on(&s);
    let entra = Entra::new("key-1");
    entra.accept(&s, &owner).await;
    let round = leave(&s.client(), "").await;
    let token = entra.token(&round.claims(ANN, s.now()));
    owner.step_up(&s).await;
    owner.post("/api/v1/seal", &json!({})).await.is(200);
    let body = json!({ "state": round.state, "id_token": token });
    let c = round.on(&s.client());
    c.post(FINISH, &body).await.fails(503, "sealed");
    s.shares("/api/v1/unseal", &shares[..3]).await;
    c.post(FINISH, &body).await.fails(401, "sign_in_refused");
    // The key and the settings are still there.
    let round = leave(&s.client(), "").await;
    let token = entra.token(&round.claims(ANN, s.now()));
    let body = json!({ "state": round.state, "id_token": token });
    let r = round.on(&s.client()).post(FINISH, &body).await.is(200);
    assert!(r.json()["link_ticket"].is_string());
}
