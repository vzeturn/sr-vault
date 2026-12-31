//! Addresses that the interface reads itself (docs/tests/sv-server.md, MS35 to MS38).
use crate::support::{Client, Server};
use hyper::Method;

const PAGES: [&str; 4] = [
    "/signin",
    "/signin?manual=1",
    "/signin/",
    "/secrets/s-1?folder=erp",
];

#[tokio::test]
async fn an_address_of_the_interface_is_the_page_also_while_sealed() {
    let s = Server::start().await;
    let c = s.client();
    let start = c.get("/").await.is(200);
    for path in PAGES {
        let r = c.get(path).await.is(200);
        assert!(r.header("content-type").starts_with("text/html"), "{path}");
        assert_eq!(r.text(), start.text(), "{path}");
        let rule = r.header("content-security-policy");
        assert_eq!(rule, start.header("content-security-policy"), "{path}");
        assert!(!rule.contains("microsoft"), "{path}");
    }
    let r = c.get("/signin/microsoft").await.is(200);
    assert!(
        r.header("content-security-policy")
            .contains("https://login.microsoftonline.com")
    );
}

#[tokio::test]
async fn nothing_else_answers_with_the_page() {
    let s = Server::start().await;
    let c = s.client();
    for path in [
        "/api",
        "/api/v1/none",
        "/API/v1/none",
        "/missing.js",
        "/signin/a.b",
        "//signin",
        "/secrets//s-1",
        "/secrets/%2e%2e/x",
        "/.well-known/none",
    ] {
        c.get(path).await.fails(404, "not_found");
    }
    let r = c.send(Method::POST, "/signin", "").await;
    assert_eq!(r.code(), "not_found");

    let app = s.app();
    let ca = app.tls.ca_pem().unwrap();
    let applications = Client::new(s.applications(), &ca, None);
    for path in PAGES.iter().chain(&["/", "/signin/microsoft"]) {
        applications.get(path).await.fails(404, "not_found");
    }
}
