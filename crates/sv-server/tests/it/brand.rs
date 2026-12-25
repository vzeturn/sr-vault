//! The look of the page and the dashboard (docs/tests/sv-server.md, N and D).
use crate::samples::{LOGO, LOGO_PATH, World, brand, input};
use crate::support::Server;
use serde_json::{Value, json};
use sv_types::{Brand, Capability, Dashboard, Severity};

const SET: &str = "/api/v1/settings/brand";

async fn shown(s: &Server) -> Brand {
    s.client().get("/api/v1/brand").await.is(200).to()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_look_is_there_before_the_unseal_and_after_a_restart() {
    let w = World::new().await;
    assert_eq!(shown(&w.s).await, Brand::default());
    let first: Brand = w.owner.put(SET, &brand("#112233")).await.is(200).to();
    let second: Brand = w.admin.upload(LOGO_PATH, LOGO).await.is(200).to();
    assert!(second.revision > first.revision && second.has_logo_light && !second.has_logo_dark);
    w.owner.post("/api/v1/seal", &json!({})).await.is(200);
    assert_eq!(shown(&w.s).await, second);
    let file = w.s.client().get("/brand/logo-light.svg?v=2").await.is(200);
    assert_eq!(file.text(), LOGO);
    assert_eq!(file.header("content-type"), "image/svg+xml");
    assert_eq!(file.header("x-content-type-options"), "nosniff");
    let policy = file.header("content-security-policy");
    assert!(policy.starts_with("default-src 'none'") && policy.ends_with("sandbox"));
    assert!(file.header("cache-control").contains("immutable"));
    let other = w.s.client().get("/brand/logo-light.svg").await.is(200);
    assert_eq!(other.header("cache-control"), "no-cache");
    for no in [
        "logo-dark.svg",
        "../brand.json",
        "%2e%2e/brand.json",
        "brand.json",
        "fonts/",
    ] {
        assert!(
            w.s.client().get(&format!("/brand/{no}")).await.status == 404,
            "{no}"
        );
    }
    // Another process with the same folder reads the copy.
    let copy = w.s.dir.path().join("data/brand.json");
    let next = Server::with(|c| {
        sv_server::tls::private_dir(&c.data_dir).unwrap();
        std::fs::copy(&copy, c.data_dir.join("brand.json")).unwrap();
    })
    .await;
    assert_eq!(shown(&next).await, second);
    // Whoever can change files of the server gets no script into the page.
    let evil = std::fs::read_to_string(&copy).unwrap();
    let mut evil: Value = serde_json::from_str(&evil).unwrap();
    // <svg onload="x"/>
    evil["files"]["logo-light.svg"] = json!("PHN2ZyBvbmxvYWQ9IngiLz4=");
    let next = Server::with(|c| {
        sv_server::tls::private_dir(&c.data_dir).unwrap();
        std::fs::write(c.data_dir.join("brand.json"), evil.to_string()).unwrap();
    })
    .await;
    assert_eq!(shown(&next).await, Brand::default());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_look_is_refused_and_the_old_one_stays() {
    let w = World::new().await;
    let before: Brand = w.owner.upload(LOGO_PATH, LOGO).await.is(200).to();
    let o = &w.owner;
    for bad in [
        "<svg onload='x()'/>".to_owned(),
        "<svg><script>1</script></svg>".to_owned(),
        "not a picture".to_owned(),
        String::new(),
    ] {
        o.upload(LOGO_PATH, bad).await.fails(400, "invalid");
    }
    let big = format!("<svg>{}</svg>", " ".repeat(1_000_001));
    o.upload(LOGO_PATH, big).await.fails(413, "too_large");
    let slot = |n: &str| format!("{SET}/assets/{n}");
    o.upload(&slot("font-body"), "OTTO")
        .await
        .fails(400, "invalid");
    o.upload(&slot("something"), LOGO)
        .await
        .fails(404, "not_found");
    for bad in ["red", "#12345", "#11223g", "#112233;x"] {
        o.put(SET, &brand(bad)).await.fails(400, "invalid");
    }
    let mut nameless = brand("#112233");
    nameless["product_name"] = json!("  ");
    o.put(SET, &nameless).await.fails(400, "invalid");
    assert_eq!(shown(&w.s).await, before);
    let font: Brand = o
        .upload(&slot("font-body"), "wOF2 made up")
        .await
        .is(200)
        .to();
    assert!(font.fonts.body && font.has_logo_light);
    let none: Brand = o.delete(LOGO_PATH).await.is(200).to();
    assert!(!none.has_logo_light && none.fonts.body);
    let reset: Brand = o.delete(SET).await.is(200).to();
    assert!(reset.revision > none.revision && !reset.fonts.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_dashboard_counts_and_says_what_it_does_not_know() {
    const DASHBOARD: &str = "/api/v1/dashboard";
    let w = World::new().await;
    let d = |p: &crate::people::Person| {
        let p = p.clone();
        async move { p.get(DASHBOARD).await.is(200).to::<Dashboard>() }
    };
    let first = d(&w.owner).await;
    // erp/db is there, erp/old is deleted.
    assert_eq!((first.secrets, first.machines), (1, Some(1)));
    assert_eq!((first.approvals_waiting, first.reveals_24h), (1, Some(0)));
    assert_eq!((first.rotations_due, first.rotations_failed), (None, None));
    assert_eq!(first.recent.len(), 10);
    let codes =
        |d: &Dashboard| -> Vec<String> { d.warnings.iter().map(|w| w.code.clone()).collect() };
    assert!(!codes(&first).contains(&"sign_in_alert".to_owned()));

    let mut ends = input("erp/ends");
    ends["expires_at"] = json!(w.s.now() + 3 * 86_400_000);
    w.owner.post("/api/v1/secrets", &ends).await.is(200);
    w.owner
        .post("/api/v1/secrets", &input("crm/hidden"))
        .await
        .is(200);
    let path = format!("/api/v1/secrets/{}/reveal", w.secret);
    let ask = json!({ "fields": [], "reason": null, "version": null });
    w.bob.post(&path, &ask).await.is(200);
    w.auditor.post(&path, &ask).await;
    let second = d(&w.owner).await;
    assert_eq!((second.secrets, second.expiring), (3, 1));
    assert_eq!(second.reveals_24h, Some(1));
    assert!(second.denied_24h > first.denied_24h);
    // An administrator gets numbers, but no audit record.
    let admin = d(&w.admin).await;
    assert_eq!((admin.secrets, admin.recent.len()), (3, 0));
    // Bob has no role: what he may list, and nothing about the rest.
    let bob = d(&w.bob).await;
    assert_eq!(
        (bob.secrets, bob.expiring, bob.approvals_waiting),
        (2, 1, 1)
    );
    assert_eq!(
        (bob.machines, bob.reveals_24h, bob.denied_24h),
        (None, None, None)
    );
    assert!(bob.warnings.is_empty() && bob.recent.is_empty());
    // A day later the numbers of the day are gone.
    w.s.clock.advance(25 * 3_600_000);
    let p = w.s.person("later").await;
    w.s.give(&p, "erp", &[Capability::List]);
    w.s.give_role(&p, sv_types::SystemRole::Operator);
    assert_eq!(d(&p).await.reveals_24h, Some(0));
}

#[tokio::test(flavor = "multi_thread")]
async fn warnings_come_with_their_cause_and_go_with_it() {
    let w = World::new().await;
    let codes = || {
        let p = w.operator.clone();
        async move {
            let d: Dashboard = p.get("/api/v1/dashboard").await.is(200).to();
            d.warnings
                .into_iter()
                .map(|w| (w.code, w.severity))
                .collect::<Vec<_>>()
        }
    };
    let there = |all: &[(String, Severity)], code: &str| {
        all.iter().find(|(c, _)| c == code).map(|(_, s)| *s)
    };
    let quiet = codes().await;
    for code in [
        "tls_expiring",
        "clock_drift",
        "chain_broken",
        "sign_in_alert",
        "shares_unconfirmed",
    ] {
        assert_eq!(there(&quiet, code), None, "{code}");
    }
    let event = |a: &str| {
        let e = sv_core::AuditEvent::new(a, sv_types::Outcome::Success);
        w.s.app()
            .vault
            .record(&sv_core::Context::system("test"), e)
            .unwrap();
    };
    event("auth.wrong_passwords");
    assert_eq!(
        there(&codes().await, "sign_in_alert"),
        Some(Severity::Warning)
    );
    // The clock of the machine jumps back.
    w.s.clock.advance(-120_000);
    assert_eq!(
        there(&codes().await, "clock_drift"),
        Some(Severity::Warning)
    );
    w.s.clock.advance(180_000);
    assert_eq!(there(&codes().await, "clock_drift"), None);
}
