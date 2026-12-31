//! The certificate of this server. The private key goes in and never comes out: not in an answer, not in the audit.
use super::{Access, NORMAL, Route, SMALL};
use crate::certificate::{self, Import};
use crate::dispatch::{Req, disk, ok};
use crate::error::Fail;
use crate::settings;
use crate::state::App;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use std::sync::Arc;
use sv_core::AuditEvent;
use sv_types::{AcmeInput, CsrAnswer, CsrRequest, Outcome, SamlSettings, SystemRole};

const READERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Admin, SystemRole::Auditor]);
const SETTERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Admin]);
/// The address also decides where the answers of an identity provider go.
const OWNER: Access = Access::Roles(&[SystemRole::Owner]);
const IMPORT: &str = "tls.import";
const ADDRESS: &str = "tls.address";
const ACME: &str = "tls.acme";

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/tls", READERS, |app, _| ok(&app.tls.info()?)),
    Route::get(
        "/api/v1/tls/ca",
        Access::Person("everybody installs the certificate of the internal CA; it is public"),
        ca,
    ),
    Route::get("/api/v1/tls/address", READERS, |app, _| {
        ok(&app.tls.address.get())
    }),
    Route::put("/api/v1/tls/address", OWNER, ADDRESS, address)
        .json(SMALL)
        .step_up(),
    Route::get("/api/v1/tls/acme", READERS, |app, _| {
        ok(&crate::acme::state(app))
    }),
    Route::put("/api/v1/tls/acme", OWNER, ACME, acme)
        .json(NORMAL)
        .step_up(),
    Route::delete("/api/v1/tls/acme", OWNER, ACME, no_acme).step_up(),
    Route::post("/api/v1/tls/csr", SETTERS, "tls.csr", csr)
        .json(SMALL)
        .step_up(),
    Route::post("/api/v1/tls/import", SETTERS, IMPORT, import)
        .json(NORMAL)
        .step_up(),
];

fn ca(app: &Arc<App>, _: &Req) -> Result<Response, Fail> {
    let head = [
        (header::CONTENT_TYPE, "application/x-pem-file"),
        (
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"sr-vault-ca.pem\"",
        ),
    ];
    Ok((head, app.tls.ca_pem().map_err(disk)?).into_response())
}

fn csr(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: CsrRequest = req.json()?;
    let (csr_pem, key) = certificate::request(&input)?;
    let event = AuditEvent::new("tls.csr", Outcome::Success).detail("names", input.names.len());
    app.vault.record(&req.ctx, event)?;
    app.tls.keep_request_key(&key).map_err(disk)?;
    ok(&CsrAnswer { csr_pem })
}

/// Where people come back to from Microsoft or a SAML provider at this moment.
fn sign_in_addresses(app: &App) -> Result<Vec<String>, Fail> {
    let saml: Option<SamlSettings> = settings::readable(&app.vault, settings::SAML)?;
    let microsoft = crate::microsoft::load(app)?;
    let saml = saml.filter(|s| s.enabled).map(|s| s.acs_url);
    let microsoft = microsoft.enabled.then_some(microsoft.redirect_uri);
    Ok(saml.into_iter().chain(microsoft).collect())
}

fn address(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let new = crate::address::check(&req.json()?)?;
    let _one = app.changes();
    let new = crate::address::keeping(new, &sign_in_addresses(app)?, &app.tls.info()?.names)?;
    let (url, names) = (new.url.clone(), new.names.join(", "));
    let event = |outcome| {
        AuditEvent::new(ADDRESS, outcome)
            .detail("address", url.as_str())
            .detail("names", names.as_str())
    };
    let mut recorded = false;
    let done = app.tls.set_address(new, &app.config, || {
        app.vault.record(&req.ctx, event(Outcome::Success))?;
        recorded = true;
        Ok(())
    });
    if done.is_err() && recorded {
        app.vault.record(&req.ctx, event(Outcome::Failure))?;
    }
    let info = done?;
    // A certificate by ACME for the new names is ordered now.
    app.acme.wake.notify_one();
    ok(&info)
}

fn acme(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input: AcmeInput = req.json()?;
    ok(&crate::acme::save(app, &req.ctx, &input)?)
}

fn no_acme(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    ok(&crate::acme::turn_off(app, &req.ctx)?)
}

fn import(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let input = Import(req.json()?);
    let event = |outcome| AuditEvent::new(IMPORT, outcome);
    let done = crate::acme::replaced(app, &req.ctx, || {
        let mut recorded = false;
        let done = app.tls.import(&input.0, |info| {
            let e = event(Outcome::Success)
                .detail("fingerprint_sha256", info.fingerprint_sha256.as_str())
                .detail("not_after", info.not_after);
            app.vault.record(&req.ctx, e)?;
            recorded = true;
            Ok(())
        });
        if done.is_err() && recorded {
            // The record says that it was exchanged, and it was not.
            app.vault.record(&req.ctx, event(Outcome::Failure))?;
        }
        done
    });
    ok(&done?)
}
