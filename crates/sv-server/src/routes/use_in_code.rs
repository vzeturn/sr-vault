//! "Use in code": the code with which an application reads one secret. It is made from the metadata only, so this
//! never opens a value. Who gets it is who may see the secret's metadata, decided and recorded in `sv-core`.
use super::{Access, Route};
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::state::App;
use axum::http::StatusCode;
use axum::response::Response;
use std::sync::Arc;
use sv_core::SecretRef;
use sv_samples::{Engine, Impossible, Lang, Request, Way};
use sv_types::SecretSample;

pub static ROUTES: &[Route] = &[Route::get(
    "/api/v1/secrets/{id}/sample",
    Access::Person("sv-core checks the grants of the person"),
    sample,
)];

/// `?lang=&way=`, and `engine=` and `rotating=true` for a secret that does not say it itself. A word that is not
/// known is refused: nothing is guessed.
fn sample(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let lang = req.query("lang").and_then(|v| Lang::from_key(&v));
    let way = req.query("way").and_then(|v| Way::from_key(&v));
    let (lang, way) = lang.zip(way).ok_or_else(Fail::invalid)?;
    let asked = req
        .query("engine")
        .map(|v| Engine::from_key(&v).ok_or_else(Fail::invalid))
        .transpose()?;
    let id = SecretRef::Id(req.param("id").to_owned());
    let meta = app.vault.get_secret(&req.ctx, &id)?.meta;
    if meta.deleted_at.is_some() {
        return Err(Fail::not_found());
    }
    let rotation = meta.rotation.as_ref();
    // What rotates the account says which database it is.
    let engine = rotation.and_then(|r| Engine::of(r.driver)).or(asked);
    let fields: Vec<&str> = meta.fields.iter().map(String::as_str).collect();
    // Never as the request names it: a wrong name would send the credentials of the application to somebody else.
    let origin = app.tls.address.origin(&app.config);
    let made = sv_samples::sample(&Request {
        lang,
        way,
        kind: meta.kind,
        engine,
        origin: &origin,
        name: &meta.name,
        fields: &fields,
        rotating: rotation.is_some() || req.query("rotating").is_some_and(|v| v == "true"),
    })
    .map_err(refused)?;
    ok(&SecretSample {
        file: made.file,
        code: made.code,
        install: made.install,
        notes: made.notes.iter().map(|n| n.key().to_owned()).collect(),
    })
}

/// The code of the refusal is the key of the reason, for the sentence on the page. It holds no name of the secret.
fn refused(why: Impossible) -> Fail {
    let message = "No code can be written for this secret.";
    Fail::new(StatusCode::CONFLICT, why.key(), message)
}
