//! The look of the page. Everybody may read it, before the sign-in and while the vault is sealed.
use super::{Access, Route, SMALL};
use crate::dispatch::{Req, ok, word};
use crate::error::Fail;
use crate::limits::Pool;
use crate::state::App;
use crate::{brand, dispatch};
use axum::http::{HeaderName, header};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;
use sv_types::{BrandAsset, SystemRole};

const SETTERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Admin]);
const ACTION: &str = super::settings::CHANGE;
const SLOT: &str = "/api/v1/settings/brand/assets/{slot}";

pub static ROUTES: &[Route] = &[
    Route::get(
        "/api/v1/brand",
        Access::Open("the page needs its look before the sign-in"),
        |app, _| ok(&app.look.get().brand),
    )
    .pool(Pool::Open)
    .while_sealed()
    .in_setup(),
    Route::get(
        "/brand/{*file}",
        Access::Open("logo and fonts of the page before the sign-in"),
        file,
    )
    .pool(Pool::Open)
    .while_sealed()
    .in_setup(),
    Route::put("/api/v1/settings/brand", SETTERS, ACTION, |app, req| {
        ok(&brand::change(app, &req.ctx, req.json()?)?)
    })
    .json(SMALL),
    Route::delete("/api/v1/settings/brand", SETTERS, ACTION, |app, req| {
        ok(&brand::reset(app, &req.ctx)?)
    }),
    Route::put(SLOT, SETTERS, ACTION, |app, req| {
        let data = std::fs::read(req.file()?).map_err(dispatch::disk)?;
        ok(&brand::asset(app, &req.ctx, &slot(req)?, Some(data))?)
    })
    .upload(brand::MAX_FILE),
    Route::delete(SLOT, SETTERS, ACTION, |app, req| {
        ok(&brand::asset(app, &req.ctx, &slot(req)?, None)?)
    }),
];

fn slot(req: &Req) -> Result<BrandAsset, Fail> {
    word(req.param("slot").replace('-', "_")).map_err(|_| Fail::not_found())
}

/// The names carry no number of the content, but the page asks with "?v=revision".
fn file(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let look = app.look.get();
    let (data, kind) = look.file(req.param("file")).ok_or_else(Fail::not_found)?;
    let same = req.query("v") == Some(look.brand.revision.to_string());
    let cache = if same {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    const NOTHING_RUNS: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";
    let head: [(HeaderName, &str); 3] = [
        (header::CONTENT_TYPE, kind),
        (header::CACHE_CONTROL, cache),
        (header::CONTENT_SECURITY_POLICY, NOTHING_RUNS),
    ];
    Ok((head, data).into_response())
}
