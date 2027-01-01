//! The evidence file of a period. The work is in [`crate::evidence`].
use super::{Access, Route, SMALL};
use crate::dispatch::Req;
use crate::error::Fail;
use crate::evidence::{self, Period, Words};
use crate::state::App;
use crate::temp::broken;
use crate::wipe::FileBody;
use axum::body::Body;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use std::sync::Arc;
use sv_types::{EvidenceRequest, SystemRole};

const READERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Auditor]);

pub static ROUTES: &[Route] = &[
    Route::post("/api/v1/evidence", READERS, "audit.evidence", make)
        .json(SMALL)
        .slow()
        .step_up(),
];

fn make(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let asked: EvidenceRequest = req.json()?;
    let period = Period {
        from: asked.from,
        to: asked.to,
    };
    period.check(app.now())?;
    let Some(_turn) = evidence::turn(app) else {
        return Err(Fail::conflict_because(
            "Another evidence file is being made. Try again in a moment.",
        ));
    };
    let words = Words::of(req.header("accept-language"));
    let made = evidence::make(app, &req.ctx, req.id(), period, words)?;
    let (size, file) = made.file.outgoing(req.place.clone()).map_err(broken)?;
    let headers = [
        (header::CONTENT_TYPE, "application/x-tar".to_string()),
        (header::CONTENT_LENGTH, size.to_string()),
        (
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", made.name),
        ),
    ];
    Ok((headers, Body::new(FileBody::new(file))).into_response())
}
