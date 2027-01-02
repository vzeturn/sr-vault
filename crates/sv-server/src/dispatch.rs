//! What happens to every request: [`entry`] gives it an id and an address and writes the headers of the answer;
//! `run` does the checks that the route table asks for and calls the handler on a blocking thread.
use crate::config_changes::Order;
use crate::error::Fail;
use crate::limits::{Place, Pool, plain};
use crate::routes::{self, Access, Audit, Body as Wants, Route};
use crate::state::App;
use crate::temp::{Kind, Temporary, broken};
use crate::wipe::Wiped;
use crate::{assets, aws, identity, wipe};
use axum::Router;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodFilter, on};
use http_body_util::BodyExt as _;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io::Write as _;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use sv_auth::session::{Session, SessionKind};
use sv_auth::{Principal, Secret};
use sv_core::{AuditEvent, Context};
use sv_types::{Outcome, Page, SecretMeta};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::timeout;
use tower::ServiceExt as _;
use zeroize::Zeroizing;

pub const COOKIE: &str = "__Host-sv";
pub const CSRF_HEADER: &str = "x-csrf-token";
const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; \
                   img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; \
                   base-uri 'none'; frame-ancestors 'none'";

/// On this page the browser redeems the code and, for administrators, reads the signing keys. Only here a script may talk to
/// Microsoft.
const CSP_MICROSOFT: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; \
                   img-src 'self' data:; font-src 'self'; \
                   connect-src 'self' https://login.microsoftonline.com; form-action 'self'; \
                   base-uri 'none'; frame-ancestors 'none'";

/// What the listener knows about a connection.
#[derive(Debug, Clone)]
pub struct Peer {
    pub ip: IpAddr,
    /// The address of this machine on which the connection arrived.
    pub local: Option<IpAddr>,
    /// How many changes of the network were in use when the connection was accepted.
    pub moves: u64,
    /// Client certificate (DER); the client has proved that it holds the key.
    pub certificate: Option<Arc<[u8]>>,
    /// Came in on the listener for applications.
    pub applications_only: bool,
}

#[derive(Clone)]
struct Call {
    peer: Peer,
    /// The client, also behind a trusted proxy.
    ip: IpAddr,
    id: Arc<str>,
}

/// Who calls, after the check.
#[derive(Default, Clone)]
pub enum Who {
    #[default]
    Nobody,
    Person {
        session: Box<Session>,
        token: Secret,
    },
    Machine(Box<Session>),
}

/// A checked request, as the handlers see it.
pub struct Req {
    pub ctx: Context,
    pub ip: IpAddr,
    /// The address of the connection itself, whatever a header says.
    pub peer: IpAddr,
    /// The address of this machine on which the connection arrived.
    pub local: Option<IpAddr>,
    /// How many changes of the network were in use when the connection was accepted.
    pub moves: u64,
    pub who: Who,
    pub method: Method,
    pub uri: Uri,
    pub headers: HeaderMap,
    pub certificate: Option<Arc<[u8]>>,
    pub body: Zeroizing<Vec<u8>>,
    pub upload: Option<Temporary>,
    /// The place in the pool. An answer that goes on after its handler keeps it, see [`crate::wipe::FileBody`].
    pub place: Option<Arc<Place>>,
    /// Set when nobody sent the request as it is: a second person approved it, or it puts a value back.
    pub order: Option<Order>,
    params: Vec<(String, String)>,
    /// Memory for the body, given back at the end.
    _memory: Option<OwnedSemaphorePermit>,
}

impl Req {
    /// This person's request once more with another body: for a setting that was approved or is put back.
    pub(crate) fn replay(
        &self,
        method: Method,
        params: Vec<(String, String)>,
        body: &[u8],
        order: Order,
    ) -> Req {
        Req {
            ctx: self.ctx.clone(),
            ip: self.ip,
            peer: self.peer,
            local: self.local,
            moves: self.moves,
            who: self.who.clone(),
            method,
            uri: self.uri.clone(),
            headers: self.headers.clone(),
            certificate: self.certificate.clone(),
            body: Zeroizing::new(body.to_vec()),
            upload: None,
            place: self.place.clone(),
            order: Some(order),
            params,
            _memory: None,
        }
    }
    /// The parser knows where the text is wrong, but says nothing: it could quote a value.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, Fail> {
        serde_json::from_slice(&self.body).map_err(|_| Fail::invalid())
    }
    /// The uploaded file of a route with [`Wants::Upload`] or [`Wants::Restore`].
    pub fn file(&self) -> Result<&std::path::Path, Fail> {
        let f = self.upload.as_ref().ok_or_else(Fail::invalid)?;
        Ok(f.path())
    }
    pub fn param(&self, name: &str) -> &str {
        let found = self.params.iter().find(|(k, _)| k == name);
        found.map_or("", |(_, v)| v)
    }
    /// Values of the query. An empty one counts as missing.
    pub fn query(&self, name: &str) -> Option<String> {
        let query = self.uri.query()?.as_bytes();
        form_urlencoded::parse(query)
            .find(|(k, v)| k == name && !v.is_empty())
            .map(|(_, v)| v.into_owned())
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
    /// The id of who calls, or "nobody".
    pub fn id(&self) -> &str {
        match &self.who {
            Who::Nobody => "nobody",
            Who::Person { session, .. } | Who::Machine(session) => &session.principal.id,
        }
    }
    /// The session of the person. Only for routes with [`Access::Person`] or [`Access::Roles`].
    pub fn session(&self) -> Result<(&Session, &Secret), Fail> {
        match &self.who {
            Who::Person { session, token } => Ok((session, token)),
            _ => Err(Fail::unauthenticated()),
        }
    }
    /// The revision that the caller has seen, from If-Match. None: no condition.
    pub fn expected(&self) -> Result<Option<u64>, Fail> {
        self.header("if-match")
            .map(|v| v.trim().trim_matches('"').parse())
            .transpose()
            .map_err(|_| Fail::invalid())
    }
    pub fn limit(&self, normal: usize) -> usize {
        let given = self.query("limit").and_then(|t| t.parse().ok());
        given.unwrap_or(normal).clamp(1, 1000)
    }
    /// One word of an enumeration from the query.
    pub fn choice<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>, Fail> {
        self.query(name).map(word).transpose()
    }
    fn is_fresh(&self, app: &App) -> bool {
        let session = self.session();
        session.is_ok_and(|(s, _)| s.step_up_until.is_some_and(|t| t > app.now()))
    }
    /// For work whose need for a fresh second factor depends on its content. The refusal is recorded.
    pub fn need_step_up(&self, app: &App, action: &str, on: &SecretMeta) -> Result<(), Fail> {
        if self.is_fresh(app) {
            return Ok(());
        }
        let event = AuditEvent::new(action, Outcome::Denied)
            .target(&on.id, Some(&on.name))
            .detail("why", "step_up");
        app.refused(&self.ctx, event);
        Err(Fail::step_up())
    }
}

/// One word of an enumeration, as the shared types write it.
pub fn word<T: DeserializeOwned>(text: String) -> Result<T, Fail> {
    serde_json::from_value(serde_json::Value::String(text)).map_err(|_| Fail::invalid())
}

/// All items in one page, for lists that stay short.
pub fn page<T: Serialize>(items: Vec<T>) -> Result<Response, Fail> {
    ok(&Page {
        items,
        next_cursor: None,
    })
}

/// JSON answer. The buffer is wiped after it was sent.
pub fn ok<T: Serialize>(value: &T) -> Result<Response, Fail> {
    let body = wipe::json(value).map_err(|_| Fail::internal())?;
    let kind = [(header::CONTENT_TYPE, "application/json")];
    Ok((kind, body).into_response())
}

/// Answer without content, in the form that the browser interface expects.
pub fn done() -> Result<Response, Fail> {
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Value of a cookie. HTTP/2 may send several cookie headers.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<Secret> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix(name)?.strip_prefix('='))
        .map(Secret::from)
}

pub fn set_cookie(res: &mut Response, text: &Secret) -> Result<(), Fail> {
    let mut v = HeaderValue::from_str(text.expose()).map_err(|_| Fail::internal())?;
    v.set_sensitive(true);
    res.headers_mut().append(header::SET_COOKIE, v);
    Ok(())
}

fn bearer(headers: &HeaderMap) -> Option<Secret> {
    let text = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (kind, token) = text.split_once(' ')?;
    kind.eq_ignore_ascii_case("bearer")
        .then(|| Secret::from(token.trim()))
}

/// The router with every route of the table. Anything else is a file of the browser interface or "not found".
pub fn router(app: &Arc<App>) -> Router {
    let mut router = Router::new();
    for route in routes::all() {
        let Ok(filter) = MethodFilter::try_from(route.method.clone()) else {
            continue;
        };
        let handler = move |State(app): State<Arc<App>>, params: RawPathParams, req: Request| async move {
            let params = params.iter().map(|(k, v)| (k.to_owned(), v.to_owned()));
            let params = params.collect();
            run(app, route, params, req).await
        };
        router = router.route(route.path, on(filter, handler));
    }
    router
        .fallback(file)
        .method_not_allowed_fallback(|req: Request| async move {
            // GET / is the page, while POST / belongs to the AWS endpoint.
            if req.uri().path() == "/" && matches!(*req.method(), Method::GET | Method::HEAD) {
                return file(req).await;
            }
            answer(&Fail::wrong_method(), &req)
        })
        .with_state(Arc::clone(app))
}

fn answer(fail: &Fail, req: &Request) -> Response {
    let id = req.extensions().get::<Call>().map(|c| Arc::clone(&c.id));
    fail.answer(&id.unwrap_or_default())
}

/// The interface reads such an address itself: "/signin?manual=1" is the way in when the identity provider is down, and
/// "/secrets/s-1" comes from a link. A name with a dot is a file, and "/api" never answers with a page.
fn is_page(path: &str) -> bool {
    let mut parts = path
        .trim_start_matches('/')
        .trim_end_matches('/')
        .split('/');
    let word = |p: &str| {
        let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        !p.is_empty() && p.bytes().all(plain)
    };
    path.len() <= 512
        && !path.starts_with("//")
        && !path.to_ascii_lowercase().starts_with("/api")
        && parts.all(word)
}

/// The page to which Microsoft sends the browser is the interface itself, with an own rule for its connections.
fn page_of(path: &str, headers: &HeaderMap) -> Option<Response> {
    if path != sv_auth::oidc::CALLBACK_PATH {
        let own = || is_page(path).then(|| assets::serve("/", headers));
        return assets::serve(path, headers).or_else(|| own().flatten());
    }
    let mut res = assets::serve("/", headers)?;
    res.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_MICROSOFT),
    );
    Some(res)
}

async fn file(req: Request) -> Response {
    let apps = req
        .extensions()
        .get::<Call>()
        .is_some_and(|c| c.peer.applications_only);
    if !apps
        && matches!(*req.method(), Method::GET | Method::HEAD)
        && let Some(r) = page_of(req.uri().path(), req.headers())
    {
        return r;
    }
    answer(&Fail::not_found(), &req)
}

/// The address that sent the request. A proxy is believed only when the configuration names it, and only for the
/// last address that is not such a proxy itself.
fn client(app: &App, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
    let trusted = |ip| app.proxies.iter().any(|c| c.contains(ip));
    let peer = plain(peer);
    if !trusted(peer) {
        return peer;
    }
    let text: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .collect();
    for part in text.iter().rev() {
        match part.trim().parse::<IpAddr>().map(plain) {
            Ok(ip) if trusted(ip) => {}
            Ok(ip) => return ip,
            Err(_) => break,
        }
    }
    peer
}

/// First and last step of every request.
pub async fn entry(app: &Arc<App>, router: Router, peer: Peer, mut req: Request) -> Response {
    let started = Instant::now();
    app.requests.fetch_add(1, Relaxed);
    let id: Arc<str> = uuid::Uuid::now_v7().to_string().into();
    let ip = client(app, peer.ip, req.headers());
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let mut res = match app.limiter.take(&app.limiter.requests, ip, started) {
        Ok(()) => {
            let call = Call {
                peer,
                ip,
                id: Arc::clone(&id),
            };
            req.extensions_mut().insert(call);
            match router.oneshot(req).await {
                Ok(r) => r,
                Err(never) => match never {},
            }
        }
        Err(wait) => {
            let who = app.limiter.caller(ip);
            app.denials.add(who, "http.refused", "rate_limited");
            let fail = Fail::rate_limited(wait);
            if method == Method::POST && req.uri().path() == "/" {
                aws::refuse(&fail, &id)
            } else {
                fail.answer(&id)
            }
        }
    };
    let status = res.status().as_u16();
    let aws_call = method == Method::POST && path == "/";
    app.metrics.answered(&path, aws_call, status);
    tracing::debug!(id = %id, %method, status, ms = started.elapsed().as_millis(), "request");
    finish(res.headers_mut(), &id);
    res
}

fn finish(h: &mut HeaderMap, id: &str) {
    const FIXED: [(HeaderName, &str); 8] = [
        (
            header::STRICT_TRANSPORT_SECURITY,
            "max-age=31536000; includeSubDomains",
        ),
        (header::CONTENT_SECURITY_POLICY, CSP),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("permissions-policy"),
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        ),
    ];
    let own = h.remove(header::CONTENT_SECURITY_POLICY);
    for (name, value) in FIXED {
        h.insert(name, HeaderValue::from_static(value));
    }
    // Only the files of the brand bring their own, stricter one.
    if let Some(v) = own {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    // Only files of the page bring their own rule for caches.
    h.entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(id) {
        h.insert("x-request-id", v);
    }
}

async fn run(
    app: Arc<App>,
    route: &'static Route,
    params: Vec<(String, String)>,
    mut req: Request,
) -> Response {
    let Some(call) = req.extensions_mut().remove::<Call>() else {
        return Fail::internal().answer("");
    };
    let limits = &app.config.limits;
    let ms = match route.body {
        Wants::Upload(_) | Wants::Restore(_) => limits.upload_ms,
        _ if route.slow => limits.upload_ms,
        _ => limits.request_ms,
    };
    let work = serve(&app, route, params, req, &call);
    let result = timeout(Duration::from_millis(ms), work)
        .await
        .unwrap_or_else(|_| Err(Fail::too_slow()));
    match result {
        Ok(r) => r,
        Err(f) if matches!(route.access, Access::Signed(_)) => aws::refuse(&f, &call.id),
        Err(f) => f.answer(&call.id),
    }
}

/// Runs on a thread that may wait for the disk. The place is given back when the work ends, not when the client
/// goes away.
async fn blocking<T: Send + 'static>(
    place: Place,
    job: impl FnOnce() -> Result<T, Fail> + Send + 'static,
) -> Result<T, Fail> {
    work(place, move |_held| job()).await
}

/// The place is taken until the last holder drops it: the job, or an answer that still goes out.
async fn work<T: Send + 'static>(
    place: Place,
    job: impl FnOnce(Arc<Place>) -> Result<T, Fail> + Send + 'static,
) -> Result<T, Fail> {
    let place = Arc::new(place);
    let task = tokio::task::spawn_blocking(move || job(place));
    task.await.unwrap_or_else(|_| {
        tracing::error!("a handler stopped with a panic");
        Err(Fail::internal())
    })
}

async fn serve(
    app: &Arc<App>,
    route: &'static Route,
    params: Vec<(String, String)>,
    req: Request,
    call: &Call,
) -> Result<Response, Fail> {
    if call.peer.applications_only && !route.for_applications() {
        return Err(Fail::not_found());
    }
    if !route.while_sealed {
        let s = app.vault.status();
        if !s.initialised {
            return Err(Fail::not_initialised());
        }
        if s.sealed {
            return Err(Fail::sealed());
        }
        if s.recovery.is_some() {
            return Err(Fail::recovery());
        }
    }
    if !route.in_setup && app.setup_is_open() {
        return Err(Fail::setup_not_finished());
    }
    let ip = call.ip;
    let tries = match route.pool {
        Pool::SignIn => Some(&app.limiter.sign_ins),
        Pool::MachineSignIn => Some(&app.limiter.machine_sign_ins),
        Pool::Open | Pool::Ui | Pool::Machine | Pool::Seal => None,
    };
    if let Some(tries) = tries
        && let Err(wait) = app.limiter.take(tries, ip, Instant::now())
    {
        let who = app.limiter.caller(ip);
        app.denials.add(who, "http.refused", "sign_in_rate");
        return Err(Fail::rate_limited(wait));
    }
    let enter = || {
        app.limiter
            .enter(route.pool, ip)
            .map_err(|_| Fail::overloaded())
    };

    let (parts, body) = req.into_parts();
    let mut out = Req {
        ctx: identity::context(identity::nobody(), call.ip, None, &call.id),
        ip: call.ip,
        peer: call.peer.ip,
        local: call.peer.local,
        moves: call.peer.moves,
        who: Who::Nobody,
        method: parts.method,
        uri: parts.uri,
        headers: parts.headers,
        certificate: call.peer.certificate.clone(),
        body: Zeroizing::default(),
        upload: None,
        place: None,
        order: None,
        params,
        _memory: None,
    };
    let (a, place) = (Arc::clone(app), enter()?);
    if route.body == Wants::None {
        return work(place, move |place| {
            identify(&a, route, &mut out)?;
            out.place = Some(place);
            (route.run)(&a, &out)
        })
        .await;
    }
    if matches!(route.access, Access::Open(_) | Access::Signed(_)) {
        match route.before {
            Some(check) => out = blocking(place, move || check(&a, &out).map(|()| out)).await?,
            // Nobody holds a place while sending slowly.
            None => drop(place),
        }
    } else {
        // Nobody sends a body without a session.
        out = blocking(place, move || identify(&a, route, &mut out).map(|()| out)).await?;
    }
    match route.body {
        Wants::Upload(max) | Wants::Restore(max) => {
            let announced = length(&out.headers).unwrap_or(0);
            if announced > max {
                return Err(Fail::too_large());
            }
            let kind = match route.body {
                Wants::Restore(_) => Kind::Restore,
                _ => Kind::Upload,
            };
            let file = app.temp.begin(kind, out.id())?;
            file.expect(announced).map_err(broken)?;
            out.upload = Some(spool(file, body, max).await?);
        }
        _ => (out.body, out._memory) = receive(app, route, ip, &out.headers, body).await?,
    }
    let (a, place) = (Arc::clone(app), enter()?);
    work(place, move |place| {
        out.place = Some(place);
        (route.run)(&a, &out)
    })
    .await
}

fn length(headers: &HeaderMap) -> Option<u64> {
    let text = headers.get(header::CONTENT_LENGTH)?.to_str().ok()?;
    text.parse().ok()
}

type Received = (Zeroizing<Vec<u8>>, Option<OwnedSemaphorePermit>);

async fn receive(
    app: &App,
    route: &Route,
    ip: IpAddr,
    headers: &HeaderMap,
    mut body: Body,
) -> Result<Received, Fail> {
    let (max, kinds): (_, &[&str]) = match route.body {
        Wants::Json(n) if matches!(route.access, Access::Signed(_)) => {
            (n, &["application/x-amz-json-1.1", "application/json"])
        }
        Wants::Json(n) => (n, &["application/json"]),
        Wants::Form(n) => (n, &["application/x-www-form-urlencoded"]),
        Wants::None | Wants::Upload(_) | Wants::Restore(_) => (0, &[]),
    };
    let max = max.min(app.config.limits.body_bytes);
    // Together with the rules of browsers for foreign pages, this also keeps their forms out.
    let kind = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let kind = kind
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default();
    if !kinds.iter().any(|k| kind.trim().eq_ignore_ascii_case(k)) {
        return Err(Fail::wrong_type());
    }
    let announced = usize::try_from(length(headers).unwrap_or(0)).unwrap_or(usize::MAX);
    if announced > max {
        return Err(Fail::too_large());
    }
    let _place = app
        .limiter
        .receive(route.pool, ip)
        .map_err(|_| Fail::overloaded())?;
    let mut permit: Option<OwnedSemaphorePermit> = None;
    let mut out = Wiped::with_capacity(announced.min(64 * 1024));
    let read = async {
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| Fail::invalid_because("The request broke off."))?;
            let Some(data) = frame.data_ref() else {
                continue;
            };
            let size = out.len() + data.len();
            if size > max {
                return Err(Fail::too_large());
            }
            let kib = size.div_ceil(1024);
            permit = app.limiter.body_memory(route.pool, ip, permit.take(), kib);
            if permit.is_none() {
                return Err(Fail::overloaded());
            }
            out.push(data);
        }
        Ok(())
    };
    timeout(Duration::from_millis(app.config.limits.body_ms), read)
        .await
        .unwrap_or_else(|_| Err(Fail::too_slow()))?;
    Ok((out.into_inner(), permit))
}

/// A file of the server cannot be read or written.
pub fn disk(e: std::io::Error) -> Fail {
    tracing::error!(kind = %e.kind(), "a file cannot be used");
    match e.kind() {
        std::io::ErrorKind::StorageFull => Fail::disk_full(),
        _ => Fail::internal(),
    }
}

/// A large upload goes to a file, see [`crate::temp`]. The file is removed at the end.
async fn spool(mut file: Temporary, mut body: Body, max: u64) -> Result<Temporary, Fail> {
    let mut size = 0_u64;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| Fail::invalid_because("The upload broke off."))?;
        if let Ok(data) = frame.into_data() {
            size += data.len() as u64;
            if size > max {
                return Err(Fail::too_large());
            }
            file = tokio::task::spawn_blocking(move || file.write_all(&data).map(|()| file))
                .await
                .map_err(|_| Fail::internal())?
                .map_err(broken)?;
        }
    }
    Ok(file)
}

/// Finds out who calls and whether the route lets them in.
fn identify(app: &Arc<App>, route: &Route, req: &mut Req) -> Result<(), Fail> {
    let who = app.limiter.caller(req.ip);
    match route.access {
        Access::Open(_) | Access::Signed(_) => return Ok(()),
        Access::Machine(_) => {
            let auth = app.auth()?;
            let refuse = || {
                app.denials.add(who, "http.refused", "no_token");
                Fail::unauthenticated()
            };
            let token = bearer(&req.headers).ok_or_else(refuse)?;
            let session = known(auth.sign_in.sessions().check(token.expose(), true), refuse)?;
            if session.kind != SessionKind::Machine {
                return Err(refuse());
            }
            bucket(app, &session.principal, true)?;
            // The token of a machine that was switched off, moved to another address or got new credentials opens nothing.
            let still = auth.machines.check_session(&session, req.ip);
            req.ctx = identity::signed_in(&req.ctx, &session);
            if let Err(e) = still {
                refused(app, req, route, "machine_not_allowed");
                return Err(match Fail::from(e) {
                    f if f.status.is_server_error() => f,
                    _ => Fail::forbidden(),
                });
            }
            req.who = Who::Machine(Box::new(session));
            return Ok(());
        }
        Access::Person(_) | Access::Roles(_) => {}
    }

    let (session, token) = person(app, req, !route.background)?;
    req.ctx = identity::signed_in(&req.ctx, &session);
    if !matches!(route.method, Method::GET | Method::HEAD)
        && let Err(e) = session.check_csrf(req.header(CSRF_HEADER))
    {
        refused(app, req, route, "csrf");
        return Err(e.into());
    }
    if let Access::Roles(roles) = route.access {
        let action = match route.audit {
            Audit::Record(action) => action,
            Audit::Read(_) => route.path,
        };
        app.vault.authorize(&req.ctx, roles, action)?;
    }
    req.who = Who::Person {
        session: Box::new(session),
        token,
    };
    if route.step_up && !req.is_fresh(app) {
        refused(app, req, route, "step_up");
        return Err(Fail::step_up());
    }
    Ok(())
}

/// The person behind the session cookie. For a change the caller also checks the CSRF token. `touch` is false for a call
/// that must not keep the session alive.
pub fn person(app: &App, req: &Req, touch: bool) -> Result<(Session, Secret), Fail> {
    let auth = app.auth()?;
    let refuse = || {
        let who = app.limiter.caller(req.ip);
        app.denials.add(who, "http.refused", "no_session");
        Fail::unauthenticated()
    };
    let token = cookie(&req.headers, COOKIE).ok_or_else(refuse)?;
    let session = known(auth.sign_in.sessions().check(token.expose(), touch), refuse)?;
    if session.kind != SessionKind::Browser {
        return Err(refuse());
    }
    bucket(app, &session.principal, false)?;
    Ok((session, token))
}

/// A session that is not valid is "sign in first"; a storage that fails is not.
fn known(
    found: Result<Session, sv_auth::AuthError>,
    refuse: impl Fn() -> Fail,
) -> Result<Session, Fail> {
    found.map_err(|e| match e {
        sv_auth::AuthError::Refused(_) => refuse(),
        other => other.into(),
    })
}

/// Requests per identity, from all addresses together.
pub fn bucket(app: &App, who: &Principal, machine: bool) -> Result<(), Fail> {
    let table = if machine {
        &app.limiter.machines
    } else {
        &app.limiter.people
    };
    table
        .take(who.id.clone(), Instant::now())
        .map_err(Fail::rate_limited)
}

fn refused(app: &App, req: &Req, route: &Route, why: &str) {
    let event = AuditEvent::new("http.refused", Outcome::Denied)
        .detail("route", route.path)
        .detail("method", &route.method)
        .detail("why", why);
    app.refused(&req.ctx, event);
}
