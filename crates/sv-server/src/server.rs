//! Listeners and connections: who may connect, the TLS handshake, HTTP/1.1 and HTTP/2 with their limits.
use crate::activity::{Activity, End, Stream, Watched, boxed};
use crate::dispatch::{self, Peer};
use crate::limits::{Place, plain};
use crate::state::{App, Hooks, StartError};
use crate::{Config, acme, background, console, schedule, syslog};
use axum::Router;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulConnection;
use rustls::server::{Acceptor, ServerConfig};
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{MissedTickBehavior, interval, sleep, timeout};
use tokio_rustls::server::TlsStream;
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor};

/// Time for running requests when the server stops or a connection gets too old.
const GOODBYE: Duration = Duration::from_secs(10);

/// A running server. Dropping it does not stop it, [`Running::stop`] does.
pub struct Running {
    pub app: Arc<App>,
    pub address: SocketAddr,
    pub address_client_cert: Option<SocketAddr>,
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl Running {
    /// No new connections; running requests get a moment to end.
    pub async fn stop(self) {
        self.stop.send_replace(true);
        for t in self.tasks {
            let _ = t.await;
        }
    }
}

pub async fn start(config: Config, hooks: Hooks) -> Result<Running, StartError> {
    let app = App::open(config, hooks)?;
    serve(app).await
}

/// Opens the listeners for an [`App`] that exists already.
pub async fn serve(app: Arc<App>) -> Result<Running, StartError> {
    let (stop, stopped) = watch::channel(false);
    let first = listen(app.config.listen)?;
    let address = first.local_addr()?;
    let mut tasks = vec![
        tokio::spawn(background::run(Arc::clone(&app), stopped.clone())),
        tokio::spawn(console::run(
            Arc::clone(&app),
            console::open(&app),
            stopped.clone(),
        )),
        tokio::spawn(syslog::run(Arc::clone(&app), stopped.clone())),
        tokio::spawn(schedule::run(Arc::clone(&app), stopped.clone())),
        tokio::spawn(crate::outside::run(Arc::clone(&app), stopped.clone())),
        tokio::spawn(crate::directory_check::run(
            Arc::clone(&app),
            stopped.clone(),
        )),
        tokio::spawn(crate::services::work::run(
            Arc::clone(&app),
            stopped.clone(),
        )),
        tokio::spawn(acme::run(Arc::clone(&app), stopped.clone())),
        tokio::spawn(crate::readiness::background(
            Arc::clone(&app),
            stopped.clone(),
        )),
        tokio::spawn(accept(Listener::new(&app, first, false)?, stopped.clone())),
    ];
    // On the appliance only: the root helper beside the server.
    if let Some(socket) = crate::appliance::helper() {
        tasks.push(tokio::spawn(crate::appliance::run(
            Arc::clone(&app),
            socket,
            stopped.clone(),
        )));
    }
    let mut address_client_cert = None;
    if let Some(at) = app.config.listen_client_cert {
        let second = listen(at)?;
        address_client_cert = Some(second.local_addr()?);
        tasks.push(tokio::spawn(accept(
            Listener::new(&app, second, true)?,
            stopped,
        )));
    }
    tracing::info!(%address, ?address_client_cert, "listening");
    Ok(Running {
        app,
        address,
        address_client_cert,
        stop,
        tasks,
    })
}

fn listen(at: SocketAddr) -> io::Result<TcpListener> {
    let open = |at: SocketAddr| {
        let s = if at.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        s.set_reuseaddr(true)?;
        s.bind(at)?;
        s.listen(1024)
    };
    match open(at) {
        // A machine without IPv6: "all addresses" then means all IPv4 addresses.
        Err(e)
            if at.is_ipv6() && at.ip().is_unspecified() && e.kind() != io::ErrorKind::AddrInUse =>
        {
            open(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), at.port())).map_err(|_| e)
        }
        other => other,
    }
}

struct Listener {
    app: Arc<App>,
    router: Router,
    tcp: TcpListener,
    tls: Arc<ServerConfig>,
    client_certificates: bool,
}

impl Listener {
    fn new(
        app: &Arc<App>,
        tcp: TcpListener,
        client_certificates: bool,
    ) -> Result<Self, StartError> {
        Ok(Self {
            app: Arc::clone(app),
            router: dispatch::router(app),
            tcp,
            tls: app.tls.server_config(client_certificates)?,
            client_certificates,
        })
    }
}

async fn accept(on: Listener, mut stopped: watch::Receiver<bool>) {
    let on = Arc::new(on);
    let mut open = JoinSet::new();
    loop {
        let got = tokio::select! {
            _ = stopped.wait_for(|s| *s) => break,
            got = on.tcp.accept() => got,
            Some(_) = open.join_next(), if !open.is_empty() => continue,
        };
        let (tcp, ip) = match got {
            Ok((tcp, from)) => (tcp, plain(from.ip())),
            Err(e) => {
                // Mostly "too many open files": trying again at once would only burn the processor.
                tracing::warn!(kind = %e.kind(), "accept failed");
                sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Some(place) = admit(&on.app, ip) else {
            refuse(tcp);
            continue;
        };
        open.spawn(connection(Arc::clone(&on), tcp, ip, place, stopped.clone()));
    }
    let _ = timeout(GOODBYE, async { while open.join_next().await.is_some() {} }).await;
}

/// Before any work for the TLS handshake is done.
fn admit(app: &App, ip: IpAddr) -> Option<Place> {
    let l = &app.limiter;
    let proxy = app.proxies.iter().any(|c| c.contains(ip));
    if !proxy {
        let now = Instant::now();
        if l.punished(ip, now) || l.take(&l.new_connections, ip, now).is_err() {
            return None;
        }
    }
    l.connect((!proxy).then_some(ip)).ok()
}

/// Closes with a reset, so nothing of the connection stays in the memory of the system.
fn refuse(tcp: TcpStream) {
    let _ = tcp.set_zero_linger();
    drop(tcp);
}

/// While an ACME order is open, the server that checks a challenge is answered here and gets nothing but the handshake.
async fn handshake(on: &Listener, tcp: TcpStream) -> Option<TlsStream<TcpStream>> {
    let normal = Arc::clone(&on.tls);
    if on.client_certificates || !on.app.acme.challenges.any() {
        return TlsAcceptor::from(normal).accept(tcp).await.ok();
    }
    let start = LazyConfigAcceptor::new(Acceptor::default(), tcp)
        .await
        .ok()?;
    let Some(answer) = on.app.acme.challenges.answer(&start.client_hello()) else {
        return start.into_stream(normal).await.ok();
    };
    let mut checked = start.into_stream(answer).await.ok()?;
    let _ = checked.shutdown().await;
    None
}

async fn connection(
    on: Arc<Listener>,
    tcp: TcpStream,
    ip: IpAddr,
    _place: Place,
    stopped: watch::Receiver<bool>,
) {
    let limits = &on.app.config.limits;
    let mut moves = on.app.network.moves();
    let before = *moves.borrow_and_update();
    let Ok(hand) = on.app.limiter.handshake(ip) else {
        return refuse(tcp);
    };
    let _ = tcp.set_nodelay(true);
    let local = tcp.local_addr().ok().map(|a| plain(a.ip()));
    let shake = handshake(&on, tcp);
    let Ok(Some(tls)) = timeout(Duration::from_millis(limits.handshake_ms), shake).await else {
        return;
    };
    drop(hand);

    let session = tls.get_ref().1;
    let http1 = session.alpn_protocol() != Some(b"h2");
    let certificate = session
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| Arc::from(c.as_ref()));
    let peer = Peer {
        ip,
        local,
        moves: before,
        certificate,
        applications_only: on.client_certificates,
    };
    let activity = Activity::new(http1, limits);
    let io = TokioIo::new(Stream {
        inner: tls,
        activity: Arc::clone(&activity),
    });
    let service = service_fn(|req: Request<Incoming>| {
        let mut running = activity.begin();
        let (app, router, peer) = (Arc::clone(&on.app), on.router.clone(), peer.clone());
        let activity = Arc::clone(&activity);
        async move {
            let req = req.map(|b| boxed(Watched::incoming(b, &activity)));
            let mut res = dispatch::entry(&app, router, peer, req).await;
            running.answered(res.status());
            if http1 && activity.leaving.load(Relaxed) {
                let close = hyper::header::HeaderValue::from_static("close");
                res.headers_mut().insert(hyper::header::CONNECTION, close);
            }
            Ok::<Response<_>, Infallible>(res.map(|b| Watched::answer(b, running)))
        }
    });

    if http1 {
        let conn = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            // The clock for the headers is in `Activity`: the one of hyper would also end idle connections.
            .header_read_timeout(None)
            .max_buf_size(limits.header_bytes)
            .max_headers(100)
            .serve_connection(io, service);
        watch_over(&on.app, ip, conn, &activity, stopped, moves).await;
    } else {
        let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .max_concurrent_streams(limits.h2_streams)
            .max_pending_accept_reset_streams(20)
            .max_local_error_reset_streams(64)
            .max_header_list_size(u32::try_from(limits.header_bytes).unwrap_or(32 * 1024))
            .header_table_size(4096)
            .initial_stream_window_size(64 * 1024)
            .initial_connection_window_size(1024 * 1024)
            .max_frame_size(16 * 1024)
            .max_send_buf_size(64 * 1024)
            .keep_alive_interval(Duration::from_secs(20))
            .keep_alive_timeout(Duration::from_secs(10))
            .serve_connection(io, service);
        watch_over(&on.app, ip, conn, &activity, stopped, moves).await;
    }
}

async fn watch_over<C: GracefulConnection<Error = hyper::Error>>(
    app: &App,
    ip: IpAddr,
    conn: C,
    activity: &Arc<Activity>,
    mut stopped: watch::Receiver<bool>,
    mut moves: watch::Receiver<u64>,
) {
    let limits = &app.config.limits;
    let shortest = [
        limits.header_ms,
        limits.first_request_ms,
        limits.idle_ms,
        limits.idle_under_pressure_ms,
    ];
    let step = shortest.into_iter().min().unwrap_or(1000) / 4;
    let mut clock = interval(Duration::from_millis(step.clamp(10, 1000)));
    clock.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut conn = pin!(conn);
    let end = loop {
        tokio::select! {
            r = conn.as_mut() => {
                if let Err(e) = r {
                    protocol_error(app, ip, &e);
                }
                return;
            }
            _ = stopped.wait_for(|s| *s) => break End::Gentle,
            // Another network: only a new connection shows that people still reach the vault.
            _ = moves.changed() => break End::Gentle,
            () = activity.alarm.notified() => break End::Misuse,
            _ = clock.tick() => {
                if let Some(end) = activity.verdict(limits, app.limiter.connections.under_pressure()) {
                    break end;
                }
            }
        }
    };
    match end {
        End::Gentle => {
            activity.leaving.store(true, Relaxed);
            conn.as_mut().graceful_shutdown();
            let _ = timeout(GOODBYE, conn).await;
        }
        End::Slow => tracing::debug!(%ip, "a slow connection was closed"),
        End::Misuse => punish(app, ip),
    }
}

/// hyper and h2 end a connection that resets too many streams or sends too much; that address waits a moment.
fn protocol_error(app: &App, ip: IpAddr, e: &hyper::Error) {
    let mut next: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(e) = next {
        if let Some(h) = e.downcast_ref::<h2::Error>()
            && h.is_library()
            && h.reason() == Some(h2::Reason::ENHANCE_YOUR_CALM)
        {
            return punish(app, ip);
        }
        next = e.source();
    }
}

fn punish(app: &App, ip: IpAddr) {
    if app.proxies.iter().any(|c| c.contains(ip)) {
        return;
    }
    app.limiter.punish(ip, Instant::now());
    app.denials
        .add(app.limiter.caller(ip), "http.refused", "misuse");
}
