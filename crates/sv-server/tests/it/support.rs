//! A server in this process and a small HTTPS client.
#![allow(dead_code)]
use http_body_util::{BodyExt as _, Full};
use hyper::body::Bytes;
use hyper::{HeaderMap, Method, Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use sv_auth::Clock as _;
use sv_auth::clock::ManualClock;
use sv_auth::local::HashCost;
use sv_core::Context;
use sv_server::aws::WRITE_AHEAD_MS;
use sv_server::identity::local_id;
use sv_server::limits::Rate;
use sv_server::state::App;
use sv_server::{Config, Hooks, Running, first_owner, server};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

pub const OWNER: &str = "first.owner";
pub const PASSWORD: &str = "correct horse battery staple";

pub struct Server {
    pub running: Running,
    pub clock: Arc<ManualClock>,
    pub dir: tempfile::TempDir,
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}
impl Reply {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    pub fn to<T: DeserializeOwned>(&self) -> T {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("{e}: {} {}", self.status, self.text()))
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn code(&self) -> String {
        self.json()["code"].as_str().unwrap_or_default().to_owned()
    }
    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", |v| v.to_str().unwrap())
    }
    #[track_caller]
    pub fn is(self, status: u16) -> Self {
        assert_eq!(self.status.as_u16(), status, "{}", self.text());
        self
    }
    #[track_caller]
    pub fn fails(self, status: u16, code: &str) -> Self {
        assert_eq!((self.status.as_u16(), self.code().as_str()), (status, code));
        self
    }
}

pub fn config(dir: &tempfile::TempDir) -> Config {
    let mut c = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        listen_client_cert: Some("127.0.0.1:0".parse().unwrap()),
        data_dir: dir.path().join("data"),
        temp_dir: dir.path().join("temp"),
        temp_on_data_disk: true,
        tls_names: vec!["localhost".into(), "127.0.0.1".into()],
        memory_lock: false,
        ..Config::default()
    };
    // The tests come from one address. The tests of the limits set them again.
    let much = Rate::new(100_000, 100_000);
    let l = &mut c.limits;
    (l.new_connections, l.requests, l.sign_ins) = (much, much, much);
    l.machine_sign_ins = much;
    (l.person, l.machine) = (much, much);
    (l.handshakes, l.handshakes_per_ip) = (400, 400);
    l.connections_per_ip = 2_000;
    c
}

pub fn hooks(clock: &Arc<ManualClock>) -> Hooks {
    Hooks {
        clock: clock.clone(),
        hash_cost: HashCost {
            memory_kib: 64,
            passes: 1,
            lanes: 1,
        },
        ..Hooks::default()
    }
}

/// So long after the vault was opened the server takes no write over the AWS endpoint.
pub const OPEN_LONG_ENOUGH_MS: i64 = WRITE_AHEAD_MS + 1_000;

pub fn clock() -> Arc<ManualClock> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    Arc::new(ManualClock::new(now.as_millis() as i64))
}

impl Server {
    pub async fn start() -> Self {
        Self::with(|_| {}).await
    }
    pub async fn with(change: impl FnOnce(&mut Config)) -> Self {
        Self::with_hooks(change, |_| {}).await
    }
    pub async fn with_hooks(
        change: impl FnOnce(&mut Config),
        change_hooks: impl FnOnce(&mut Hooks),
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut c = config(&dir);
        change(&mut c);
        let clock = clock();
        let mut h = hooks(&clock);
        change_hooks(&mut h);
        let running = sv_server::start(c, h).await.unwrap();
        Self {
            running,
            clock,
            dir,
        }
    }
    /// The same files after a stop of the process.
    pub async fn again(self) -> Self {
        self.again_after(|_| {}).await
    }
    /// The same after something was done to the files while no process had them.
    pub async fn again_after(self, change: impl FnOnce(&std::path::Path)) -> Self {
        self.again_with(change, |_| {}).await
    }
    pub async fn again_with(
        self,
        change: impl FnOnce(&std::path::Path),
        set: impl FnOnce(&mut Hooks),
    ) -> Self {
        let Self {
            running,
            clock,
            dir,
        } = self;
        let c = running.app.config.clone();
        running.stop().await;
        change(&c.data_dir);
        let mut h = hooks(&clock);
        set(&mut h);
        let running = sv_server::start(c, h).await.unwrap();
        Self {
            running,
            clock,
            dir,
        }
    }
    pub async fn from_app(app: Arc<App>, clock: Arc<ManualClock>, dir: tempfile::TempDir) -> Self {
        let running = server::serve(app).await.unwrap();
        Self {
            running,
            clock,
            dir,
        }
    }
    pub fn app(&self) -> &Arc<App> {
        &self.running.app
    }
    pub fn now(&self) -> i64 {
        self.clock.now_ms()
    }
    /// Where the certificate and its keys are.
    pub fn tls_dir(&self) -> std::path::PathBuf {
        self.dir.path().join("data/tls")
    }
    pub fn client(&self) -> Client {
        Client::new(
            self.running.address,
            &self.app().tls.ca_pem().unwrap(),
            None,
        )
    }
    pub fn applications(&self) -> SocketAddr {
        self.running.address_client_cert.unwrap()
    }
    pub fn setup_code(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("data/setup-code")).unwrap()
    }
    /// Sets the vault up and gives the shares, which are not confirmed yet.
    pub async fn init(&self) -> Vec<String> {
        let body = json!({ "setup_code": self.setup_code(), "shares": 5, "threshold": 3,
            "auto_unseal": false, "owner_username": OWNER, "owner_password": PASSWORD });
        let r = self.client().post("/api/v1/init", &body).await.is(200);
        serde_json::from_value(r.json()["shares"].clone()).unwrap()
    }
    /// Gives shares to a route that collects them, as one browser. The last answer.
    pub async fn shares(&self, path: &str, shares: &[String]) -> Reply {
        let (mut c, mut last) = (self.client(), None);
        for share in shares {
            let r = c.post(path, &json!({ "share": share })).await.is(200);
            c = self.client().with("cookie", &crate::people::cookie(&r));
            last = Some(r);
        }
        last.unwrap()
    }
    /// A vault in use: the setup is finished. The code that this test read before enrols the owner once, see `enrol`.
    pub async fn set_up(&self) -> Vec<String> {
        std::fs::write(self.old_code(), self.setup_code()).unwrap();
        let shares = self.set_up_open().await;
        first_owner::end(self.app(), &Context::system("tests")).unwrap();
        assert!(!self.app().setup_is_open());
        shares
    }
    fn old_code(&self) -> std::path::PathBuf {
        self.dir.path().join("old-setup-code")
    }
    /// The code of an administrator in place of the setup code, which opens nothing in a vault in use.
    pub fn code_for(&self, username: &str, code: &str) -> String {
        let old = std::fs::read_to_string(self.old_code()).unwrap_or_default();
        if self.app().setup_is_open() || code != old {
            return code.to_owned();
        }
        let auth = self.app().auth().unwrap();
        let known = auth.local.list().unwrap();
        let account = known.iter().find(|a| a.username == username).unwrap();
        auth.sign_in
            .issue_enrol_code(&local_id(&account.id))
            .unwrap()
            .expose()
            .to_owned()
    }
    /// Sets the vault up, up to the confirmed shares. The setup goes on.
    pub async fn set_up_open(&self) -> Vec<String> {
        let shares = self.init().await;
        let r = self.shares("/api/v1/init/confirm", &shares[..3]).await;
        assert_eq!(r.json()["done"], true);
        shares
    }
}

/// Sends every request on a new connection, except through [`Client::connect`].
#[derive(Clone)]
pub struct Client {
    pub address: SocketAddr,
    tls: Arc<ClientConfig>,
    pub headers: HeaderMap,
}

impl Client {
    /// `identity`: certificate and key of the client as PEM.
    pub fn new(address: SocketAddr, ca: &str, identity: Option<&str>) -> Self {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca.as_bytes()).unwrap())
            .unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let b = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let mut tls = match identity {
            None => b.with_no_client_auth(),
            Some(pem) => {
                let chain = CertificateDer::pem_slice_iter(pem.as_bytes()).map(Result::unwrap);
                let key = PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap();
                b.with_client_auth_cert(chain.collect(), key).unwrap()
            }
        };
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            address,
            tls: Arc::new(tls),
            headers: HeaderMap::new(),
        }
    }

    pub fn with(&self, name: &'static str, value: &str) -> Self {
        let mut c = self.clone();
        c.headers.insert(name, value.parse().unwrap());
        c
    }
    /// Value of a header that every request gets.
    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", |v| v.to_str().unwrap())
    }
    pub fn without(&self, name: &str) -> Self {
        let mut c = self.clone();
        c.headers.remove(name);
        c
    }

    pub async fn tls(&self, http2: bool) -> std::io::Result<TlsStream<TcpStream>> {
        self.tls_over(TcpStream::connect(self.address).await?, http2)
            .await
    }
    /// Takes little that nobody reads, so a small file is enough to fill the way.
    pub async fn narrow(&self) -> std::io::Result<TlsStream<TcpStream>> {
        let socket = TcpSocket::new_v4()?;
        socket.set_recv_buffer_size(8 * 1024)?;
        self.tls_over(socket.connect(self.address).await?, false)
            .await
    }
    async fn tls_over(&self, tcp: TcpStream, http2: bool) -> std::io::Result<TlsStream<TcpStream>> {
        let mut config = (*self.tls).clone();
        if http2 {
            config.alpn_protocols = vec![b"h2".to_vec()];
        }
        tcp.set_nodelay(true)?;
        let name = ServerName::try_from("localhost").unwrap();
        TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
    }

    pub async fn connect(
        &self,
    ) -> std::io::Result<hyper::client::conn::http1::SendRequest<Full<Bytes>>> {
        let io = TokioIo::new(self.tls(false).await?);
        let (send, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(std::io::Error::other)?;
        tokio::spawn(conn);
        Ok(send)
    }
    pub async fn connect2(&self) -> hyper::client::conn::http2::SendRequest<Full<Bytes>> {
        let io = TokioIo::new(self.tls(true).await.unwrap());
        let (send, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .unwrap();
        tokio::spawn(conn);
        send
    }

    pub fn request(
        &self,
        method: Method,
        path: &str,
        body: impl Into<Bytes>,
    ) -> Request<Full<Bytes>> {
        let mut r = Request::builder()
            .method(method)
            .uri(format!("https://localhost{path}"))
            .body(Full::new(body.into()))
            .unwrap();
        *r.headers_mut() = self.headers.clone();
        r.headers_mut()
            .entry("host")
            .or_insert("localhost".parse().unwrap());
        r
    }

    /// None: the server closed the connection without an answer.
    pub async fn try_send(
        &self,
        method: Method,
        path: &str,
        body: impl Into<Bytes>,
    ) -> Option<Reply> {
        let mut to = self.connect().await.ok()?;
        let mut r = self.request(method, path, body);
        *r.uri_mut() = path.parse().unwrap();
        let (parts, body) = to.send_request(r).await.ok()?.into_parts();
        Some(Reply {
            status: parts.status,
            headers: parts.headers,
            body: body.collect().await.ok()?.to_bytes(),
        })
    }
    pub async fn send(&self, method: Method, path: &str, body: impl Into<Bytes>) -> Reply {
        self.try_send(method, path, body).await.expect("an answer")
    }
    pub async fn get(&self, path: &str) -> Reply {
        self.send(Method::GET, path, "").await
    }
    pub async fn json(&self, method: Method, path: &str, body: &Value) -> Reply {
        self.with("content-type", "application/json")
            .send(method, path, body.to_string())
            .await
    }
    pub async fn post(&self, path: &str, body: &Value) -> Reply {
        self.json(Method::POST, path, body).await
    }
}
